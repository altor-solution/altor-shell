//! The lock screen's bridge (`AuthBridge`): which mode and view each tab shows, and the work its buttons start.
//!
//! Local and token-synced vaults go through the real vault gate (`VaultUi`, `vault_ui`). Altor Cloud, restoring a
//! backup into a new vault and the server check are seams whose bodies are not built yet: debug builds simulate them
//! (`PREVIEW`), release builds answer that they are not available. Seams report back through `done` on the event loop.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::vault::{KIND_HOST, KIND_KEY};
use slint::{ComponentHandle, Timer, TimerMode};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::backup_ui::{NOT_BUILT, PREVIEW, file_name_of, finish, not_built};
use crate::{App, AuthBridge, AuthMode, AuthStatus, AuthView, Prefs, ProbeKind, Theme, VaultUi, account, backup_ui, overlay, vault_ui};

/// How long after a tab or view slid in its first field takes the focus (the slide has settled by then).
const AUTH_FOCUS_AFTER: Duration = Duration::from_millis(460);
/// How long typing in the server address must pause before the address is checked.
const PROBE_DEBOUNCE: Duration = Duration::from_millis(650);
/// How long the lock screen's leave plays once the vault opened, before the screen is removed.
const AUTH_LEAVE: Duration = Duration::from_millis(450);
/// What restoring a backup over this device's vault does, said before it happens.
const RESTORE_REPLACE_WARNING: &str = "The vault on this device is replaced by the backup. It is kept as a backup file next to it (altor.db.bak).";

/// What the lock screen knows about the vault on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceIdentity {
    pub has_vault: bool,
    pub mode: AuthModeRs,
    pub title: String,
    pub sub: String,
}

/// Mirrors the Slint `AuthMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthModeRs {
    Local,
    SelfHosted,
    Cloud,
}

#[allow(dead_code, reason = "read once Altor Cloud sign-in is built")]
pub(crate) struct CloudSignIn {
    pub email: String,
    pub password: Zeroizing<String>,
    pub secret_key: String,
    pub server: String,
    pub remember: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code, reason = "`SignedIn` is answered once Altor Cloud sign-in is built")]
pub(crate) enum CloudNext {
    NeedsTotp { email: String },
    SignedIn,
}

pub(crate) struct LocalRestore {
    pub file: PathBuf,
    pub backup_password: Zeroizing<String>,
    /// `None`: the backup password becomes the vault's master password.
    pub master: Option<Zeroizing<String>>,
    pub remember: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    Reachable(String),
    Unreachable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddDeviceLink {
    pub email: String,
    pub secret_key: String,
}

thread_local! {
    /// The backup file the Local restore view picked.
    static RESTORE_FILE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    /// Number of the latest server check; an older check's answer is dropped.
    static PROBE_SEQ: Cell<u64> = const { Cell::new(0) };
    /// Puts the focus in the view shown once a slide has settled; a newer slide restarts it.
    static FOCUS_TIMER: Timer = Timer::default();
    /// Checks the server address once typing has paused; a newer keystroke restarts it.
    static PROBE_TIMER: Timer = Timer::default();
}

/// `d` stretched as the theme stretches every transition (the screenshot harness slows them down).
fn scaled(ui: &App, d: Duration) -> Duration {
    d.mul_f32(ui.global::<Theme>().get_motion_scale().max(0.0))
}

/// Has the view shown take the focus once the slide that brought it in has settled.
fn focus_after_slide(ui: &App) {
    let weak = ui.as_weak();
    let after = scaled(ui, AUTH_FOCUS_AFTER);
    FOCUS_TIMER.with(|t| {
        t.start(TimerMode::SingleShot, after, move || {
            if let Some(ui) = weak.upgrade() {
                let b = ui.global::<AuthBridge>();
                b.set_focus_tick(b.get_focus_tick().wrapping_add(1));
            }
        });
    });
}

/// Plays the lock screen's leave (it fades out growing a little), then runs `then`, which removes the screen.
pub(crate) fn leave(ui: &App, then: impl FnOnce(&App) + 'static) {
    ui.global::<AuthBridge>().set_leaving(true);
    let weak = ui.as_weak();
    Timer::single_shot(scaled(ui, AUTH_LEAVE), move || {
        if let Some(ui) = weak.upgrade() {
            then(&ui);
            ui.global::<AuthBridge>().set_leaving(false);
        }
    });
}

/// The links the lock screen opens, by id.
fn link_url(id: &str) -> Option<&'static str> {
    match id {
        "self-hosting-guide" => Some("https://github.com/altor-solution/altor-shell/blob/main/docs/server-setup.md"),
        "sign-up" => Some("https://altor.dev/signup"),
        _ => None,
    }
}

fn status(busy: bool, error: &str) -> AuthStatus {
    AuthStatus { busy, error: error.into() }
}

/// The status a finished seam leaves: idle, with its error if it failed.
fn status_of<T>(result: &Result<T, String>) -> AuthStatus {
    status(false, result.as_ref().err().map_or("", String::as_str))
}

fn to_slint(mode: AuthModeRs) -> AuthMode {
    match mode {
        AuthModeRs::Local => AuthMode::Local,
        AuthModeRs::SelfHosted => AuthMode::SelfHosted,
        AuthModeRs::Cloud => AuthMode::Cloud,
    }
}

pub(crate) fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<AuthBridge>();

    b.on_refresh_device({
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                refresh_device(&ui);
            }
        }
    });
    b.on_unlock({
        let ctx = ctx.clone();
        move |mode, password, remember| {
            let Some(ui) = ctx.app.upgrade() else { return };
            if mode != AuthMode::Cloud && !ui.global::<AuthBridge>().get_device_account() {
                ui.global::<VaultUi>().invoke_unlock(password, remember);
                return;
            }
            ui.global::<AuthBridge>().set_cloud_unlock_status(status(true, ""));
            cloud_unlock(&ui, Zeroizing::new(password.to_string()), remember, |ui, result| {
                ui.global::<AuthBridge>().set_cloud_unlock_status(status_of(&result));
            });
        }
    });
    b.on_account_unlock_with_key({
        let ctx = ctx.clone();
        move |password, secret_key, remember| {
            let Some(ui) = ctx.app.upgrade() else { return };
            ui.global::<AuthBridge>().set_cloud_unlock_status(status(true, ""));
            let (password, secret_key) = (Zeroizing::new(password.to_string()), Zeroizing::new(secret_key.to_string()));
            account_unlock_with_key(&ui, password, secret_key, remember, |ui, result| {
                ui.global::<AuthBridge>().set_cloud_unlock_status(status_of(&result));
            });
        }
    });
    b.on_create_local({
        let ctx = ctx.clone();
        move |password, confirm, remember| {
            let Some(ui) = ctx.app.upgrade() else { return };
            if ui.global::<VaultUi>().get_creating() {
                ui.global::<VaultUi>().invoke_create(password, confirm, remember);
                return;
            }
            create_local_over_existing(&ui, |ui, result| {
                if let Err(e) = result {
                    ui.global::<VaultUi>().set_error(e.into());
                }
            });
        }
    });
    b.on_connect_token({
        let ctx = ctx.clone();
        move |url, token, password, remember| {
            if let Some(ui) = ctx.app.upgrade() {
                ui.global::<VaultUi>().invoke_setup_submit(url, token, password, remember);
            }
        }
    });
    b.on_probe_server({
        let ctx = ctx.clone();
        move |url| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let b = ui.global::<AuthBridge>();
            let seq = PROBE_SEQ.with(|s| {
                s.set(s.get() + 1);
                s.get()
            });
            let url = url.trim().to_owned();
            if url.is_empty() {
                b.set_probe(ProbeKind::Idle);
                b.set_probe_text("".into());
                return;
            }
            b.set_probe(ProbeKind::Checking);
            b.set_probe_text("Checking…".into());
            // The address is checked once typing has paused.
            let weak = ui.as_weak();
            let after = scaled(&ui, PROBE_DEBOUNCE);
            PROBE_TIMER.with(|t| {
                t.start(TimerMode::SingleShot, after, move || {
                    let Some(ui) = weak.upgrade() else { return };
                    if PROBE_SEQ.with(Cell::get) != seq {
                        return;
                    }
                    probe_server(&ui, url.clone(), move |ui, probe| {
                        if PROBE_SEQ.with(Cell::get) != seq {
                            return;
                        }
                        let b = ui.global::<AuthBridge>();
                        let (kind, text) = match probe {
                            Probe::Reachable(text) => (ProbeKind::Ok, text),
                            Probe::Unreachable(text) => (ProbeKind::Bad, text),
                        };
                        b.set_probe(kind);
                        b.set_probe_text(text.into());
                    });
                });
            });
        }
    });
    b.on_cloud_sign_in({
        let ctx = ctx.clone();
        move |email, password, secret_key, server, remember| {
            let Some(ui) = ctx.app.upgrade() else { return };
            if let Err(why) = check_sign_in(&email, &password, &secret_key, &server) {
                ui.global::<AuthBridge>().set_login_refused(why == account::LOGIN_RULE);
                ui.global::<AuthBridge>().set_cloud_status(status(false, why));
                return;
            }
            ui.global::<AuthBridge>().set_cloud_status(status(true, ""));
            let req = CloudSignIn {
                email: email.trim().to_lowercase(),
                password: Zeroizing::new(password.to_string()),
                secret_key: secret_key.to_string(),
                server: server.trim().to_owned(),
                remember,
            };
            cloud_sign_in(&ui, req, |ui, result| {
                let b = ui.global::<AuthBridge>();
                b.set_cloud_status(status_of(&result));
                if let Ok(CloudNext::NeedsTotp { email }) = result {
                    b.set_totp_email(email.into());
                    b.set_totp_status(status(false, ""));
                    b.set_totp_open(true);
                }
            });
        }
    });
    b.on_cloud_totp({
        let ctx = ctx.clone();
        move |code| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let b = ui.global::<AuthBridge>();
            b.set_totp_status(status(true, ""));
            cloud_verify_totp(&ui, b.get_totp_email().to_string(), code.to_string(), |ui, result| {
                ui.global::<AuthBridge>().set_totp_status(status_of(&result));
            });
        }
    });
    b.on_paste_add_device_link({
        let ctx = ctx.clone();
        move || {
            let Some(ui) = ctx.app.upgrade() else { return };
            let text = arboard::Clipboard::new().and_then(|mut cb| cb.get_text()).unwrap_or_default();
            match read_add_device_link(&text) {
                Some(link) => {
                    let b = ui.global::<AuthBridge>();
                    b.set_cloud_fill_email(link.email.into());
                    b.set_cloud_fill_sk(format_secret_key(&link.secret_key).into());
                    overlay::toast("Filled email and Secret Key from the add-device link", None);
                }
                None => overlay::toast_error(if PREVIEW { "That isn't an add-device link." } else { NOT_BUILT }),
            }
        }
    });
    b.on_open_setup_code(|| overlay::toast_error(NOT_BUILT));
    b.on_replace_confirmed(|| overlay::toast_error(NOT_BUILT));
    b.on_submit_new_password({
        let ctx = ctx.clone();
        move |password| {
            let Some(ui) = ctx.app.upgrade() else { return };
            ui.global::<AuthBridge>().set_new_password_status(status(true, ""));
            adopt_new_password(&ui, Zeroizing::new(password.to_string()), |ui, result| {
                ui.global::<AuthBridge>().set_new_password_status(status_of(&result));
            });
        }
    });
    b.on_finish_connecting({
        let ctx = ctx.clone();
        move |password| {
            let Some(ui) = ctx.app.upgrade() else { return };
            ui.global::<AuthBridge>().set_finish_status(status(true, ""));
            finish_account_setup(&ui, Zeroizing::new(password.to_string()), |ui, result| {
                ui.global::<AuthBridge>().set_finish_status(status_of(&result));
            });
        }
    });
    b.on_pick_restore_file({
        let ctx = ctx.clone();
        move || {
            // The native dialog runs its own loop: nothing is borrowed while it is open.
            let Some(path) = backup_ui::pick_backup_file() else { return };
            let Some(ui) = ctx.app.upgrade() else { return };
            ui.global::<AuthBridge>().set_restore_file_name(file_name_of(&path).into());
            RESTORE_FILE.with(|f| *f.borrow_mut() = Some(path));
        }
    });
    b.on_restore_local({
        let ctx = ctx.clone();
        move |backup_password, same, master, remember| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let b = ui.global::<AuthBridge>();
            let Some(file) = RESTORE_FILE.with(|f| f.borrow().clone()) else {
                b.set_restore_status(status(false, "Choose a backup file."));
                return;
            };
            let req = LocalRestore {
                file,
                backup_password: Zeroizing::new(backup_password.to_string()),
                master: (!same).then(|| Zeroizing::new(master.to_string())),
                remember,
            };
            if req.backup_password.is_empty() {
                b.set_restore_status(status(false, "Enter the backup password."));
                return;
            }
            let new_password = req.master.as_ref().unwrap_or(&req.backup_password);
            if let Err(why) = vault_ui::check_new_password(new_password, new_password) {
                b.set_restore_status(status(false, why));
                return;
            }
            let pending = RefCell::new(Some(req));
            let weak = ui.as_weak();
            let start = move || {
                let (Some(ui), Some(req)) = (weak.upgrade(), pending.borrow_mut().take()) else { return };
                ui.global::<AuthBridge>().set_restore_status(status(true, ""));
                restore_into_new_vault(&ui, req, |ui, result| {
                    ui.global::<AuthBridge>().set_restore_status(status_of(&result));
                    if let Ok(items) = result {
                        overlay::toast(&format!("Restored {items} items from the backup"), None);
                    }
                });
            };
            // Over a vault, the restore sets it aside: asked first.
            if ui.global::<VaultUi>().get_creating() {
                start();
            } else {
                overlay::show_confirm(&ui, "Replace this device's vault?", RESTORE_REPLACE_WARNING, "Replace vault", "Cancel", true, start);
            }
        }
    });
    b.on_export_first({
        let ctx = ctx.clone();
        move || backup_ui::open_export(&ctx, true)
    });
    b.on_open_link(|id| {
        // Altor Cloud has no support address yet.
        if id == "support" {
            overlay::toast_error(NOT_BUILT);
            return;
        }
        let result = link_url(id.as_str()).ok_or_else(|| format!("unknown link {id}")).and_then(crate::open_url);
        if let Err(e) = result {
            overlay::toast_error(&format!("Could not open the link: {e}"));
        }
    });
    b.on_format_secret_key(|raw| format_secret_key(&raw).into());
    b.on_password_score(|password| password_score(&password));
    b.on_code_digits(|text| code_digits(&text).into());
    b.on_code_digit(|digits, i| code_digit(&digits, i).into());
    b.on_slid({
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                focus_after_slide(&ui);
            }
        }
    });
}

/// Puts what this device holds on the lock screen: identity card, the tab shown and each tab's view.
pub(crate) fn refresh_device(ui: &App) {
    let has_vault = !ui.global::<VaultUi>().get_creating();
    let id = device_identity(has_vault, &ui.global::<Prefs>().get_sync_url());
    let view = |mode| if id.has_vault && id.mode == mode { AuthView::Unlock } else { AuthView::Setup };
    let b = ui.global::<AuthBridge>();
    b.set_device_has_vault(id.has_vault);
    b.set_device_mode(to_slint(id.mode));
    b.set_device_title(id.title.as_str().into());
    b.set_device_sub(id.sub.as_str().into());
    b.set_device_initial(id.title.chars().take(1).flat_map(char::to_uppercase).collect::<String>().into());
    b.set_device_counts(vault_ui::live_counts().map(|c| counts_text(&c)).unwrap_or_default().into());
    b.set_secret_key_found(PREVIEW);
    b.set_mode(to_slint(id.mode));
    b.set_local_view(view(AuthModeRs::Local));
    b.set_self_view(view(AuthModeRs::SelfHosted));
    b.set_cloud_view(view(AuthModeRs::Cloud));
    b.set_totp_open(false);
    // Over a vault, the unlock field takes the focus once the screen has come in.
    if id.has_vault {
        focus_after_slide(ui);
    }
}

/// "6 hosts, 3 keys": what a vault holds, as the switch warning names it.
pub(crate) fn counts_text(counts: &BTreeMap<String, usize>) -> String {
    let n = |kind: &str| counts.get(kind).copied().unwrap_or(0);
    let plural = |n: usize, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
    format!("{}, {}", plural(n(KIND_HOST), "host"), plural(n(KIND_KEY), "key"))
}

/// What is missing from an account sign-in before it is sent, as the form says it. Altor Cloud signs in with an email,
/// a self-hosted server with whatever login its admin gave out.
fn check_sign_in(login: &str, password: &str, secret_key: &str, server: &str) -> Result<(), &'static str> {
    let cloud = account::is_altor_cloud(server);
    let email = login.trim().to_lowercase();
    let plausible = email.split_once('@').is_some_and(|(user, domain)| {
        let tld = domain.rsplit_once('.').map_or("", |(_, tld)| tld);
        !user.is_empty()
            && user.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
            && domain.contains('.')
            && domain.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
            && tld.len() >= 2
            && tld.chars().all(|c| c.is_ascii_lowercase())
    });
    if cloud && !plausible {
        return Err("Enter the email of your Altor account.");
    }
    if !cloud && !account::is_valid_login(&email) {
        return Err(account::LOGIN_RULE);
    }
    if password.is_empty() {
        return Err("Enter your master password.");
    }
    if secret_key.chars().filter(|c| *c != '-').count() < 20 {
        return Err("Enter the whole Secret Key, it starts with A1.");
    }
    Ok(())
}

/// The digits of a typed or pasted two-step code, at most 6.
fn code_digits(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).take(6).collect()
}

/// Digit `i` of `digits` (`-1`: the last one), "" when there is none.
fn code_digit(digits: &str, i: i32) -> String {
    let n = digits.chars().count();
    let at = if i < 0 { n.checked_sub(1) } else { usize::try_from(i).ok().filter(|i| *i < n) };
    at.and_then(|at| digits.chars().nth(at)).map(String::from).unwrap_or_default()
}

/// Strength of a new master password, 0 (empty) to 4: one point each for 8+ characters, 12+ characters, upper and
/// lower case letters, and a digit with a symbol; anything typed scores at least 1.
pub(crate) fn password_score(password: &str) -> i32 {
    if password.is_empty() {
        return 0;
    }
    let len = password.chars().count();
    let has = |f: fn(&char) -> bool| password.chars().any(|c| f(&c));
    let points = [
        len >= 8,
        len >= 12,
        has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase),
        has(char::is_ascii_digit) && password.chars().any(|c| !c.is_ascii_alphanumeric() && c != '_'),
    ];
    points.iter().filter(|p| **p).count().max(1) as i32
}

// ---------------------------------------------------------------------------------------------
// Seams

/// Signs in to an Altor Cloud account.
pub(crate) fn cloud_sign_in(ui: &App, req: CloudSignIn, done: impl FnOnce(&App, Result<CloudNext, String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(900), cloud_sign_in_with(PREVIEW, &req), done);
}

fn cloud_sign_in_with(preview: bool, req: &CloudSignIn) -> Result<CloudNext, String> {
    if !preview {
        return not_built();
    }
    if req.password.as_str() == "wrong" {
        return Err("Email, master password or Secret Key doesn't match.".to_owned());
    }
    Ok(CloudNext::NeedsTotp { email: req.email.clone() })
}

/// Checks the two-step code of a sign-in.
pub(crate) fn cloud_verify_totp(ui: &App, email: String, code: String, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(800), cloud_verify_totp_with(PREVIEW, &email, &code), done);
}

fn cloud_verify_totp_with(preview: bool, _email: &str, code: &str) -> Result<(), String> {
    if !preview {
        return not_built();
    }
    if code == "000000" {
        return Err("That code has expired. Try the next one.".to_owned());
    }
    Err("Altor Cloud is not connected yet (preview).".to_owned())
}

/// Unlocks the Altor Cloud vault this device holds.
pub(crate) fn cloud_unlock(ui: &App, password: Zeroizing<String>, remember: bool, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(700), cloud_unlock_with(PREVIEW, &password, remember), done);
}

fn cloud_unlock_with(preview: bool, password: &str, _remember: bool) -> Result<(), String> {
    if !preview {
        return not_built();
    }
    if password == "wrong" {
        return Err("That password doesn't open this vault.".to_owned());
    }
    Err("Altor Cloud is not connected yet (preview).".to_owned())
}

/// Unlocks the account vault this device holds with a Secret Key typed by the user, none kept here fitting it.
pub(crate) fn account_unlock_with_key(
    ui: &App,
    password: Zeroizing<String>,
    secret_key: Zeroizing<String>,
    remember: bool,
    done: impl FnOnce(&App, Result<(), String>) + 'static,
) {
    finish(ui, PREVIEW, Duration::from_millis(700), account_unlock_with_key_with(PREVIEW, &password, &secret_key, remember), done);
}

fn account_unlock_with_key_with(preview: bool, password: &str, _secret_key: &str, remember: bool) -> Result<(), String> {
    cloud_unlock_with(preview, password, remember)
}

/// Takes over the master password another device set, so this one goes on syncing.
pub(crate) fn adopt_new_password(ui: &App, password: Zeroizing<String>, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(700), adopt_new_password_with(PREVIEW, &password), done);
}

fn adopt_new_password_with(preview: bool, password: &str) -> Result<(), String> {
    if !preview {
        return not_built();
    }
    if password == "wrong" {
        return Err("That isn't the new master password.".to_owned());
    }
    Err("Altor Cloud is not connected yet (preview).".to_owned())
}

/// Finishes an account setup whose answer from the server was lost.
pub(crate) fn finish_account_setup(ui: &App, password: Zeroizing<String>, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(900), finish_account_setup_with(PREVIEW, &password), done);
}

fn finish_account_setup_with(preview: bool, password: &str) -> Result<(), String> {
    cloud_unlock_with(preview, password, false)
}

/// Creates a new local vault while one already exists on this device: refused until replacing a vault is built here.
pub(crate) fn create_local_over_existing(ui: &App, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(900), create_local_over_existing_with(PREVIEW), done);
}

fn create_local_over_existing_with(preview: bool) -> Result<(), String> {
    if !preview {
        return not_built();
    }
    Err("Creating a second vault on this device is not built yet (preview).".to_owned())
}

/// Checks that `url` answers as an altor-server.
pub(crate) fn probe_server(ui: &App, url: String, done: impl FnOnce(&App, Probe) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(38), probe_server_with(PREVIEW, &url), done);
}

fn probe_server_with(preview: bool, url: &str) -> Probe {
    if !preview {
        return Probe::Unreachable(NOT_BUILT.to_owned());
    }
    let host = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or("");
    let host = host.split(['/', ':']).next().unwrap_or("");
    let tld = host.rsplit_once('.').map_or("", |(_, tld)| tld);
    let plausible = !host.starts_with('.')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        && tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic());
    if plausible {
        Probe::Reachable("altor-server 0.3.1 · access-token mode · 38 ms".to_owned())
    } else {
        Probe::Unreachable("Can't reach this address".to_owned())
    }
}

/// Restores a backup file into a new vault on this device, then opens it; `Ok` carries the number of items
/// restored. A vault already here is kept as `altor.db.bak`; a wrong password or a damaged file changes nothing.
pub(crate) fn restore_into_new_vault(ui: &App, req: LocalRestore, done: impl FnOnce(&App, Result<usize, String>) + 'static) {
    let LocalRestore { file, backup_password, master, remember } = req;
    let vault_password = master.clone().unwrap_or_else(|| backup_password.clone());
    let build = move |db: &Path| backup_ui::restore_into_db(db, &file, &backup_password, master.as_ref().map(|m| m.as_str()));
    vault_ui::open_restored(ui, vault_password, remember, build, done);
}

/// Reads an add-device link (copied on a signed-in device) from the clipboard text.
pub(crate) fn read_add_device_link(text: &str) -> Option<AddDeviceLink> {
    read_add_device_link_with(PREVIEW, text)
}

fn read_add_device_link_with(preview: bool, _text: &str) -> Option<AddDeviceLink> {
    preview.then(|| AddDeviceLink {
        email: "tu@altor.dev".to_owned(),
        secret_key: "A17KQ2MX4HV9TPJ2WD8RNXZC3F6QHKMTBW7".to_owned(),
    })
}

/// What the lock screen shows for this device: no vault (first run), a local vault, or a vault synced through the
/// server at `sync_url` (named by its host).
pub(crate) fn device_identity(has_vault: bool, sync_url: &str) -> DeviceIdentity {
    if !has_vault {
        return DeviceIdentity { has_vault, mode: AuthModeRs::Local, title: String::new(), sub: String::new() };
    }
    let url = sync_url.trim();
    if url.is_empty() {
        return DeviceIdentity {
            has_vault,
            mode: AuthModeRs::Local,
            title: "Vault on this device".to_owned(),
            sub: "Local only · not synced".to_owned(),
        };
    }
    let host = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = host.split('/').next().unwrap_or(host);
    DeviceIdentity {
        has_vault,
        mode: AuthModeRs::SelfHosted,
        title: host.to_owned(),
        sub: "Self-hosted sync · token saved on this device".to_owned(),
    }
}

/// Lengths of the Secret Key's groups: `A1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX-X`.
const SECRET_KEY_GROUPS: [usize; 8] = [2, 6, 5, 5, 5, 5, 6, 1];

/// Groups a typed or pasted Secret Key as it is displayed: letters and digits only, upper case, cut at 35.
pub(crate) fn format_secret_key(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect();
    let mut out = String::new();
    let mut at = 0;
    for len in SECRET_KEY_GROUPS {
        if at >= chars.len() {
            break;
        }
        if at > 0 {
            out.push('-');
        }
        out.extend(&chars[at..chars.len().min(at + len)]);
        at += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_run_has_no_vault_and_opens_on_local() {
        let id = device_identity(false, "https://sync.example.net");
        assert!(!id.has_vault);
        assert_eq!(id.mode, AuthModeRs::Local);
    }

    #[test]
    fn a_vault_without_a_sync_server_is_a_local_vault() {
        let id = device_identity(true, "  ");
        assert_eq!(id.mode, AuthModeRs::Local);
        assert_eq!(id.title, "Vault on this device");
        assert_eq!(id.sub, "Local only · not synced");
    }

    #[test]
    fn a_synced_vault_is_self_hosted_and_named_by_its_server_host() {
        let id = device_identity(true, "https://sync.example.net/altor/v1");
        assert_eq!(id.mode, AuthModeRs::SelfHosted);
        assert_eq!(id.title, "sync.example.net");
        assert_eq!(id.sub, "Self-hosted sync · token saved on this device");
        assert_eq!(device_identity(true, "http://10.0.0.5:8443").title, "10.0.0.5:8443");
    }

    #[test]
    fn switch_warning_names_the_hosts_and_keys_left_behind() {
        let counts = BTreeMap::from([(KIND_HOST.to_owned(), 6), (KIND_KEY.to_owned(), 3), ("forward".to_owned(), 4)]);
        assert_eq!(counts_text(&counts), "6 hosts, 3 keys");
        let counts = BTreeMap::from([(KIND_HOST.to_owned(), 1)]);
        assert_eq!(counts_text(&counts), "1 host, 0 keys");
    }

    #[test]
    fn a_pasted_secret_key_is_grouped_as_displayed() {
        assert_eq!(format_secret_key("a1 7kq2mx 4hv9t pj2wd 8rnxz c3f6q hkmtbw 7"), "A1-7KQ2MX-4HV9T-PJ2WD-8RNXZ-C3F6Q-HKMTBW-7");
        assert_eq!(format_secret_key("a17kq"), "A1-7KQ");
    }

    #[test]
    fn a_secret_key_is_cut_at_35_characters_and_keeps_only_letters_and_digits() {
        let long = "A1-7KQ2MX-4HV9T-PJ2WD-8RNXZ-C3F6Q-HKMTBW-7R2XYZ";
        assert_eq!(format_secret_key(long), "A1-7KQ2MX-4HV9T-PJ2WD-8RNXZ-C3F6Q-HKMTBW-7");
        assert_eq!(format_secret_key("a1_7k!q@2"), "A1-7KQ2");
    }

    #[test]
    fn a_sign_in_is_refused_before_sending_until_the_form_is_complete() {
        let sk = "A1-7KQ2MX-4HV9T-PJ2WD-8RNXZ-C3F6Q-HKMTBW-7";
        let cloud = "https://api-shell.altor.dev";
        assert_eq!(check_sign_in("tu@altor", "pw", sk, cloud), Err("Enter the email of your Altor account."));
        assert_eq!(check_sign_in(" Tu@Altor.dev ", "", sk, cloud), Err("Enter your master password."));
        assert_eq!(check_sign_in("tu@altor.dev", "pw", "A1-7KQ2MX", cloud), Err("Enter the whole Secret Key, it starts with A1."));
        assert_eq!(check_sign_in("tu@altor.dev", "pw", sk, cloud), Ok(()));
    }

    #[test]
    fn a_login_that_is_not_an_email_signs_in_to_a_self_hosted_server_only() {
        let sk = "A1-7KQ2MX-4HV9T-PJ2WD-8RNXZ-C3F6Q-HKMTBW-7";
        let sign_in = |login: &str, server: &str| check_sign_in(login, "pw", sk, server);
        assert_eq!(sign_in(" Alice ", "https://sync.example.net"), Ok(()));
        assert_eq!(sign_in("alice@corp.example", "https://sync.example.net"), Ok(()));
        for server in ["https://api-shell.altor.dev", " https://API-shell.altor.dev/ "] {
            assert_eq!(sign_in("alice", server), Err("Enter the email of your Altor account."), "{server}");
        }
        // What no server would hold as a login is refused before it is sent.
        for login in ["", "alice smith", "álice", "a/b", &"a".repeat(255)] {
            assert!(sign_in(login, "https://sync.example.net").is_err(), "{login:?}");
        }
        assert_eq!(sign_in(&"a".repeat(254), "https://sync.example.net"), Ok(()));
    }

    #[test]
    fn a_two_step_code_keeps_six_digits() {
        assert_eq!(code_digits("123 456 789"), "123456");
        assert_eq!(code_digit("12", -1), "2");
        assert_eq!(code_digit("12", 5), "");
        assert_eq!(code_digit("", -1), "");
    }

    #[test]
    fn new_master_password_strength() {
        assert_eq!(password_score(""), 0);
        assert_eq!(password_score("abc"), 1);
        assert_eq!(password_score("abcdefgh"), 1);
        assert_eq!(password_score("abcdefghijkl"), 2);
        assert_eq!(password_score("Abcdefghijkl"), 3);
        assert_eq!(password_score("Abcdefghijk1!"), 4);
        // An underscore is a word character, so it does not count as the symbol.
        assert_eq!(password_score("abcdefg_1"), 1);
    }

    #[test]
    fn release_builds_refuse_every_seam_that_is_not_built() {
        let sign_in = CloudSignIn {
            email: "tu@altor.dev".to_owned(),
            password: Zeroizing::new("correct horse".to_owned()),
            secret_key: String::new(),
            server: "https://api-shell.altor.dev".to_owned(),
            remember: false,
        };
        assert_eq!(cloud_sign_in_with(false, &sign_in).unwrap_err(), NOT_BUILT);
        assert_eq!(cloud_verify_totp_with(false, "tu@altor.dev", "123456").unwrap_err(), NOT_BUILT);
        assert_eq!(cloud_unlock_with(false, "correct horse", false).unwrap_err(), NOT_BUILT);
        assert_eq!(account_unlock_with_key_with(false, "correct horse", "", false).unwrap_err(), NOT_BUILT);
        assert_eq!(adopt_new_password_with(false, "correct horse").unwrap_err(), NOT_BUILT);
        assert_eq!(finish_account_setup_with(false, "correct horse").unwrap_err(), NOT_BUILT);
        assert_eq!(create_local_over_existing_with(false).unwrap_err(), NOT_BUILT);
        assert_eq!(probe_server_with(false, "https://sync.example.net"), Probe::Unreachable(NOT_BUILT.to_owned()));
        assert_eq!(read_add_device_link_with(false, "anything"), None);
    }
}

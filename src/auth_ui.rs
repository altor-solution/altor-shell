//! The lock screen's bridge (`AuthBridge`): which mode and view each tab shows, and the work its buttons start.
//!
//! Local and token-synced vaults go through the vault gate (`VaultUi`, `vault_ui`); account vaults, on Altor Cloud and
//! on a server of one's own, sign in and unlock through the functions under "Seams", whose slow part (`account`) runs
//! off this thread. They report back through `done` on the event loop.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use altor_shell_core::account::{self as core_account, AccountError, ServerMode, SetupLink};
use altor_shell_core::secret_key::{SecretKey, SecretKeyError};
use altor_shell_core::store::Store;
use altor_shell_core::vault::{KIND_HOST, KIND_KEY, KIND_SETTINGS, Vault};
use slint::{ComponentHandle, Timer, TimerMode};
use zeroize::Zeroizing;

use crate::account::{AdoptError, Earlier, NewAccount, SetUp, SetUpError, SignIn, SignInError, VaultAccount};
use crate::app_ctx::AppCtx;
use crate::backup_ui::{NOT_BUILT, file_name_of};
use crate::vault_ui::{Prompt, Swapped};
use crate::{
    AccountReveal, App, AuthBridge, AuthMode, AuthStatus, AuthView, Ov, Prefs, ProbeKind, SetupText, Theme, VaultUi, account, account_kit,
    account_settings, backup_ui, files, overlay, vault_ui,
};

/// How long after a tab or view slid in its first field takes the focus (the slide has settled by then).
const AUTH_FOCUS_AFTER: Duration = Duration::from_millis(460);
/// How long typing in the server address must pause before the address is checked.
const PROBE_DEBOUNCE: Duration = Duration::from_millis(650);
/// How long the lock screen's leave plays once the vault opened, before the screen is removed.
const AUTH_LEAVE: Duration = Duration::from_millis(450);
/// What restoring a backup over this device's vault does, said before it happens.
const RESTORE_REPLACE_WARNING: &str = "The vault on this device is replaced by the backup. It is kept as a backup file next to it (altor.db.bak).";
const CREATE_REPLACE_WARNING: &str = "A new, empty vault takes the place of the one on this device. The old one is kept as a backup file next to it (altor.db.bak) and still opens with its own password.";
/// Said before an unfinished account setup is given up.
const CANCEL_SETUP_WARNING: &str = "This vault stays on this device and nothing in it is lost, but it won't sync. If the server did take the setup, connecting to this account later needs the master password this vault has now.";
/// Modal ids of the dialogs in `ui/auth-account.slint`.
const REPLACE_MODAL: &str = "account-replace";
const NEW_PASSWORD_MODAL: &str = "account-new-password";
const FINISH_MODAL: &str = "account-finish";
const KIT_NOT_WRITTEN: &str = "Couldn't save the file. Pick another folder and try again.";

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

pub(crate) struct CloudSignIn {
    pub email: String,
    pub password: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub server: String,
    pub remember: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CloudNext {
    NeedsTotp { email: String },
    /// This device has a vault: replacing it was put to the user, whose answer starts the sign-in.
    AsksToReplace,
    /// The vault on this device is this account's: it only needs unlocking.
    AlreadyHere,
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
    /// Works with an access token.
    Reachable(String),
    /// Keeps accounts to sign in to.
    Accounts(String),
    Unreachable(String),
}

pub(crate) struct AddDeviceLink {
    pub server: String,
    pub email: String,
    pub secret_key: Zeroizing<String>,
}

/// A sign-in that waits for the user: for the answer to replacing the vault, or for the two-step code.
struct Held {
    req: SignIn,
    replacing: bool,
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
    /// Its password is wiped when it is dropped: on success, on Back, when the tab changes and when the app closes.
    static HELD: RefCell<Option<Held>> = const { RefCell::new(None) };
    /// An account setup that waits for the answer to replacing the vault; its password and code are wiped with it.
    static HELD_SETUP: RefCell<Option<SetUp>> = const { RefCell::new(None) };
    /// The lock screen comes up on the sign-in of an account, not on the vault this device holds.
    static ASKED_TO_SIGN_IN: Cell<bool> = const { Cell::new(false) };
    /// Counts `AuthBridge.sign-in-wait` down.
    static WAIT_TIMER: Timer = Timer::default();
}

/// Drops the sign-in or the setup that waits for the user.
pub(crate) fn forget_sign_in() {
    HELD.with(|h| h.borrow_mut().take());
    HELD_SETUP.with(|h| h.borrow_mut().take());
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
            let b = ui.global::<AuthBridge>();
            b.set_leaving(false);
            // Shown until the screen was gone.
            b.set_kit_secret_key("".into());
            clear_setup_form(&ui);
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
    b.on_forget_sign_in(forget_sign_in);
    b.on_sign_in_again({
        let ctx = ctx.clone();
        move |password, secret_key, code| {
            let Some(ui) = ctx.app.upgrade() else { return };
            sign_in_again(&ui, Zeroizing::new(password.to_string()), Zeroizing::new(secret_key.to_string()), Zeroizing::new(code.to_string()));
        }
    });
    b.on_account_attention({
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                vault_ui::ask_again(&ui);
            }
        }
    });
    b.on_cancel_setup({
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                ask_to_cancel_setup(&ui);
            }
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
            let v = ui.global::<VaultUi>();
            if v.get_busy() {
                return;
            }
            if let Err(why) = vault_ui::check_new_password(&password, &confirm) {
                v.set_error(why.into());
                return;
            }
            let pending = RefCell::new(Some(Zeroizing::new(password.to_string())));
            let weak = ui.as_weak();
            overlay::show_confirm(&ui, "Replace this device's vault?", CREATE_REPLACE_WARNING, "Create new vault", "Cancel", true, move || {
                let (Some(ui), Some(password)) = (weak.upgrade(), pending.borrow_mut().take()) else { return };
                let v = ui.global::<VaultUi>();
                v.set_password("".into());
                v.set_confirm("".into());
                v.set_error("".into());
                create_local_over_existing(&ui, password, remember, |ui, result| {
                    if let Err(e) = result {
                        ui.global::<VaultUi>().set_error(e.into());
                    }
                });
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
            // What the last address answered says nothing about this one.
            b.set_self_accounts(false);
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
                        let (kind, accounts, text) = match probe {
                            Probe::Reachable(text) => (ProbeKind::Ok, false, text),
                            Probe::Accounts(text) => (ProbeKind::Ok, true, text),
                            Probe::Unreachable(text) => (ProbeKind::Bad, false, text),
                        };
                        b.set_self_accounts(accounts);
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
            let b = ui.global::<AuthBridge>();
            if b.get_cloud_status().busy {
                return;
            }
            if let Err(why) = check_sign_in(&email, &password, &secret_key, &server) {
                b.set_login_refused(why == account::LOGIN_RULE);
                b.set_cloud_status(status(false, why));
                return;
            }
            b.set_cloud_status(status(true, ""));
            let req = CloudSignIn {
                email: email.trim().to_lowercase(),
                password: Zeroizing::new(password.to_string()),
                secret_key: Zeroizing::new(secret_key.to_string()),
                server: server.trim().to_owned(),
                remember,
            };
            cloud_sign_in(&ui, req, signed_in);
        }
    });
    b.on_cloud_totp({
        let ctx = ctx.clone();
        move |code| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let b = ui.global::<AuthBridge>();
            if b.get_totp_status().busy {
                return;
            }
            b.set_totp_status(status(true, ""));
            cloud_verify_totp(&ui, Zeroizing::new(code.to_string()), |ui, result| {
                ui.global::<AuthBridge>().set_totp_status(status_of(&result));
            });
        }
    });
    b.on_paste_add_device_link({
        let ctx = ctx.clone();
        move || {
            let Some(ui) = ctx.app.upgrade() else { return };
            let text = Zeroizing::new(arboard::Clipboard::new().and_then(|mut cb| cb.get_text()).unwrap_or_default());
            match read_add_device_link(&text) {
                Ok(link) => fill_from_link(&ui, link),
                Err(why) => overlay::toast_error(&why),
            }
        }
    });
    let on = |f: fn(&App)| {
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                f(&ui);
            }
        }
    };
    b.on_open_setup_code(on(open_setup_code));
    b.on_setup_code_back(on(leave_setup_code));
    b.on_setup_continue(on(vault_ui::close_lock_screen));
    b.on_read_setup(|text| read_setup(&text));
    b.on_setup_with_code({
        let ctx = ctx.clone();
        move |password, confirm, remember| {
            if let Some(ui) = ctx.app.upgrade() {
                setup_with_code(&ui, Zeroizing::new(password.to_string()), &confirm, remember);
            }
        }
    });
    b.on_copy_secret_key(on(|ui| overlay::copy_secret(&ui.global::<AuthBridge>().get_kit_secret_key(), "Secret Key copied")));
    b.on_save_kit(on(save_kit));
    b.on_kit_saved(on(kit_saved));
    b.on_kit_later(on(|ui| {
        overlay::close_modal(ui);
        vault_ui::close_lock_screen(ui);
    }));
    b.on_go_to_sign_in(on(go_to_sign_in));
    b.on_replace_confirmed({
        let ctx = ctx.clone();
        move || {
            let Some(ui) = ctx.app.upgrade() else { return };
            // The form under the dialog tells how far the setup is.
            if let Some(req) = HELD_SETUP.with(|h| h.borrow_mut().take()) {
                overlay::close_modal(&ui);
                return run_account_setup(&ui, req, true);
            }
            let Some(held) = HELD.with(|h| h.borrow_mut().take()) else { return };
            let b = ui.global::<AuthBridge>();
            b.set_replace_busy(true);
            b.set_cloud_status(status(true, ""));
            run_sign_in(&ui, Held { replacing: true, ..held }, None, |ui, result| {
                ui.global::<AuthBridge>().set_replace_busy(false);
                if ui.global::<Ov>().get_modal() == REPLACE_MODAL {
                    overlay::close_modal(ui);
                }
                signed_in(ui, result);
            });
        }
    });
    b.on_submit_new_password({
        let ctx = ctx.clone();
        move |password, secret_key| {
            let Some(ui) = ctx.app.upgrade() else { return };
            ui.global::<AuthBridge>().set_new_password_status(status(true, ""));
            adopt_new_password(&ui, Zeroizing::new(password.to_string()), &Zeroizing::new(secret_key.to_string()), |ui, result| {
                ui.global::<AuthBridge>().set_new_password_status(status_of(&result));
                if result.is_ok() {
                    if ui.global::<Ov>().get_modal() == NEW_PASSWORD_MODAL {
                        overlay::close_modal(ui);
                    }
                    overlay::toast("This device goes on syncing", None);
                }
            });
        }
    });
    b.on_finish_connecting({
        let ctx = ctx.clone();
        move |password| {
            if let Some(ui) = ctx.app.upgrade() {
                finish_connecting(&ui, Zeroizing::new(password.to_string()), "");
            }
        }
    });
    b.on_finish_with_code({
        let ctx = ctx.clone();
        move |password, code| {
            if let Some(ui) = ctx.app.upgrade() {
                finish_connecting(&ui, Zeroizing::new(password.to_string()), &code);
            }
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
    let held = vault_ui::account_on_device().filter(|_| has_vault);
    let id = device_identity(has_vault, &ui.global::<Prefs>().get_sync_url(), held.as_ref().map(|(account, _)| account));
    let view = |mode| if id.has_vault && id.mode == mode { AuthView::Unlock } else { AuthView::Setup };
    let b = ui.global::<AuthBridge>();
    b.set_device_has_vault(id.has_vault);
    b.set_device_mode(to_slint(id.mode));
    b.set_device_title(id.title.as_str().into());
    b.set_device_sub(id.sub.as_str().into());
    b.set_device_initial(id.title.chars().take(1).flat_map(char::to_uppercase).collect::<String>().into());
    b.set_device_counts(vault_ui::live_counts().map(|c| counts_text(&c)).unwrap_or_default().into());
    let (found, mismatch) = held.as_ref().map_or((false, false), |(_, stored)| (stored.key.is_some(), stored.mismatch));
    b.set_device_account(held.is_some());
    b.set_secret_key_found(found);
    b.set_unlock_needs_key(held.is_some() && !found);
    b.set_unlock_key_mismatch(mismatch);
    b.set_unlock_key_changed(false);
    b.set_unlock_same_account(false);
    b.set_self_accounts(false);
    b.set_probe(ProbeKind::Idle);
    b.set_probe_text("".into());
    b.set_cloud_status(status(false, ""));
    b.set_cloud_unlock_status(status(false, ""));
    b.set_mode(to_slint(id.mode));
    b.set_local_view(view(AuthModeRs::Local));
    b.set_self_view(view(AuthModeRs::SelfHosted));
    b.set_cloud_view(view(AuthModeRs::Cloud));
    b.set_totp_open(false);
    b.set_setup_code_open(false);
    b.set_kit_open(false);
    clear_setup_form(ui);
    if ASKED_TO_SIGN_IN.take() {
        b.set_mode(AuthMode::Cloud);
        b.set_cloud_view(AuthView::Setup);
    }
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

/// What a sign-in from the form or the replace dialog leaves on the lock screen.
fn signed_in(ui: &App, result: Result<CloudNext, String>) {
    let b = ui.global::<AuthBridge>();
    b.set_cloud_status(status_of(&result));
    match result {
        Ok(CloudNext::NeedsTotp { email }) => {
            b.set_totp_email(email.into());
            b.set_totp_status(status(false, ""));
            b.set_totp_open(true);
        }
        Ok(CloudNext::AlreadyHere) => {
            refresh_device(ui);
            b.set_unlock_same_account(true);
        }
        Ok(CloudNext::AsksToReplace | CloudNext::SignedIn) | Err(_) => {}
    }
}

/// Why a Secret Key that was typed cannot be one.
fn read_secret_key(text: &str) -> Result<SecretKey, String> {
    SecretKey::parse(text).map_err(|e| match e {
        SecretKeyError::Format => "That isn't a Secret Key. It starts with A1.".to_owned(),
        SecretKeyError::Checksum => "The Secret Key has a typing mistake. Check it against your Emergency Kit.".to_owned(),
        SecretKeyError::UnsupportedVersion => "This Secret Key was made by a newer version. Update Altor Shell.".to_owned(),
    })
}

/// Signs in to an account and puts its vault on this device. Over another vault the user is asked first.
pub(crate) fn cloud_sign_in(ui: &App, req: CloudSignIn, done: impl FnOnce(&App, Result<CloudNext, String>) + 'static) {
    let secret_key = match read_secret_key(&req.secret_key) {
        Ok(key) => key,
        Err(why) => return done(ui, Err(why)),
    };
    // Replacing a vault with itself would leave its changes that have not synced yet behind.
    if vault_ui::holds_account(&req.email, &req.server) {
        return done(ui, Ok(CloudNext::AlreadyHere));
    }
    let CloudSignIn { email, password, server, remember, .. } = req;
    let held = Held { req: SignIn { login: email, password, secret_key, server, remember }, replacing: false };
    if vault_ui::has_vault() {
        ui.global::<AuthBridge>().set_replace_action(format!("Signing in as {}", held.req.login).into());
        HELD.with(|h| *h.borrow_mut() = Some(held));
        overlay::show_modal(ui, REPLACE_MODAL);
        return done(ui, Ok(CloudNext::AsksToReplace));
    }
    run_sign_in(ui, held, None, done);
}

/// Puts the vault of the account in `req` on this device and opens it, syncing. A vault already here is refused unless
/// `replacing`, which the user confirmed; it stays as `altor.db.bak`.
fn sign_in(ui: &App, req: SignIn, totp: Option<Zeroizing<String>>, replacing: bool, done: impl FnOnce(&App, Result<(), SignInError>) + 'static) {
    let (keys, secrets) = (vault_ui::keychain(), vault_ui::device_secrets());
    // A database without a vault in it is in the way of the new one, and nothing to ask about.
    let replacing = replacing || !vault_ui::has_vault();
    let job = move |db: PathBuf, days: u32| async move {
        let totp = totp.as_ref().map(|t| t.as_str());
        let (session, warning) = account::sign_in(&db, &req, totp, replacing, secrets.as_ref()).await?;
        let swapped = vault_ui::on_blocking_pool(move || {
            let store = Store::open(&db).map_err(|e| format!("Could not open the new vault: {e}"))?;
            store.set_meta(vault_ui::META_REMEMBER_DAYS, &days.to_string()).map_err(|e| e.to_string())?;
            let vault = Vault::unlock_with_secret_key(store.clone(), &req.password, &req.secret_key).map_err(|e| vault_ui::unlock_error(&e))?;
            let forgot = vault_ui::set_remembered(&store, keys.as_ref(), vault.vault_id(), &vault.export_key(), req.remember).err();
            let warning = warning.or(forgot.map(|e| format!("Could not remember the vault on this device: {e}")));
            let session = account::vault_account(&store).map(|a| (a.label, session.token.clone()));
            Ok(Swapped { store, vault, warning, session, stay: false, value: () })
        });
        Ok(swapped.await?)
    };
    vault_ui::swap_vault(ui, job, done);
}

fn run_sign_in(ui: &App, held: Held, code: Option<Zeroizing<String>>, done: impl FnOnce(&App, Result<CloudNext, String>) + 'static) {
    let again = Held { req: held.req.clone(), replacing: held.replacing };
    let (with_code, tab) = (code.is_some(), ui.global::<AuthBridge>().get_mode());
    sign_in(ui, held.req, code, held.replacing, move |ui, result| {
        let b = ui.global::<AuthBridge>();
        let refused = match result {
            Ok(()) => return done(ui, Ok(CloudNext::SignedIn)),
            Err(SignInError::Failed(why)) => {
                // The account's vault may be in place already, only not open: then it is there to unlock.
                if vault_ui::holds_account(&again.req.login, &again.req.server) {
                    refresh_device(ui);
                }
                return done(ui, Err(why));
            }
            Err(SignInError::Refused(e)) => e,
        };
        if matches!(refused, AccountError::TotpRequired) && !with_code {
            // The user went to another tab meanwhile: the code would be asked over something else.
            if b.get_mode() != tab {
                return done(ui, Err("This account also asks for a two-step code. Sign in again.".to_owned()));
            }
            let email = again.req.login.clone();
            HELD.with(|h| *h.borrow_mut() = Some(again));
            return done(ui, Ok(CloudNext::NeedsTotp { email }));
        }
        note_wait(ui, &refused);
        let mut why = account::sign_in_error(&refused, &again.req.server);
        if again.replacing && !with_code && !why.ends_with("unchanged.") {
            why.push_str(" Your current vault is unchanged.");
        }
        // The next code can be tried, unless the user left the step.
        if with_code && b.get_totp_open() {
            HELD.with(|h| *h.borrow_mut() = Some(again));
        }
        done(ui, Err(why));
    });
}

/// The setup link in what the user typed, or the one a code alone makes up with `server` and `login`.
fn setup_link(text: &str, server: &str, login: &str) -> Result<SetupLink, String> {
    let text = text.trim();
    if text.to_ascii_lowercase().starts_with("altor:") {
        let link = SetupLink::parse(text).map_err(|e| match e {
            core_account::LinkError::Format => "That isn't a whole setup link. Copy all of it, from altor:// to the end.".to_owned(),
            other => format!("That setup link can't be used: {other}."),
        })?;
        if !account::is_valid_login(&link.login.trim().to_lowercase()) {
            return Err(format!("That setup link can't be used. {}", account::LOGIN_RULE));
        }
        return Ok(link);
    }
    let (server, login) = (server.trim(), login.trim().to_lowercase());
    if text.is_empty() {
        return Err("Paste the setup link or code.".to_owned());
    }
    if server.is_empty() {
        return Err("Enter the server address.".to_owned());
    }
    if !account::is_valid_login(&login) {
        return Err(if login.is_empty() { "Enter your login.".to_owned() } else { account::LOGIN_RULE.to_owned() });
    }
    Ok(SetupLink { server: server.to_owned(), login, code: Zeroizing::new(text.to_owned()) })
}

/// What the setup form shows about the text typed in it.
fn read_setup(text: &str) -> SetupText {
    if !text.trim().to_ascii_lowercase().starts_with("altor:") {
        return SetupText::default();
    }
    match setup_link(text, "", "") {
        Ok(link) => SetupText {
            link: true,
            cloud: account::is_altor_cloud(&link.server),
            login: link.login.into(),
            host: account::host_of(&link.server).into(),
            problem: "".into(),
        },
        Err(why) => SetupText { problem: why.into(), ..Default::default() },
    }
}

/// "Have a setup code?": the setup form over the tab shown.
fn open_setup_code(ui: &App) {
    let (b, v) = (ui.global::<AuthBridge>(), ui.global::<VaultUi>());
    clear_setup_form(ui);
    v.set_password("".into());
    v.set_confirm("".into());
    if b.get_mode() == AuthMode::Cloud {
        b.set_setup_server(b.get_cloud_server());
        b.invoke_probe_server(b.get_cloud_server());
    } else {
        // Checked already, on the tab.
        b.set_setup_server(v.get_setup_url());
    }
    b.set_setup_code_open(true);
}

/// Back to the tab the setup form was opened from.
fn leave_setup_code(ui: &App) {
    let (b, v) = (ui.global::<AuthBridge>(), ui.global::<VaultUi>());
    // The answer shown on the Self-hosted tab is about its own address.
    if b.get_setup_server() != v.get_setup_url() {
        b.invoke_probe_server(v.get_setup_url());
    }
    b.set_setup_code_open(false);
    clear_setup_form(ui);
    v.set_password("".into());
    v.set_confirm("".into());
}

fn clear_setup_form(ui: &App) {
    let b = ui.global::<AuthBridge>();
    b.set_setup_text("".into());
    b.set_setup_server("".into());
    b.set_setup_login("".into());
    b.set_setup_status(status(false, ""));
    b.set_setup_note("".into());
    b.set_setup_finishing(false);
    b.set_setup_pending("".into());
}

/// Sets an account up with the link or code in the form, in a new vault under `password`. Over another vault the user
/// is asked first, once the server is known to keep accounts; the vault an earlier try of the same setup left is gone on
/// with, after asking when there is something in it: the account gets that too.
fn setup_with_code(ui: &App, password: Zeroizing<String>, confirm: &str, remember: bool) {
    let b = ui.global::<AuthBridge>();
    if b.get_setup_status().busy {
        return;
    }
    b.set_setup_note("".into());
    let link = match setup_link(&b.get_setup_text(), &b.get_setup_server(), &b.get_setup_login()) {
        Ok(link) => link,
        Err(why) => return b.set_setup_status(status(false, &why)),
    };
    if let Err(why) = vault_ui::check_new_password(&password, confirm) {
        return b.set_setup_status(status(false, why));
    }
    if vault_ui::holds_account(&link.login, &link.server) {
        refresh_device(ui);
        return b.set_unlock_same_account(true);
    }
    b.set_setup_host(account::host_of(&link.server).into());
    b.set_setup_status(status(true, ""));
    let req = SetUp { link, password, remember };
    if !vault_ui::has_vault() {
        return run_account_setup(ui, req, false);
    }
    let (store, asked) = (vault_ui::store(), req.clone());
    let job = async move {
        let server = asked.link.server.clone();
        let find = move || store.map_or(Ok(false), |s| account::earlier_setup(&s, &asked.link, &asked.password).map(|earlier| matches!(earlier, Earlier::GoesOn(_))));
        let goes_on = vault_ui::on_blocking_pool(find).await?;
        if !goes_on {
            account::expect_accounts(&server).await.map_err(|e| account::set_up_error(&e, &server))?;
        }
        Ok(goes_on)
    };
    let weak = ui.as_weak();
    vault_ui::run_job(job, move |goes_on: Result<bool, String>| {
        let Some(ui) = weak.upgrade() else { return };
        let b = ui.global::<AuthBridge>();
        match goes_on {
            Ok(true) => {
                let counts = vault_ui::live_counts().unwrap_or_default();
                if !counts.iter().any(|(kind, n)| *n > 0 && kind != KIND_SETTINGS) {
                    return run_account_setup(&ui, req, false);
                }
                b.set_setup_status(status(false, ""));
                let title = format!("Set up {} with this device's vault?", req.link.login);
                let body = format!(
                    "This vault has the Secret Key of an earlier setup of this account, so it is used again instead of a new one. Everything in it ({}) goes to the account and to its other devices.",
                    counts_text(&counts)
                );
                let (held, weak) = (RefCell::new(Some(req)), ui.as_weak());
                return overlay::show_confirm(&ui, &title, &body, "Use this vault", "Cancel", false, move || {
                    if let (Some(ui), Some(req)) = (weak.upgrade(), held.borrow_mut().take()) {
                        run_account_setup(&ui, req, false);
                    }
                });
            }
            Ok(false) => b.set_setup_status(status(false, "")),
            Err(why) => return b.set_setup_status(status(false, &why)),
        }
        b.set_replace_action(format!("Setting up {}", req.link.login).into());
        HELD_SETUP.with(|h| *h.borrow_mut() = Some(req));
        overlay::show_modal(&ui, REPLACE_MODAL);
    });
}

fn run_account_setup(ui: &App, req: SetUp, replacing: bool) {
    let b = ui.global::<AuthBridge>();
    b.set_setup_finishing(false);
    b.set_setup_status(status(true, ""));
    let (keys, secrets, server) = (vault_ui::keychain(), vault_ui::device_secrets(), req.link.server.clone());
    // A database without a vault in it is in the way of the new one, and nothing to ask about.
    let replacing = replacing || !vault_ui::has_vault();
    let weak = ui.as_weak();
    let finishing = move || {
        let _ = weak.upgrade_in_event_loop(|ui| ui.global::<AuthBridge>().set_setup_finishing(true));
    };
    let job = move |db: PathBuf, days: u32| async move {
        let made = account::set_up(&db, &req, replacing, secrets.as_ref(), finishing).await?;
        let swapped = vault_ui::on_blocking_pool(move || {
            let NewAccount { store, vault, session, warning } = made;
            // The server knows this vault by now: what fails here is told, and never undoes the setup.
            let kept = store.set_meta(vault_ui::META_REMEMBER_DAYS, &days.to_string()).map_err(|e| e.to_string());
            let kept = kept.and_then(|()| vault_ui::set_remembered(&store, keys.as_ref(), vault.vault_id(), &vault.export_key(), req.remember));
            let warning = warning.or(kept.err().map(|e| format!("Could not remember the vault on this device: {e}")));
            let (session, pending) = match session {
                Ok(session) => (Some(session), None),
                Err(e) => (None, Some(e)),
            };
            Ok(Swapped { store, vault, warning, session, stay: true, value: pending })
        });
        Ok(swapped.await?)
    };
    vault_ui::swap_vault(ui, job, move |ui, result: Result<Option<AccountError>, SetUpError>| {
        let b = ui.global::<AuthBridge>();
        b.set_setup_note(result.as_ref().err().map_or("", account::set_up_note).into());
        let failed = match result {
            Ok(None) => return show_kit(ui),
            Ok(Some(e)) => {
                b.set_setup_pending(account::setup_pending(&e, &server).into());
                String::new()
            }
            Err(SetUpError::Undone(e) | SetUpError::SetAside(e) | SetUpError::OtherPassword(e) | SetUpError::Kept { error: e, .. }) => account::set_up_error(&e, &server),
            Err(SetUpError::Failed(why)) => why,
        };
        b.set_setup_finishing(false);
        b.set_setup_status(status(false, &failed));
    });
}

/// The server, login and Secret Key of the open vault's account.
fn open_kit() -> Option<(String, String, SecretKey)> {
    let store = vault_ui::store()?;
    vault_ui::with_open_vault(|vault| account::kit_of(&store, vault, vault_ui::device_secrets().as_ref())).flatten()
}

/// A setup went through: its Emergency Kit takes the place of the form, before the lock screen leaves.
fn show_kit(ui: &App) {
    let Some((_, _, key)) = open_kit() else {
        overlay::toast_error("Could not read the Secret Key. Save your Emergency Kit in Settings → Account.");
        return vault_ui::close_lock_screen(ui);
    };
    let b = ui.global::<AuthBridge>();
    b.set_kit_secret_key(key.display().as_str().into());
    b.set_kit_file("".into());
    b.set_kit_error("".into());
    b.set_kit_open(true);
    clear_setup_form(ui);
}

/// `Altor-Emergency-Kit-<login>.pdf`, with the login's characters that every file system takes.
fn kit_file_name(login: &str) -> String {
    let login: String = login.chars().map(|c| if c.is_ascii_alphanumeric() || "._@+-".contains(c) { c } else { '_' }).take(100).collect();
    format!("Altor-Emergency-Kit-{login}.pdf")
}

/// Saves the Emergency Kit of the open vault: at once in the step after a setup, where its Secret Key is on screen
/// anyway; from Settings → Account the master password is asked for first.
fn save_kit(ui: &App) {
    if !ui.global::<AuthBridge>().get_kit_open() {
        return account_settings::ask_password(ui, AccountReveal::DownloadKit);
    }
    match open_kit() {
        Some((server, login, key)) => write_kit(ui, &server, &login, &key),
        None => overlay::toast_error("Could not read the Secret Key of this account."),
    }
}

/// Asks where to save the Emergency Kit made of these and writes it.
pub(crate) fn write_kit(ui: &App, server: &str, login: &str, key: &SecretKey) {
    // The native dialog runs its own loop: nothing is borrowed while it is open.
    let picked = rfd::FileDialog::new()
        .set_title("Save your Emergency Kit")
        .add_filter("PDF", &["pdf"])
        .set_file_name(kit_file_name(login))
        .save_file();
    let Some(path) = picked else { return };
    let days = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| (d.as_secs() / 86_400) as i64);
    let (year, month, day) = files::civil(days);
    let kit = account_kit::emergency_kit_pdf(server, login, key, &format!("{year}-{month:02}-{day:02}"));
    let b = ui.global::<AuthBridge>();
    let saved = std::fs::write(&path, &*kit).is_ok();
    let file = file_name_of(&path);
    match (b.get_kit_open(), saved) {
        (true, true) => {
            b.set_kit_error("".into());
            b.set_kit_file(file.into());
        }
        // Set anew, so that a second failure is seen too.
        (true, false) => {
            b.set_kit_error("".into());
            b.set_kit_error(KIT_NOT_WRITTEN.into());
        }
        (false, true) => overlay::toast(&format!("Saved {file}"), None),
        (false, false) => overlay::toast_error(KIT_NOT_WRITTEN),
    }
}

/// Asks for the Emergency Kit again when the one saved holds an earlier Secret Key.
pub(crate) fn show_kit_reminder(ui: &App) {
    if let Some(Ok(saved)) = vault_ui::with_open_vault(|vault| vault.kit_saved()) {
        ui.global::<AuthBridge>().set_kit_reminder(!saved);
    }
}

/// "I saved it": the reminder goes, and so does the step after a setup.
fn kit_saved(ui: &App) {
    match vault_ui::with_open_vault(|vault| vault.set_kit_saved(true)) {
        Some(Ok(())) => ui.global::<AuthBridge>().set_kit_reminder(false),
        Some(Err(e)) => overlay::toast_error(&format!("Could not note that the kit is saved: {e}")),
        None => overlay::toast_error("The vault is busy. Try again."),
    }
    if ui.get_locked() {
        vault_ui::close_lock_screen(ui);
    }
}

/// Settings → Account → Go to sign-in: the lock screen, on the sign-in of an account.
fn go_to_sign_in(ui: &App) {
    ASKED_TO_SIGN_IN.set(true);
    ui.invoke_lock_vault();
    if !ui.get_locked() {
        ASKED_TO_SIGN_IN.set(false);
    }
}

/// Counts down the wait a server asked for, on every sign-in button.
fn note_wait(ui: &App, e: &AccountError) {
    let AccountError::RateLimited { retry_after } = e else { return };
    let wait = account::sign_in_wait(*retry_after);
    let until = Instant::now() + wait;
    ui.global::<AuthBridge>().set_sign_in_wait(i32::try_from(wait.as_secs()).unwrap_or(i32::MAX));
    let weak = ui.as_weak();
    WAIT_TIMER.with(|t| {
        t.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            let left = until.saturating_duration_since(Instant::now()).as_secs_f32().ceil() as i32;
            if let Some(ui) = weak.upgrade() {
                ui.global::<AuthBridge>().set_sign_in_wait(left);
            }
            if left == 0 {
                WAIT_TIMER.with(Timer::stop);
            }
        });
    });
}

/// Repeats the sign-in that asked for a two-step code, with the code.
pub(crate) fn cloud_verify_totp(ui: &App, code: Zeroizing<String>, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    let Some(held) = HELD.with(|h| h.borrow_mut().take()) else {
        return done(ui, Err("This sign-in has ended. Go back and sign in again.".to_owned()));
    };
    run_sign_in(ui, held, Some(code), |ui, result| done(ui, result.map(drop)));
}

/// Unlocks the account vault this device holds with the Secret Key kept here.
pub(crate) fn cloud_unlock(ui: &App, password: Zeroizing<String>, remember: bool, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    if password.is_empty() {
        return done(ui, Err("Enter your master password.".to_owned()));
    }
    unlock_account(ui, password, None, remember, done);
}

/// [`vault_ui::unlock_account`]; once refused, the Secret Key can be entered too when another device changed it. The key
/// kept here opens the vault only with the earlier password, so the current one would be refused for ever.
fn unlock_account(
    ui: &App,
    password: Zeroizing<String>,
    typed: Option<SecretKey>,
    remember: bool,
    done: impl FnOnce(&App, Result<(), String>) + 'static,
) {
    vault_ui::unlock_account(ui, password, typed, remember, |ui, result| {
        let changed = || vault_ui::store().is_some_and(|s| account::key_changed_elsewhere(&s, vault_ui::device_secrets().as_ref()));
        if result.is_err() && changed() {
            let b = ui.global::<AuthBridge>();
            b.set_unlock_needs_key(true);
            b.set_unlock_key_changed(true);
        }
        done(ui, result);
    });
}

/// Unlocks the account vault this device holds with a Secret Key typed by the user: none kept here fits it, or another
/// device changed it. In that case the field may stay empty, for the earlier password goes with the key kept here.
pub(crate) fn account_unlock_with_key(
    ui: &App,
    password: Zeroizing<String>,
    secret_key: Zeroizing<String>,
    remember: bool,
    done: impl FnOnce(&App, Result<(), String>) + 'static,
) {
    if password.is_empty() {
        return done(ui, Err("Enter your master password.".to_owned()));
    }
    if secret_key.trim().is_empty() && ui.global::<AuthBridge>().get_unlock_key_changed() {
        return unlock_account(ui, password, None, remember, done);
    }
    match read_secret_key(&secret_key) {
        Ok(key) => unlock_account(ui, password, Some(key), remember, done),
        Err(why) => done(ui, Err(why)),
    }
}

/// Shows a prompt of the open account vault.
pub(crate) fn show_prompt(ui: &App, prompt: Prompt) {
    let b = ui.global::<AuthBridge>();
    match prompt {
        Prompt::NewPassword { new_key } => {
            let here = vault_ui::store().is_some_and(|s| vault_ui::with_open_vault(|vault| account::changed_here(&s, vault)) == Some(true));
            b.set_new_password_key_changed(new_key);
            b.set_new_password_changed_here(here);
            b.set_new_password_needs_key(false);
            b.set_new_password_status(status(false, ""));
            show_kit_reminder(ui);
            overlay::show_modal(ui, NEW_PASSWORD_MODAL);
        }
        Prompt::FinishSetup => show_finish(ui, account::FinishFailure::default()),
    }
}

/// Takes over credentials that were changed, so this device goes on syncing. `secret_key`: the new one, which is asked
/// for once the keychain refused it.
pub(crate) fn adopt_new_password(ui: &App, password: Zeroizing<String>, secret_key: &str, done: impl FnOnce(&App, Result<(), String>) + 'static) {
    if password.is_empty() {
        return done(ui, Err("Enter the new master password.".to_owned()));
    }
    // Left empty, the keychain is tried again.
    let typed = match Some(secret_key).filter(|key| !key.trim().is_empty()).map(read_secret_key).transpose() {
        Ok(typed) => typed,
        Err(why) => return done(ui, Err(why)),
    };
    let Some((store, key)) = vault_ui::open_handle() else { return done(ui, Err("The vault is locked.".to_owned())) };
    let secrets = vault_ui::device_secrets();
    let weak = ui.as_weak();
    let job = vault_ui::on_blocking_pool(move || Ok(account::adopt_change(store, &key, &password, typed.as_ref(), secrets.as_ref())));
    vault_ui::run_job(job, move |result: Result<Result<(), AdoptError>, String>| {
        let Some(ui) = weak.upgrade() else { return };
        let result = result.and_then(|adopted| {
            adopted.map_err(|e| match e {
                AdoptError::TypeKey(why) => {
                    ui.global::<AuthBridge>().set_new_password_needs_key(true);
                    why
                }
                AdoptError::Failed(why) => why,
            })
        });
        if result.is_ok() {
            vault_ui::credentials_taken_over(&ui);
        }
        done(&ui, result);
    });
}

fn show_finish(ui: &App, failure: account::FinishFailure) {
    let Some(setup) = vault_ui::unfinished_setup() else { return };
    let b = ui.global::<AuthBridge>();
    b.set_finish_server(account::host_of(&setup.server_url).into());
    if ui.global::<Ov>().get_modal() != FINISH_MODAL {
        overlay::show_modal(ui, FINISH_MODAL);
    }
    show_finish_failure(ui, &failure);
}

fn show_finish_failure(ui: &App, failure: &account::FinishFailure) {
    let b = ui.global::<AuthBridge>();
    b.set_finish_status(status(false, &failure.error));
    b.set_finish_offline(failure.offline);
    b.set_finish_ask_code(failure.ask_code);
    b.set_finish_way_out(failure.way_out);
}

/// The "Finish connecting" prompt's button; `code`: another setup code, or the setup link that holds it ("" = none).
fn finish_connecting(ui: &App, password: Zeroizing<String>, code: &str) {
    let b = ui.global::<AuthBridge>();
    let Some(setup) = vault_ui::unfinished_setup() else {
        return b.set_finish_status(status(false, "There is no setup left to finish."));
    };
    if password.is_empty() {
        return b.set_finish_status(status(false, "Enter your master password."));
    }
    let code = match Some(code).filter(|c| !c.trim().is_empty()).map(|c| account::setup_code(c, &setup)).transpose() {
        Ok(code) => code,
        Err(why) => return b.set_finish_status(status(false, &why)),
    };
    b.set_finish_status(status(true, ""));
    finish_account_setup(ui, password, code, |ui, result| match result {
        Ok(()) => {
            show_finish_failure(ui, &account::FinishFailure::default());
            if ui.global::<Ov>().get_modal() == FINISH_MODAL {
                overlay::close_modal(ui);
            }
        }
        Err(failure) => show_finish_failure(ui, &failure),
    });
}

/// Goes on with the setup of a vault just unlocked with its `password`; only what the user can do something about is
/// put to them.
pub(crate) fn go_on_with_setup(ui: &App, password: Zeroizing<String>) {
    let host = vault_ui::unfinished_setup().map(|s| account::host_of(&s.server_url).to_owned()).unwrap_or_default();
    finish_account_setup(ui, password, None, move |ui, result| match result {
        Ok(()) => {}
        Err(failure) if failure.offline => {
            overlay::toast(&format!("Can't reach {host}. Connecting to it finishes the next time you unlock."), None);
        }
        // Over another dialog it waits in Settings → Account.
        Err(failure) => {
            if ui.global::<Ov>().get_modal().is_empty() {
                show_finish(ui, failure);
            }
        }
    });
}

/// Finishes an account setup whose answer from the server was lost, or sends it again with another setup code.
pub(crate) fn finish_account_setup(
    ui: &App,
    password: Zeroizing<String>,
    code: Option<Zeroizing<String>>,
    done: impl FnOnce(&App, Result<(), account::FinishFailure>) + 'static,
) {
    let failed = |error: String| account::FinishFailure { error, ..Default::default() };
    let (Some((store, key)), Some(setup)) = (vault_ui::open_handle(), vault_ui::unfinished_setup()) else {
        return done(ui, Err(failed("The vault is locked.".to_owned())));
    };
    let (secrets, server) = (vault_ui::device_secrets(), setup.server_url.clone());
    let weak = ui.as_weak();
    let job = async move { account::finish_setup(store, key, &password, code, secrets.as_ref()).await.map_err(SignInError::Refused) };
    vault_ui::run_job(job, move |result| {
        let Some(ui) = weak.upgrade() else { return };
        let result = match result {
            Ok((label, session, warning)) => {
                vault_ui::session_started(&ui, label, session.token);
                overlay::toast(&format!("Connected to {}", account::host_of(&server)), None);
                if let Some(w) = warning {
                    overlay::toast_error(&w);
                }
                Ok(())
            }
            Err(SignInError::Refused(e)) => Err(account::finish_failure(&e, &server)),
            Err(SignInError::Failed(why)) => Err(failed(why)),
        };
        done(&ui, result);
    });
}

/// Gives the unfinished account setup up, once the user confirmed.
fn ask_to_cancel_setup(ui: &App) {
    let Some(setup) = vault_ui::unfinished_setup() else { return };
    let title = format!("Cancel connecting to {}?", account::host_of(&setup.server_url));
    let weak = ui.as_weak();
    overlay::show_confirm(ui, &title, CANCEL_SETUP_WARNING, "Cancel setup", "Keep it", true, move || {
        let (Some(ui), Some(store)) = (weak.upgrade(), vault_ui::store()) else { return };
        match vault_ui::with_open_vault(|vault| core_account::cancel_register(&store, vault)) {
            Some(Ok(())) => {
                vault_ui::restart_sync(&ui);
                overlay::toast("Setup cancelled. This vault stays on this device.", None);
            }
            Some(Err(e)) => overlay::toast_error(&format!("Could not cancel the setup: {e}")),
            None => overlay::toast_error("The vault is busy. Try again."),
        }
    });
}

/// Settings → Account → Sign in again: a new session for the account of the open vault, whose changes then sync. The
/// Secret Key and the two-step code are asked for only once they turn out to be needed.
fn sign_in_again(ui: &App, password: Zeroizing<String>, secret_key: Zeroizing<String>, code: Zeroizing<String>) {
    let b = ui.global::<AuthBridge>();
    if b.get_again_status().busy || b.get_sign_in_wait() > 0 {
        return;
    }
    if password.is_empty() {
        return b.set_again_status(status(false, "Enter your master password."));
    }
    let typed = match Some(&secret_key).filter(|_| b.get_again_needs_key()).map(|k| read_secret_key(k)).transpose() {
        Ok(key) => key,
        Err(why) => return b.set_again_status(status(false, &why)),
    };
    let was_typed = typed.is_some();
    let code = Some(code).filter(|c| b.get_again_needs_code() && !c.is_empty());
    let Some((store, key)) = vault_ui::open_handle() else { return b.set_again_status(status(false, "The vault is locked.")) };
    b.set_again_status(status(true, ""));
    let (secrets, server) = (vault_ui::device_secrets(), b.get_account_server().to_string());
    let weak = ui.as_weak();
    let job = async move {
        account::sign_in_again(store, key, &password, typed, code.as_ref().map(|c| c.as_str()), secrets.as_ref()).await.map_err(SignInError::Refused)
    };
    vault_ui::run_job(job, move |result| {
        let Some(ui) = weak.upgrade() else { return };
        let b = ui.global::<AuthBridge>();
        match result {
            Ok((label, session, warning)) => {
                b.set_again_status(status(false, ""));
                vault_ui::session_started(&ui, label, session.token);
                overlay::toast("Signed in. Your changes are syncing.", None);
                if let Some(w) = warning {
                    overlay::toast_error(&w);
                }
            }
            Err(SignInError::Refused(AccountError::TotpRequired)) => {
                b.set_again_status(status(false, ""));
                b.set_again_needs_code(true);
            }
            Err(SignInError::Refused(e)) => {
                note_wait(&ui, &e);
                // The key was changed elsewhere, or none is kept here: the current one has to be typed.
                if matches!(e, AccountError::WrongSecretKey | AccountError::Vault(altor_shell_core::vault::VaultError::SecretKeyRequired)) {
                    b.set_again_needs_key(true);
                }
                let why = match e {
                    AccountError::WrongSecretKey if !was_typed => {
                        "The Secret Key saved on this device is no longer this account's. Enter the current one.".to_owned()
                    }
                    e => account::sign_in_error(&e, &server),
                };
                b.set_again_status(status(false, &why));
            }
            Err(SignInError::Failed(why)) => b.set_again_status(status(false, &why)),
        }
    });
}

/// Creates a new, empty local vault in place of the one on this device, which stays as `altor.db.bak`, and opens it.
pub(crate) fn create_local_over_existing(
    ui: &App,
    password: Zeroizing<String>,
    remember: bool,
    done: impl FnOnce(&App, Result<(), String>) + 'static,
) {
    let new_password = password.clone();
    let build = move |db: &Path| vault_ui::create_over(db, &new_password);
    vault_ui::open_restored(ui, password, remember, build, |ui, result| done(ui, result.map(drop)));
}

/// Asks `url` whether it is an altor-server, and whether it keeps accounts or takes an access token.
pub(crate) fn probe_server(ui: &App, url: String, done: impl FnOnce(&App, Probe) + 'static) {
    let weak = ui.as_weak();
    let job = async move { Ok::<_, String>(ask_server(&url).await) };
    vault_ui::run_job(job, move |result| {
        if let Some(ui) = weak.upgrade() {
            done(&ui, result.unwrap_or_else(Probe::Unreachable));
        }
    });
}

async fn ask_server(url: &str) -> Probe {
    let asked = Instant::now();
    match core_account::server_info(url).await {
        Ok(ServerMode::Accounts) => Probe::Accounts("altor-server · accounts mode".to_owned()),
        Ok(ServerMode::Token) => Probe::Reachable(format!("altor-server · access-token mode · {} ms", asked.elapsed().as_millis())),
        Err(AccountError::Offline) => Probe::Unreachable("Can't reach this address".to_owned()),
        Err(AccountError::Sync(altor_shell_core::sync::SyncError::InvalidUrl(_))) => {
            Probe::Unreachable("Use an https:// address (http:// only for this computer)".to_owned())
        }
        Err(_) => Probe::Unreachable("This address doesn't answer as an altor-server".to_owned()),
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

/// Reads an add-device link (copied on a signed-in device) from the clipboard text. The error never repeats the text:
/// it may hold a Secret Key.
pub(crate) fn read_add_device_link(text: &str) -> Result<AddDeviceLink, String> {
    let (server, email, key) = core_account::parse_add_device_uri(text).map_err(|e| match e {
        core_account::LinkError::Format => "That isn't an add-device link. Copy it in Settings → Account on a signed-in device.".to_owned(),
        other => format!("That add-device link can't be used: {other}."),
    })?;
    Ok(AddDeviceLink { server, email, secret_key: key.display() })
}

/// Fills the sign-in form of the tab shown.
fn fill_from_link(ui: &App, link: AddDeviceLink) {
    let b = ui.global::<AuthBridge>();
    if b.get_mode() == AuthMode::Cloud {
        b.set_cloud_server(link.server.as_str().into());
    } else {
        let v = ui.global::<VaultUi>();
        if v.get_setup_url() != link.server.as_str() {
            // The link comes from an account server, so the form stays; signing in asks the address itself.
            PROBE_SEQ.with(|s| s.set(s.get() + 1));
            v.set_setup_url(link.server.as_str().into());
            b.set_probe(ProbeKind::Idle);
        }
    }
    b.set_cloud_fill_email(link.email.into());
    b.set_cloud_fill_sk(link.secret_key.as_str().into());
    b.set_cloud_fill_tick(b.get_cloud_fill_tick().wrapping_add(1));
    overlay::toast("Filled the server, login and Secret Key from the add-device link", None);
}

/// What the lock screen shows for this device: no vault (first run), a local vault, the vault of an `account` (on
/// Altor Cloud or on a server of one's own), or a vault synced through the token server at `sync_url` (named by its
/// host).
pub(crate) fn device_identity(has_vault: bool, sync_url: &str, account: Option<&VaultAccount>) -> DeviceIdentity {
    if !has_vault {
        return DeviceIdentity { has_vault, mode: AuthModeRs::Local, title: String::new(), sub: String::new() };
    }
    if let Some(account) = account {
        let mode = if account::is_altor_cloud(&account.server) { AuthModeRs::Cloud } else { AuthModeRs::SelfHosted };
        return DeviceIdentity { has_vault, mode, title: account.login.clone(), sub: account::host_of(&account.server).to_owned() };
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
    DeviceIdentity {
        has_vault,
        mode: AuthModeRs::SelfHosted,
        title: account::host_of(url).to_owned(),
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
pub(crate) mod tests {
    use super::*;
    use crate::account::tests::Server;
    #[cfg(windows)]
    use crate::{
        account::tests::{NEW_PW, PW, account_vault, cheap, label},
        device_secrets::{DeviceSecrets, tests::{MemDeviceSecrets, ON_THIS_THREAD}},
        vault_ui::tests::TempDir,
    };
    #[cfg(windows)]
    use altor_shell_core::{store::Store, vault::Vault};

    #[test]
    fn first_run_has_no_vault_and_opens_on_local() {
        let id = device_identity(false, "https://sync.example.net", None);
        assert!(!id.has_vault);
        assert_eq!(id.mode, AuthModeRs::Local);
    }

    #[test]
    fn a_vault_without_a_sync_server_is_a_local_vault() {
        let id = device_identity(true, "  ", None);
        assert_eq!(id.mode, AuthModeRs::Local);
        assert_eq!(id.title, "Vault on this device");
        assert_eq!(id.sub, "Local only · not synced");
    }

    #[test]
    fn a_synced_vault_is_self_hosted_and_named_by_its_server_host() {
        let id = device_identity(true, "https://sync.example.net/altor/v1", None);
        assert_eq!(id.mode, AuthModeRs::SelfHosted);
        assert_eq!(id.title, "sync.example.net");
        assert_eq!(id.sub, "Self-hosted sync · token saved on this device");
        assert_eq!(device_identity(true, "http://10.0.0.5:8443", None).title, "10.0.0.5:8443");
    }

    #[test]
    fn an_account_vault_opens_on_the_tab_of_its_server_and_is_named_by_its_login() {
        let account = |login: &str, server: &str| VaultAccount { label: format!("{login}@{server}"), login: login.into(), server: server.into() };
        let id = device_identity(true, "https://token.example.net", Some(&account("alice", "https://sync.example.net")));
        assert_eq!((id.mode, id.title.as_str(), id.sub.as_str()), (AuthModeRs::SelfHosted, "alice", "sync.example.net"));
        assert_eq!(device_identity(true, "", Some(&account("tu@altor.dev", account::ALTOR_CLOUD_URL))).mode, AuthModeRs::Cloud);
    }

    #[test]
    fn an_add_device_link_fills_the_form_and_a_refused_one_is_never_repeated() {
        let key = SecretKey::generate().unwrap();
        let uri = core_account::add_device_uri("https://sync.example.net", "alice", &key);
        let link = read_add_device_link(&uri).ok().unwrap();
        assert_eq!((link.server.as_str(), link.email.as_str()), ("https://sync.example.net", "alice"));
        assert_eq!(link.secret_key, key.display());
        for text in [format!("x{}", *uri), key.display().to_string(), String::new()] {
            let why = read_add_device_link(&text).err().unwrap();
            assert!(!why.contains(key.display().as_str()), "{why}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_address_asks_for_an_account_or_for_a_token_as_the_server_keeps_them() {
        let accounts = Server::start(true).await;
        assert!(matches!(ask_server(&accounts.url).await, Probe::Accounts(_)));
        let token = Server::start(false).await;
        assert!(matches!(ask_server(&token.url).await, Probe::Reachable(_)));
        assert!(matches!(ask_server("http://127.0.0.1:9").await, Probe::Unreachable(_)));

        // A server from before servers said which kind they are answers 404 there and takes a token.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut conn, _)) = listener.accept().await {
                let _ = conn.read(&mut [0u8; 4096]).await;
                let _ = conn.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            }
        });
        assert!(matches!(ask_server(&old).await, Probe::Reachable(_)));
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
    fn a_setup_link_tells_whose_account_it_is_and_a_code_alone_has_to_be_told() {
        let text = " altor://setup?server=https%3A%2F%2Fsync.example.net&login=alice&code=9F2K-7QXM-31PD ";
        let read = read_setup(text);
        assert!(read.link && !read.cloud);
        assert_eq!((read.login.as_str(), read.host.as_str()), ("alice", "sync.example.net"));
        // The link decides, whatever the fields of a code hold.
        let link = setup_link(text, "https://other.example.net", "bob").unwrap();
        assert_eq!((link.server.as_str(), link.login.as_str(), link.code.as_str()), ("https://sync.example.net", "alice", "9F2K-7QXM-31PD"));

        assert!(!read_setup("9F2K-7QXM-31PD").link);
        for (server, login) in [("", "alice"), ("https://sync.example.net", ""), ("https://sync.example.net", "alice smith")] {
            assert!(setup_link("9F2K-7QXM-31PD", server, login).is_err(), "{server:?} {login:?}");
        }
        let link = setup_link("9F2K-7QXM-31PD", " https://sync.example.net ", " Alice ").unwrap();
        assert_eq!((link.server.as_str(), link.login.as_str()), ("https://sync.example.net", "alice"));

        assert!(setup_link("altor://setup?server=https%3A%2F%2Fsync.example.net&login=alice%20smith&code=9F2K-7QXM-31PD", "", "").is_err());

        // A link cut short is refused, not taken for a code; and what it holds is not repeated.
        let cut = "altor://setup?server=https%3A%2F%2Fsync.example.net&code=9F2K-7QXM-31PD";
        assert!(!read_setup(cut).problem.is_empty());
        assert!(!setup_link(cut, "https://sync.example.net", "alice").unwrap_err().contains("9F2K"));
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

    // -----------------------------------------------------------------------------------------
    // The lock screen itself, driven through its bridge

    /// Runs `test` on the thread every test that builds the window shares: winit allows one event loop per process.
    #[cfg(windows)]
    pub(crate) fn on_ui_thread(test: impl FnOnce() + Send + 'static) {
        use std::sync::{OnceLock, mpsc};
        type Job = Box<dyn FnOnce() + Send>;
        static JOBS: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
        let jobs = JOBS.get_or_init(|| {
            let (send, receive) = mpsc::channel::<Job>();
            std::thread::spawn(move || receive.into_iter().for_each(|job| job()));
            send
        });
        let (done, result) = mpsc::channel();
        let job = move || drop(done.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(test))));
        jobs.send(Box::new(job)).unwrap();
        if let Err(panic) = result.recv().unwrap() {
            std::panic::resume_unwind(panic);
        }
    }

    #[cfg(windows)]
    pub(crate) fn shared(vault: &vault_ui::VaultCell) -> crate::Shared {
        crate::Shared {
            tabs: Rc::new(RefCell::new(crate::Tabs::new(crate::text_raster::Fonts::load(None), false))),
            ssh: Rc::new(RefCell::new(crate::SshSession::new(vault.clone()))),
            focused: Rc::default(),
            anchor: Rc::default(),
            surface: Rc::default(),
        }
    }

    /// The app started over the vault in `dir`.
    #[cfg(windows)]
    pub(crate) struct Launched {
        pub(crate) ui: App,
        pub(crate) vault: vault_ui::VaultCell,
        pub(crate) ctx: Rc<AppCtx>,
        _runtime: tokio::runtime::Runtime,
    }

    #[cfg(windows)]
    impl Launched {
        pub(crate) fn over(dir: &TempDir, secrets: impl DeviceSecrets + 'static) -> Launched {
            ON_THIS_THREAD.set(Some(std::sync::Arc::new(secrets)));
            let (ui, vault) = (vault_ui::tests::test_app(), vault_ui::VaultCell::default());
            overlay::install(&ui);
            let ctx = AppCtx::new(&ui, &shared(&vault), vault.clone());
            install(&ctx);
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let handle = runtime.handle().clone();
            vault_ui::start(&ui, vault.clone(), Some(dir.path().join("settings.json")), move || Ok(handle.clone()), |_| {});
            refresh_device(&ui);
            Launched { ui, vault, ctx, _runtime: runtime }
        }

        pub(crate) fn is_open(&self) -> bool {
            self.vault.borrow().is_some()
        }

        /// Runs the event loop until `idle` says that the work started is over.
        pub(crate) fn wait(&self, idle: impl Fn(&App) -> bool + 'static) {
            let (weak, deadline) = (self.ui.as_weak(), Instant::now() + Duration::from_secs(60));
            let poll = Timer::default();
            poll.start(TimerMode::Repeated, Duration::from_millis(10), move || {
                if weak.upgrade().is_none_or(|ui| idle(&ui)) || Instant::now() > deadline {
                    slint::quit_event_loop().unwrap();
                }
            });
            slint::run_event_loop_until_quit().unwrap();
            assert!(Instant::now() < deadline, "the work never ended");
        }

        /// Unlocks the account vault as its view does; the error shown.
        pub(crate) fn unlock_account(&self, password: &str, secret_key: Option<&str>) -> String {
            let b = self.ui.global::<AuthBridge>();
            match secret_key {
                Some(key) => b.invoke_account_unlock_with_key(password.into(), key.into(), false),
                None => b.invoke_unlock(AuthMode::SelfHosted, password.into(), false),
            }
            self.wait(|ui| !ui.global::<AuthBridge>().get_cloud_unlock_status().busy);
            b.get_cloud_unlock_status().error.to_string()
        }
    }

    #[cfg(windows)]
    impl Drop for Launched {
        fn drop(&mut self) {
            self.vault.borrow_mut().take();
            vault_ui::tests::drop_gate();
            ON_THIS_THREAD.set(None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_new_vault_can_be_created_over_the_one_on_this_device() {
        on_ui_thread(|| {
            let dir = TempDir::new();
            drop(Vault::create(Store::open(&dir.db()).unwrap(), PW, cheap()).unwrap());
            let app = Launched::over(&dir, MemDeviceSecrets::default());

            app.ui.global::<AuthBridge>().invoke_create_local(NEW_PW.into(), NEW_PW.into(), false);
            assert_eq!(app.ui.global::<Ov>().get_modal(), "confirm", "the user is asked first");
            assert!(!app.is_open());
            app.ui.global::<Ov>().invoke_modal_accept();
            app.wait(|ui| !ui.global::<VaultUi>().get_busy());

            assert_eq!(app.ui.global::<VaultUi>().get_error(), "");
            assert!(app.is_open());
            drop(app);
            Vault::unlock(Store::open(&dir.db()).unwrap(), NEW_PW).unwrap();
            Vault::unlock(Store::open(&dir.path().join("altor.db.bak")).unwrap(), PW).unwrap();
        });
    }

    #[cfg(windows)]
    #[test]
    fn a_setup_asks_to_replace_the_vault_only_when_it_can_and_may_do_so() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let server = runtime.block_on(Server::start(true));
            let (alice, bob) = (server.invite("alice"), server.invite("bob"));
            let dir = TempDir::new();
            let store = Store::open(&dir.db()).unwrap();
            let mut vault = Vault::create(store.clone(), PW, altor_shell_core::vault::KdfParams::default()).unwrap();
            let submit = |app: &Launched, server: &str, login: &str, code: &str, password: &str| {
                let b = app.ui.global::<AuthBridge>();
                b.set_setup_text(code.into());
                b.set_setup_server(server.into());
                b.set_setup_login(login.into());
                b.invoke_setup_with_code(password.into(), password.into(), false);
                app.wait(|ui| !ui.global::<AuthBridge>().get_setup_status().busy);
                let modal = app.ui.global::<Ov>().get_modal();
                app.ui.global::<Ov>().set_modal("".into());
                (modal.to_string(), b.get_setup_status().error.to_string())
            };

            let app = Launched::over(&dir, MemDeviceSecrets::default());
            let (modal, error) = submit(&app, "http://127.0.0.1:9", "alice", &alice.code, NEW_PW);
            assert_eq!(modal, "", "the server cannot be reached");
            assert_ne!(error, "");
            assert_eq!(submit(&app, &alice.server, "alice", &alice.code, NEW_PW), (REPLACE_MODAL.to_owned(), String::new()));
            drop(app);

            // Left unfinished, under the password of that time.
            let mistyped = SetupLink { code: Zeroizing::new("not-the-code".into()), ..bob.clone() };
            let device = account::this_device(None);
            let sent = core_account::register(&server.url, &mistyped, &store, &mut vault, PW, &device, |_: &SecretKey| Ok(()));
            assert!(runtime.block_on(sent).is_err());
            vault.put(crate::account::tests::host("web")).unwrap();
            drop(vault);
            let app = Launched::over(&dir, MemDeviceSecrets::default());
            let (modal, error) = submit(&app, &alice.server, "alice", &alice.code, NEW_PW);
            assert_eq!(modal, "", "its Secret Key must not go out of sight");
            assert!(error.contains("isn't finished"), "{error}");
            drop(app);

            // Given up, then set up again: the account would get what is in the vault.
            core_account::cancel_register(&store, &Vault::unlock(store.clone(), PW).unwrap()).unwrap();
            let app = Launched::over(&dir, MemDeviceSecrets::default());
            assert_eq!(submit(&app, &bob.server, "bob", &bob.code, PW).0, "confirm");
            assert!(app.ui.global::<Ov>().get_modal_body().contains("1 host"));
        });
    }

    /// The vault of `alice` at `db`, which this device opens with `old`; another device has since changed its password
    /// to `NEW_PW` and its Secret Key to `new`.
    #[cfg(windows)]
    fn changed_elsewhere(db: &Path, old: &SecretKey, new: &SecretKey) {
        let store = account_vault(db, old);
        let vault = Vault::unlock_with_secret_key(store.clone(), PW, old).unwrap();
        let change = vault.prepare_credentials(PW, Some(old), NEW_PW, new, cheap()).unwrap();
        let current = store.vault_row().unwrap().unwrap();
        assert!(store.set_pending_vault(&change.row, current.updated_at).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn a_vault_whose_password_and_secret_key_changed_elsewhere_opens_with_the_new_ones_or_the_earlier_ones() {
        on_ui_thread(|| {
            let (old, new) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
            let new_text = new.display();
            for (password, secret_key) in [(NEW_PW, new_text.as_str()), (PW, "")] {
                let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
                changed_elsewhere(&dir.db(), &old, &new);
                secrets.add_secret_key(&label(), &old).unwrap();
                let app = Launched::over(&dir, secrets);
                let b = app.ui.global::<AuthBridge>();
                assert!(!b.get_unlock_needs_key(), "the password alone is asked for at first");

                assert_ne!(app.unlock_account(NEW_PW, None), "");
                assert!(!app.is_open());
                assert!(b.get_unlock_needs_key(), "the new Secret Key can be entered");

                assert_eq!(app.unlock_account(password, Some(secret_key)), "");
                assert!(app.is_open());
            }
        });
    }

    #[cfg(windows)]
    #[test]
    fn a_mistyped_password_does_not_ask_for_a_secret_key_that_nobody_changed() {
        on_ui_thread(|| {
            let (dir, secrets, key) = (TempDir::new(), MemDeviceSecrets::default(), SecretKey::generate().unwrap());
            account_vault(&dir.db(), &key);
            secrets.add_secret_key(&label(), &key).unwrap();
            let app = Launched::over(&dir, secrets);
            assert_ne!(app.unlock_account("mistyped", None), "");
            assert!(!app.ui.global::<AuthBridge>().get_unlock_needs_key());
        });
    }
}

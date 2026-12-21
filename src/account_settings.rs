//! Settings → Account of a signed-in vault: its devices, the Secret Key behind the master password, changing how to sign
//! in, and signing out.
//!
//! What the master password opened is on screen only while its dialog is open. Work answers late: an answer for a
//! dialog that was closed, or for a vault that was locked or replaced meanwhile, shows nothing.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use altor_shell_core::account::{self as core_account, AccountError, DeviceRecord};
use altor_shell_core::secret_key::SecretKey;
use altor_shell_core::store::Store;
use altor_shell_core::sync::SyncError;
use altor_shell_core::vault::KEY_LEN;
use slint::{ComponentHandle, Image, Model, ModelRc, Timer, VecModel};
use zeroize::Zeroizing;

use crate::account::{Change, NewKit, Revealed, SignInError, TwoStepWork};
use crate::app_ctx::AppCtx;
use crate::device_secrets::DeviceSecrets;
use crate::{AccountDevice, AccountReveal, AccountUi, App, AuthBridge, AuthStatus, DevicesState, Ov, TwoStep, account, account_kit, auth_ui, overlay, vault_ui};

/// Modal ids of the dialogs in `ui/account-settings.slint`.
pub(crate) const PASSWORD_MODAL: &str = "account-reveal";
pub(crate) const KEY_MODAL: &str = "account-secret-key";
pub(crate) const ADD_DEVICE_MODAL: &str = "account-add-device";
pub(crate) const CHANGE_PASSWORD_MODAL: &str = "account-change-password";
pub(crate) const CHANGE_KEY_MODAL: &str = "account-change-key";
pub(crate) const TWO_STEP_ON_MODAL: &str = "account-two-step-on";
pub(crate) const TWO_STEP_OFF_MODAL: &str = "account-two-step-off";
const MODALS: [&str; 7] = [PASSWORD_MODAL, KEY_MODAL, ADD_DEVICE_MODAL, CHANGE_PASSWORD_MODAL, CHANGE_KEY_MODAL, TWO_STEP_ON_MODAL, TWO_STEP_OFF_MODAL];
/// The dialog that asked has faded out by then: the system's file dialog holds up everything drawn under it.
const FILE_DIALOG_AFTER: Duration = Duration::from_millis(250);
const REVOKE_WARNING: &str = "That device is signed out at once and stops syncing. This can't wipe data already on it. If it's lost, also change your master password and Secret Key.";
pub(crate) const KEY_UNSURE: &str = "A new Secret Key was sent from this device, but your server hasn't confirmed it. This is the earlier key: if the change went through, it no longer signs in. Sync, then look again, or change the Secret Key once more.";
const SIGN_OUT_WARNING: &str = "This device stops syncing. Your vault stays unlocked here, your data is kept, and your Secret Key stays saved on this device. Offline changes sync after you sign in again.";

thread_local! {
    /// Number of the dialog open now, moved on whenever one opens or closes.
    static DIALOG: Cell<u64> = const { Cell::new(0) };
    /// Number of the latest request for the devices.
    static DEVICES: Cell<u64> = const { Cell::new(0) };
    /// The add-device link of the code shown.
    static LINK: RefCell<Option<Zeroizing<String>>> = const { RefCell::new(None) };
    /// The Emergency Kit a change of the Secret Key just made.
    static NEW_KIT: RefCell<Option<NewKit>> = const { RefCell::new(None) };
    /// The key an authenticator is being set up with, as it is copied.
    static TWO_STEP_KEY: RefCell<Option<Zeroizing<String>>> = const { RefCell::new(None) };
    /// A change of how to sign in is on its way. It outlives its dialog, so no second one starts beside it.
    static CHANGING: Cell<bool> = const { Cell::new(false) };
}

fn next(counter: &'static std::thread::LocalKey<Cell<u64>>) -> u64 {
    counter.set(counter.get() + 1);
    counter.get()
}

pub(crate) fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let a = ui.global::<AccountUi>();
    let on = |f: fn(&App)| {
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                f(&ui);
            }
        }
    };
    a.on_load_devices(on(load_devices));
    a.on_sign_out(on(ask_to_sign_out));
    a.on_copy_secret_key(on(|ui| overlay::copy_secret(&ui.global::<AccountUi>().get_secret_key(), "Secret Key copied")));
    a.on_copy_link(|| {
        if let Some(link) = LINK.with(|l| l.borrow().clone()) {
            overlay::copy_secret(&link, "Link copied");
        }
    });
    a.on_dialog_changed(on(|ui| {
        if !MODALS.contains(&ui.global::<Ov>().get_modal().as_str()) {
            forget(ui);
        }
    }));
    a.on_ask_password({
        let ctx = ctx.clone();
        move |what| {
            if let Some(ui) = ctx.app.upgrade() {
                ask_password(&ui, what);
            }
        }
    });
    a.on_submit_password({
        let ctx = ctx.clone();
        move |password| {
            if let Some(ui) = ctx.app.upgrade() {
                submit_password(&ui, Zeroizing::new(password.to_string()));
            }
        }
    });
    a.on_change_password(on(open_change_password));
    a.on_change_secret_key(on(|ui| open(ui, CHANGE_KEY_MODAL)));
    a.on_set_up_two_step(on(open_two_step));
    a.on_turn_off_two_step(on(|ui| open(ui, TWO_STEP_OFF_MODAL)));
    a.on_save_new_kit(on(|ui| {
        // Taken out: the file dialog runs its own loop, in which this may be forgotten.
        if let Some(kit) = NEW_KIT.with(|k| k.borrow().clone()) {
            auth_ui::write_kit(ui, &kit.server, &kit.login, &kit.key);
        }
    }));
    a.on_copy_two_step_key(|| {
        if let Some(key) = TWO_STEP_KEY.with(|k| k.borrow().clone()) {
            overlay::copy_secret(&key, "Key copied");
        }
    });
    let secret = |text: slint::SharedString| Zeroizing::new(text.to_string());
    let weak = ui.as_weak();
    a.on_submit_new_password(move |old, new, confirm, others| {
        if let Some(ui) = weak.upgrade() {
            submit_new_password(&ui, secret(old), secret(new), &secret(confirm), others);
        }
    });
    let weak = ui.as_weak();
    a.on_submit_new_key(move |password, others| {
        if let Some(ui) = weak.upgrade() {
            submit_new_key(&ui, secret(password), others);
        }
    });
    let weak = ui.as_weak();
    a.on_start_two_step(move |password| {
        if let Some(ui) = weak.upgrade() {
            start_two_step(&ui, secret(password));
        }
    });
    let weak = ui.as_weak();
    a.on_confirm_two_step(move |code| {
        if let Some(ui) = weak.upgrade() {
            confirm_two_step(&ui, &secret(code));
        }
    });
    let weak = ui.as_weak();
    a.on_disable_two_step(move |password, code| {
        if let Some(ui) = weak.upgrade() {
            disable_two_step(&ui, secret(password), &secret(code));
        }
    });
    a.on_revoke({
        let ctx = ctx.clone();
        move |id, name| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let (weak, id, shown) = (ui.as_weak(), id.to_string(), name.to_string());
            overlay::show_confirm(&ui, &format!("Revoke \"{name}\"?"), REVOKE_WARNING, "Revoke device", "Cancel", true, move || {
                if let Some(ui) = weak.upgrade() {
                    revoke(&ui, &id, &shown);
                }
            });
        }
    });
}

/// The vault locked: nothing of its account stays on screen.
pub(crate) fn vault_locked(ui: &App) {
    forget(ui);
    forget_devices(ui);
}

// ---------------------------------------------------------------------------------------------
// The Secret Key

/// Drops what the master password opened, and the answer still awaited.
fn forget(ui: &App) {
    next(&DIALOG);
    let a = ui.global::<AccountUi>();
    a.set_secret_key("".into());
    a.set_server("".into());
    a.set_login("".into());
    a.set_qr(Image::default());
    a.set_reveal_status(AuthStatus::default());
    a.set_change_status(AuthStatus::default());
    a.set_change_unsure(false);
    a.set_key_note("".into());
    a.set_two_step_key("".into());
    LINK.with(|l| l.borrow_mut().take());
    NEW_KIT.with(|k| k.borrow_mut().take());
    TWO_STEP_KEY.with(|k| k.borrow_mut().take());
}

pub(crate) fn ask_password(ui: &App, what: AccountReveal) {
    forget(ui);
    ui.global::<AccountUi>().set_reveal(what);
    overlay::show_modal(ui, PASSWORD_MODAL);
}

fn submit_password(ui: &App, password: Zeroizing<String>) {
    let a = ui.global::<AccountUi>();
    if a.get_reveal_status().busy {
        return;
    }
    let failed = |ui: &App, why: &str| ui.global::<AccountUi>().set_reveal_status(AuthStatus { busy: false, error: why.into() });
    if password.is_empty() {
        return failed(ui, "Enter your master password.");
    }
    let Some((store, key)) = vault_ui::open_handle() else { return failed(ui, "The vault is locked.") };
    a.set_reveal_status(AuthStatus { busy: true, error: "".into() });
    let (asked, vault, secrets) = (DIALOG.get(), vault_ui::vault_id(), vault_ui::device_secrets());
    let weak = ui.as_weak();
    let job = vault_ui::on_blocking_pool(move || account::reveal_secret_key(&store, &key, &password, secrets.as_ref()));
    vault_ui::run_job(job, move |result: Result<_, String>| {
        let Some(ui) = weak.upgrade() else { return };
        if DIALOG.get() != asked || vault_ui::vault_id() != vault || ui.global::<Ov>().get_modal() != PASSWORD_MODAL {
            return;
        }
        match result {
            Ok(revealed) => show(&ui, revealed),
            Err(why) => failed(&ui, &why),
        }
    });
}

/// Shows or saves what the master password was asked for.
fn show(ui: &App, revealed: Revealed) {
    let Revealed { server, login, key, unsure } = revealed;
    let a = ui.global::<AccountUi>();
    a.set_reveal_status(AuthStatus::default());
    a.set_key_note(if unsure { KEY_UNSURE } else { "" }.into());
    match a.get_reveal() {
        AccountReveal::ViewKey => {
            a.set_secret_key(key.display().as_str().into());
            overlay::show_modal(ui, KEY_MODAL);
        }
        AccountReveal::AddDevice => {
            let link = core_account::add_device_uri(&server, &login, &key);
            a.set_qr(Image::from_rgb8(account_kit::qr_image(&link)));
            a.set_server(server.into());
            a.set_login(login.into());
            a.set_secret_key(key.display().as_str().into());
            LINK.with(|l| *l.borrow_mut() = Some(link));
            overlay::show_modal(ui, ADD_DEVICE_MODAL);
        }
        AccountReveal::DownloadKit if unsure => {
            let (weak, vault) = (ui.as_weak(), vault_ui::vault_id());
            overlay::show_confirm(ui, "Your new Secret Key isn't confirmed", KEY_UNSURE, "Download anyway", "Cancel", false, move || {
                if let Some(ui) = weak.upgrade() {
                    save_kit_soon(&ui, vault.clone(), server.clone(), login.clone(), key.clone());
                }
            });
        }
        AccountReveal::DownloadKit => {
            overlay::close_modal(ui);
            save_kit_soon(ui, vault_ui::vault_id(), server, login, key);
        }
    }
}

fn save_kit_soon(ui: &App, vault: Option<String>, server: String, login: String, key: SecretKey) {
    let weak = ui.as_weak();
    Timer::single_shot(FILE_DIALOG_AFTER, move || {
        // Locked meanwhile, or another vault: this kit is not asked for any more.
        if let Some(ui) = weak.upgrade().filter(|_| vault_ui::vault_id() == vault) {
            auth_ui::write_kit(&ui, &server, &login, &key);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Devices

/// The list belongs to a session that is over, or to a vault that is locked.
pub(crate) fn forget_devices(ui: &App) {
    next(&DEVICES);
    let a = ui.global::<AccountUi>();
    a.set_devices(ModelRc::default());
    a.set_devices_state(DevicesState::Loading);
    a.set_two_step(TwoStep::Checking);
}

/// "Windows · last seen 2 days ago · 198.51.100.24".
fn device_detail(device: &DeviceRecord) -> String {
    let platform = match device.platform.as_str() {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        "ios" => "iOS",
        "android" => "Android",
        other => other,
    };
    let seen = format!("last seen {}", vault_ui::ago(vault_ui::now_ms() - device.last_seen_at));
    [platform, &seen, device.last_ip.as_deref().unwrap_or_default()].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" · ")
}

/// Asks the server for the account's devices. A list already shown stays until the answer is here.
fn load_devices(ui: &App) {
    let Some(session) = vault_ui::account_session() else { return };
    let (asked, vault) = (next(&DEVICES), vault_ui::vault_id());
    let a = ui.global::<AccountUi>();
    if a.get_devices_state() != DevicesState::Shown {
        a.set_devices_state(DevicesState::Loading);
    }
    let weak = ui.as_weak();
    let job = async move { core_account::devices(&session).await.map_err(SignInError::Refused) };
    vault_ui::run_job(job, move |result| {
        let Some(ui) = weak.upgrade() else { return };
        if DEVICES.get() != asked || vault_ui::vault_id() != vault {
            return;
        }
        let a = ui.global::<AccountUi>();
        match result {
            Ok(mut devices) => {
                devices.sort_by_key(|d| (!d.current, std::cmp::Reverse(d.last_seen_at)));
                // One being revoked is still busy: this list may come from before the server's answer.
                let revoking: Vec<_> = a.get_devices().iter().filter(|d| d.revoking).map(|d| d.id).collect();
                let rows = devices.iter().map(|d| AccountDevice {
                    id: d.id.as_str().into(),
                    name: d.name.as_str().into(),
                    detail: device_detail(d).into(),
                    current: d.current,
                    revoking: revoking.iter().any(|id| *id == d.id),
                });
                a.set_devices(ModelRc::new(VecModel::from_iter(rows)));
                a.set_devices_state(DevicesState::Shown);
                match devices.iter().find(|d| d.current).and_then(|d| d.two_step) {
                    Some(on) => a.set_two_step(if on { TwoStep::On } else { TwoStep::Off }),
                    // The server does not tell; what this app turned on or off itself still holds.
                    None if a.get_two_step() == TwoStep::Checking => a.set_two_step(TwoStep::Unknown),
                    None => {}
                }
            }
            Err(e) => {
                note_ended(&e);
                a.set_devices_state(DevicesState::Failed);
                if a.get_two_step() == TwoStep::Checking {
                    a.set_two_step(TwoStep::Unknown);
                }
            }
        }
    });
}

/// This device was revoked: the next sync cycle signs it out, so it runs now.
fn note_ended(e: &SignInError) {
    if matches!(e, SignInError::Refused(AccountError::Sync(SyncError::Unauthorized))) {
        vault_ui::sync_now();
    }
}

fn set_revoking(ui: &App, id: &str, revoking: bool) {
    let devices = ui.global::<AccountUi>().get_devices();
    if let Some((row, device)) = devices.iter().enumerate().find(|(_, d)| d.id == id) {
        devices.set_row_data(row, AccountDevice { revoking, ..device });
    }
}

/// Signs the device `id` out of the account, once the user confirmed.
fn revoke(ui: &App, id: &str, name: &str) {
    let Some(session) = vault_ui::account_session() else { return };
    set_revoking(ui, id, true);
    let (weak, vault, id, name) = (ui.as_weak(), vault_ui::vault_id(), id.to_owned(), name.to_owned());
    let (server, revoked) = (session.url.clone(), id.clone());
    let job = async move { core_account::revoke_device(&session, &revoked).await.map_err(SignInError::Refused) };
    vault_ui::run_job(job, move |result| {
        let Some(ui) = weak.upgrade() else { return };
        if vault_ui::vault_id() != vault {
            return;
        }
        match result {
            // Not found: it is signed out already.
            Ok(()) | Err(SignInError::Refused(AccountError::Sync(SyncError::Http { status: 404, .. }))) => {
                set_revoking(&ui, &id, false);
                overlay::toast(&format!("{name} is signed out"), None);
                load_devices(&ui);
            }
            Err(e) => {
                set_revoking(&ui, &id, false);
                note_ended(&e);
                let why = match e {
                    SignInError::Refused(e @ (AccountError::Offline | AccountError::RateLimited { .. })) => account::sign_in_error(&e, &server),
                    SignInError::Refused(e) => format!("The server refused: {e}."),
                    SignInError::Failed(why) => why,
                };
                overlay::toast_error(&format!("Couldn't revoke {name}. {why}"));
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Changing how to sign in

fn open(ui: &App, modal: &str) {
    forget(ui);
    overlay::show_modal(ui, modal);
}

/// Also what Settings → Security opens for the vault of an account: its server has to take the new password first.
pub(crate) fn open_change_password(ui: &App) {
    open(ui, CHANGE_PASSWORD_MODAL);
}

fn open_two_step(ui: &App) {
    let who = if account::is_altor_cloud(&ui.global::<AuthBridge>().get_account_server()) { "contact Altor Cloud support" } else { "ask your server's admin" };
    let lost = format!("There are no recovery codes. If you lose your phone, {who}: only they can turn this off.");
    ui.global::<AccountUi>().set_two_step_lost(lost.into());
    open(ui, TWO_STEP_ON_MODAL);
}

fn refuse(ui: &App, why: &str) {
    ui.global::<AccountUi>().set_change_status(AuthStatus { busy: false, error: why.into() });
}

/// Where the answer to a change finds the app.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asker {
    /// The dialog that asked is still open.
    Dialog,
    /// It is gone, by closing or by locking the vault.
    Closed,
}

/// Runs `job` for the dialog open now, on a handle of its own of the open vault. `done` is not told when another vault
/// was opened meanwhile. Nothing is started while an earlier change is on its way.
fn run<T, F>(ui: &App, job: impl FnOnce(Handle) -> F, done: impl FnOnce(&App, Asker, Result<T, SignInError>) + 'static)
where
    T: Send + 'static,
    F: Future<Output = Result<T, AccountError>> + Send + 'static,
{
    if CHANGING.get() {
        return refuse(ui, "An earlier change is still being sent. Wait a moment, then try again.");
    }
    let Some((store, key)) = vault_ui::open_handle() else { return refuse(ui, "The vault is locked.") };
    CHANGING.set(true);
    ui.global::<AccountUi>().set_change_status(AuthStatus { busy: true, error: "".into() });
    let (asked, modal, vault, weak) = (DIALOG.get(), ui.global::<Ov>().get_modal(), vault_ui::vault_id(), ui.as_weak());
    let job = job(Handle { store, key, session: vault_ui::held_session(), secrets: vault_ui::device_secrets() });
    vault_ui::run_job(async move { job.await.map_err(SignInError::Refused) }, move |result| {
        CHANGING.set(false);
        let Some(ui) = weak.upgrade() else { return };
        let now = vault_ui::vault_id();
        if now.is_some() && now != vault {
            return;
        }
        let there = now.is_some() && DIALOG.get() == asked;
        let asker = if there && ui.global::<Ov>().get_modal() == modal { Asker::Dialog } else { Asker::Closed };
        if there {
            ui.global::<AccountUi>().set_change_status(AuthStatus::default());
        }
        if let Err(e) = &result {
            note_ended(e);
        }
        done(&ui, asker, result);
    });
}

/// What the work of [`run`] opens the vault with.
struct Handle {
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    session: account::HeldSession,
    secrets: Arc<dyn DeviceSecrets>,
}

fn submit_new_password(ui: &App, old: Zeroizing<String>, new: Zeroizing<String>, confirm: &str, sign_out_others: bool) {
    if old.is_empty() {
        return refuse(ui, "Enter your current master password.");
    }
    if let Err(why) = vault_ui::check_new_password(&new, confirm) {
        return refuse(ui, why);
    }
    send_change(ui, Change { password: old, new_password: Some(new), sign_out_others });
}

fn submit_new_key(ui: &App, password: Zeroizing<String>, sign_out_others: bool) {
    if password.is_empty() {
        return refuse(ui, "Enter your master password.");
    }
    send_change(ui, Change { password, new_password: None, sign_out_others });
}

fn send_change(ui: &App, change: Change) {
    let (new_key, others) = (change.new_password.is_none(), change.sign_out_others);
    let job = move |h: Handle| async move { account::change_credentials(h.store, h.key, h.session, change, h.secrets.as_ref()).await };
    run(ui, job, move |ui, asker, result| {
        let e = match result {
            Ok(kit) => return changed(ui, asker, kit, others),
            Err(e) => e,
        };
        let failure = account::change_failure(&e, new_key);
        if failure.unsure {
            // Brings what the server holds now, which the next unlock takes over.
            vault_ui::sync_now();
        }
        if asker == Asker::Dialog {
            ui.global::<AccountUi>().set_change_unsure(failure.unsure);
            refuse(ui, &failure.text);
        } else {
            overlay::toast_error(&failure.brief);
        }
    });
}

/// The server and this device have the change. The new Secret Key of `kit` is shown only by the dialog that asked for it.
fn changed(ui: &App, asker: Asker, kit: Option<NewKit>, others: bool) {
    if vault_ui::vault_id().is_some() {
        vault_ui::credentials_taken_over(ui);
        if others {
            load_devices(ui);
        }
    }
    match kit {
        None => {
            if asker == Asker::Dialog {
                overlay::close_modal(ui);
            }
            let rest = if others {
                "Other devices are signed out and need it to sign in again."
            } else {
                "Other devices keep working; they'll ask for the new password next time they unlock."
            };
            overlay::toast(&format!("Password changed. {rest}"), None);
        }
        Some(kit) if asker == Asker::Dialog => {
            let a = ui.global::<AccountUi>();
            a.set_key_note(kit.not_kept.as_deref().map(key_not_kept).unwrap_or_default().into());
            a.set_secret_key(kit.key.display().as_str().into());
            NEW_KIT.with(|k| *k.borrow_mut() = Some(kit));
        }
        Some(NewKit { not_kept: Some(_), .. }) => overlay::toast_error("Secret Key changed, but not saved here. Save the new kit in Settings → Account."),
        Some(_) => overlay::toast("Secret Key changed. Save the new Emergency Kit in Settings → Account.", None),
    }
}

pub(crate) fn key_not_kept(why: &str) -> String {
    format!("Your server has this key now, but this device couldn't save it to its keychain ({why}). Save the new Emergency Kit before you close this: this device may ask you for the key after the next unlock.")
}

fn start_two_step(ui: &App, password: Zeroizing<String>) {
    if password.is_empty() {
        return refuse(ui, "Enter your master password.");
    }
    let job = |h: Handle| async move {
        let enrolment = account::enroll_two_step(h.store, h.key, h.session, password, h.secrets.as_ref()).await?;
        let code = account_kit::qr_image(&enrolment.uri);
        Ok((enrolment.secret, code))
    };
    run(ui, job, |ui, asker, result| {
        let a = ui.global::<AccountUi>();
        if let Err(SignInError::Refused(AccountError::TotpEnabled)) = &result {
            a.set_two_step(TwoStep::On);
        }
        if asker == Asker::Closed {
            // Nothing is on yet, and the key is worth nothing without its dialog.
            return;
        }
        match result {
            Ok((secret, code)) => {
                a.set_qr(Image::from_rgb8(code));
                a.set_two_step_key(in_fours(&secret).as_str().into());
                TWO_STEP_KEY.with(|k| *k.borrow_mut() = Some(secret));
            }
            Err(e) => refuse(ui, &account::two_step_error(&e, TwoStepWork::Enroll)),
        }
    });
}

/// A key in groups of four, to be typed by hand.
pub(crate) fn in_fours(key: &str) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(key.len() * 2));
    for (at, c) in key.chars().enumerate() {
        if at > 0 && at % 4 == 0 {
            text.push(' ');
        }
        text.push(c);
    }
    text
}

fn confirm_two_step(ui: &App, code: &str) {
    let Some(code) = account::two_step_code(code) else { return refuse(ui, "Enter the 6 digits your app shows.") };
    let job = |h: Handle| async move { account::confirm_two_step(h.store, h.key, h.session, code, h.secrets.as_ref()).await };
    run(ui, job, |ui, asker, result| two_step_done(ui, asker, result, TwoStepWork::Confirm));
}

fn disable_two_step(ui: &App, password: Zeroizing<String>, code: &str) {
    if password.is_empty() {
        return refuse(ui, "Enter your master password.");
    }
    let Some(code) = account::two_step_code(code) else { return refuse(ui, "Enter the 6 digits your app shows.") };
    let job = |h: Handle| async move { account::disable_two_step(h.store, h.key, h.session, password, code, h.secrets.as_ref()).await };
    run(ui, job, |ui, asker, result| two_step_done(ui, asker, result, TwoStepWork::Disable));
}

fn two_step_done(ui: &App, asker: Asker, result: Result<(), SignInError>, work: TwoStepWork) {
    let (state, said) = match work {
        TwoStepWork::Disable => (TwoStep::Off, "Two-step verification is off"),
        _ => (TwoStep::On, "Two-step verification is on"),
    };
    let open = vault_ui::vault_id().is_some();
    match result {
        Ok(()) => {
            if open {
                ui.global::<AccountUi>().set_two_step(state);
            }
            if asker == Asker::Dialog {
                overlay::close_modal(ui);
            }
            overlay::toast(said, None);
        }
        Err(e) => {
            match e {
                SignInError::Refused(AccountError::TotpEnabled) if open => ui.global::<AccountUi>().set_two_step(TwoStep::On),
                SignInError::Failed(_) | SignInError::Refused(AccountError::Unconfirmed) if open => {
                    // The page may be wrong about it now.
                    ui.global::<AccountUi>().set_two_step(TwoStep::Checking);
                    load_devices(ui);
                }
                _ => {}
            }
            let why = account::two_step_error(&e, work);
            if asker == Asker::Dialog { refuse(ui, &why) } else { overlay::toast_error(&why) }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Signing out

fn ask_to_sign_out(ui: &App) {
    let title = format!("Sign out of {}?", ui.global::<AuthBridge>().get_account_login());
    let weak = ui.as_weak();
    overlay::show_confirm(ui, &title, SIGN_OUT_WARNING, "Sign out", "Cancel", false, move || {
        if let Some(ui) = weak.upgrade() {
            sign_out(&ui);
        }
    });
}

/// Signs this device out. That works without the server too, which is told once; the user hears when it was not.
fn sign_out(ui: &App) {
    let session = vault_ui::account_session();
    if vault_ui::sign_out(ui) {
        overlay::toast("Signed out on this device", None);
    }
    let Some(session) = session else { return };
    let job = async move { core_account::logout(&session).await.map_err(SignInError::Refused) };
    vault_ui::run_job(job, |result| {
        if result.is_err() {
            overlay::toast("The server couldn't be told that this device signed out. Revoke it from another device if you give it away.", None);
        }
    });
}

#[cfg(all(test, windows))]
mod tests {
    use altor_shell_core::account::META_ACCOUNT;
    use altor_shell_core::store::RawRow;
    use altor_shell_core::vault::{ItemData, Vault};

    use super::*;
    use crate::account::tests::{PW, Server, account_vault, first_device, host, second_device};
    use crate::auth_ui::tests::{Launched, on_ui_thread};
    use crate::device_secrets::tests::MemDeviceSecrets;
    use crate::device_secrets::account_label;
    use crate::vault_ui::tests::TempDir;
    use crate::{AccountState, Prefs};

    /// A server nobody answers for.
    const UNREACHABLE: &str = "http://127.0.0.1:9";

    fn wait_for(app: &Launched, after: Duration) {
        let until = std::time::Instant::now() + after;
        app.wait(move |_| std::time::Instant::now() >= until);
    }

    /// The open vault of `alice`, signed in to a server that cannot be reached.
    fn signed_in(dir: &TempDir) -> (Launched, std::sync::Arc<dyn DeviceSecrets>, String, SecretKey) {
        signed_in_with(dir, MemDeviceSecrets::default())
    }

    fn signed_in_with(dir: &TempDir, secrets: impl DeviceSecrets + 'static) -> (Launched, std::sync::Arc<dyn DeviceSecrets>, String, SecretKey) {
        let key = SecretKey::generate().unwrap();
        let label = account_label("alice", UNREACHABLE).unwrap();
        account_vault(&dir.db(), &key).set_meta(META_ACCOUNT, &label).unwrap();
        secrets.add_secret_key(&label, &key).unwrap();
        secrets.set_session(&label, "a-session").unwrap();
        let app = Launched::over(dir, secrets);
        install(&app.ctx);
        assert_eq!(app.unlock_account(PW, None), "");
        app.wait(|ui| !ui.get_locked());
        assert_eq!(app.ui.global::<AuthBridge>().get_account_state(), AccountState::SignedIn);
        (app, vault_ui::device_secrets(), label, key)
    }

    #[test]
    fn a_page_opened_offline_offers_to_retry_the_devices_when_sync_then_fails() {
        on_ui_thread(|| {
            let dir = TempDir::new();
            let (app, ..) = signed_in(&dir);
            let (p, a) = (app.ui.global::<Prefs>(), app.ui.global::<AccountUi>());
            app.wait(|ui| ui.global::<Prefs>().get_sync_label() == "Offline");
            p.set_section(6);
            app.ui.set_settings_shown(true);
            // The page asks for the devices itself, which it only does in a window that is drawn.
            app.ui.show().unwrap();
            wait_for(&app, Duration::from_millis(300));
            assert_eq!(a.get_devices_state(), DevicesState::Loading);

            p.set_sync_label("Error".into());
            app.wait(|ui| ui.global::<AccountUi>().get_devices_state() == DevicesState::Failed);
            app.ui.hide().unwrap();
        });
    }

    #[test]
    fn signing_out_without_a_connection_keeps_the_vault_open_and_openable_with_the_password_alone() {
        on_ui_thread(|| {
            let dir = TempDir::new();
            let (app, secrets, label, key) = signed_in(&dir);
            app.ui.global::<AccountUi>().invoke_sign_out();
            assert!(secrets.session(&label).unwrap().is_some(), "the user is asked first");
            app.ui.global::<Ov>().invoke_modal_accept();

            assert!(secrets.session(&label).unwrap().is_none());
            assert_eq!(app.ui.global::<AuthBridge>().get_account_state(), AccountState::SignedOut);
            assert!(!app.ui.global::<Prefs>().get_sync_on());
            assert!(app.is_open());
            assert_eq!(secrets.secret_keys(&label).unwrap()[0].id(), key.id());

            app.ui.invoke_lock_vault();
            assert!(!app.is_open());
            assert_eq!(app.unlock_account(PW, None), "");
            assert!(app.is_open());
            assert_eq!(app.ui.global::<AuthBridge>().get_account_state(), AccountState::SignedOut, "and it stays signed out");
        });
    }

    /// A keychain that does not remove anything.
    #[derive(Default)]
    struct KeepsAll(MemDeviceSecrets);

    impl DeviceSecrets for KeepsAll {
        fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>, String> {
            self.0.read(service, account)
        }
        fn write(&self, service: &str, account: &str, value: &str) -> Result<(), String> {
            self.0.write(service, account, value)
        }
        fn remove(&self, _: &str, _: &str) -> Result<(), String> {
            Err("keychain unavailable".into())
        }
    }

    #[test]
    fn a_device_that_signed_out_stays_signed_out_although_the_keychain_kept_the_session() {
        on_ui_thread(|| {
            let dir = TempDir::new();
            let (app, _, label, _) = signed_in_with(&dir, KeepsAll::default());
            let state = |app: &Launched| app.ui.global::<AuthBridge>().get_account_state();
            let open_again = |app: &Launched| {
                app.ui.invoke_lock_vault();
                assert_eq!(app.unlock_account(PW, None), "");
            };
            app.ui.global::<AccountUi>().invoke_sign_out();
            app.ui.global::<Ov>().invoke_modal_accept();
            assert_eq!(state(&app), AccountState::SignedOut);
            open_again(&app);
            assert_eq!(state(&app), AccountState::SignedOut);

            // Until the user signs in again.
            vault_ui::session_started(&app.ui, label, Zeroizing::new("a-new-session".into()));
            assert_eq!(state(&app), AccountState::SignedIn);
            open_again(&app);
            assert_eq!(state(&app), AccountState::SignedIn);
        });
    }

    #[test]
    fn an_edit_from_another_device_survives_sync_being_cut_off_and_the_next_edit_here() {
        type Stop = fn(&App);
        let stops: [Stop; 3] = [sign_out, vault_ui::restart_sync, vault_ui::stop_sync];
        for stop in stops {
            for late in [false, true] {
                on_ui_thread(move || {
                    let (dir, elsewhere) = (TempDir::new(), TempDir::new());
                    let (app, _, _, _) = signed_in(&dir);
                    let web = host("web");
                    app.vault.borrow_mut().as_mut().unwrap().put(web.clone()).unwrap();
                    let (store, key) = vault_ui::open_handle().unwrap();

                    // The other device moves the host to another address.
                    store.snapshot_to(&elsewhere.db()).unwrap();
                    let theirs = Store::open(&elsewhere.db()).unwrap();
                    let mut vault = Vault::unlock_with_key(theirs.clone(), &key).unwrap();
                    let mut moved = web.clone();
                    let ItemData::Host(h) = &mut moved.data else { unreachable!() };
                    h.address = "10.0.0.9".into();
                    vault.put(moved).unwrap();
                    let row = RawRow { rev: 7, dirty: false, ..theirs.row(&web.id).unwrap().unwrap() };

                    // A pull writes it, and is cut off before it says so; or a write already under way lands afterwards.
                    if !late {
                        store.apply_remote(&row).unwrap();
                    }
                    stop(&app.ui);
                    if late {
                        store.apply_remote(&row).unwrap();
                        wait_for(&app, Duration::from_millis(600));
                    }

                    // Here the host gets another name.
                    let mut renamed = app.vault.borrow().as_ref().unwrap().get(&web.id).unwrap().unwrap().clone();
                    let ItemData::Host(h) = &mut renamed.data else { unreachable!() };
                    h.label = "renamed".into();
                    app.vault.borrow_mut().as_mut().unwrap().put(renamed).unwrap();
                    let kept = Vault::unlock_with_key(store, &key).unwrap();
                    let ItemData::Host(h) = &kept.get(&web.id).unwrap().unwrap().data else { unreachable!() };
                    assert_eq!((h.label.as_str(), h.address.as_str()), ("renamed", "10.0.0.9"));
                });
            }
        }
    }

    #[test]
    fn a_secret_key_on_screen_goes_when_its_dialog_closes_or_the_vault_locks() {
        on_ui_thread(|| {
            let dir = TempDir::new();
            let (app, _, _, key) = signed_in(&dir);
            let (a, ov) = (app.ui.global::<AccountUi>(), app.ui.global::<Ov>());
            for (what, modal) in [(AccountReveal::ViewKey, KEY_MODAL), (AccountReveal::AddDevice, ADD_DEVICE_MODAL)] {
                for lock in [false, true] {
                    a.invoke_ask_password(what);
                    a.invoke_submit_password("not the password".into());
                    app.wait(|ui| !ui.global::<AccountUi>().get_reveal_status().busy);
                    assert_ne!(a.get_reveal_status().error, "");
                    assert_eq!((a.get_secret_key().as_str(), ov.get_modal().as_str()), ("", PASSWORD_MODAL));

                    a.invoke_submit_password(PW.into());
                    app.wait(|ui| !ui.global::<AccountUi>().get_reveal_status().busy);
                    assert_eq!((a.get_secret_key().as_str(), ov.get_modal().as_str()), (key.display().as_str(), modal));
                    assert_eq!(a.get_qr().size().width > 0, modal == ADD_DEVICE_MODAL);

                    if lock {
                        app.ui.invoke_lock_vault();
                    } else {
                        ov.set_modal("".into());
                        wait_for(&app, Duration::from_millis(100));
                    }
                    assert_eq!((a.get_secret_key().as_str(), ov.get_modal().as_str()), ("", ""));
                    assert_eq!(a.get_qr().size().width, 0);
                    assert!(LINK.with(|l| l.borrow().is_none()));
                    if lock {
                        assert_eq!(app.unlock_account(PW, None), "");
                    }
                }
            }
        });
    }

    #[test]
    fn a_secret_key_that_arrives_after_the_vault_locked_or_the_dialog_closed_is_not_shown() {
        on_ui_thread(|| {
            for lock in [true, false] {
                let dir = TempDir::new();
                let (app, _, _, _) = signed_in(&dir);
                let (a, ov) = (app.ui.global::<AccountUi>(), app.ui.global::<Ov>());
                a.invoke_ask_password(AccountReveal::ViewKey);
                a.invoke_submit_password(PW.into());
                assert!(a.get_reveal_status().busy);
                if lock {
                    app.ui.invoke_lock_vault();
                } else {
                    // Closed and opened again: the password has to be entered again too.
                    ov.set_modal("".into());
                    a.invoke_ask_password(AccountReveal::ViewKey);
                }
                wait_for(&app, Duration::from_millis(700));
                assert_eq!(a.get_secret_key(), "");
                assert_eq!(ov.get_modal(), if lock { "" } else { PASSWORD_MODAL });
            }
        });
    }

    #[test]
    fn a_revoked_device_leaves_the_list_and_is_signed_out_with_its_vault_kept() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let (dir, other) = (TempDir::new(), TempDir::new());
            let (secrets, other_secrets) = (MemDeviceSecrets::default(), MemDeviceSecrets::default());
            let (server, session) = runtime.block_on(async {
                let server = Server::start(true).await;
                let (_, vault, session, key) = first_device(&dir, &server.invite("alice"), &secrets).await;
                drop(vault);
                second_device(&other, &server, "alice", &key, &other_secrets).await;
                (server, session)
            });
            let label = account_label("alice", &server.url).unwrap();
            let other_session = altor_shell_core::account::AccountSession { token: other_secrets.session(&label).unwrap().unwrap(), ..session };

            let app = Launched::over(&dir, secrets);
            install(&app.ctx);
            assert_eq!(app.unlock_account(PW, None), "");
            let a = app.ui.global::<AccountUi>();
            a.invoke_load_devices();
            app.wait(|ui| ui.global::<AccountUi>().get_devices_state() != DevicesState::Loading);
            let devices: Vec<AccountDevice> = a.get_devices().iter().collect();
            assert_eq!(devices.iter().map(|d| d.current).collect::<Vec<_>>(), [true, false]);

            a.invoke_revoke(devices[1].id.clone(), devices[1].name.clone());
            assert_eq!(runtime.block_on(core_account::devices(&other_session)).unwrap().len(), 2, "the user is asked first");
            app.ui.global::<Ov>().invoke_modal_accept();
            app.wait(|ui| ui.global::<AccountUi>().get_devices().row_count() == 1);
            assert!(a.get_devices().row_data(0).unwrap().current);

            let refused = runtime.block_on(core_account::devices(&other_session));
            assert!(matches!(refused, Err(AccountError::Sync(SyncError::Unauthorized))), "the device is signed out");
            let keys = other_secrets.secret_keys(&label).unwrap();
            Vault::unlock_with_secret_key(Store::open(&other.db()).unwrap(), PW, &keys[0]).unwrap();
        });
    }

    /// The open vault of `alice`, signed in to a server of its own.
    fn on_server(dir: &TempDir, runtime: &tokio::runtime::Runtime) -> (Launched, Server, String, SecretKey) {
        on_server_with(dir, runtime, MemDeviceSecrets::default())
    }

    fn on_server_with(dir: &TempDir, runtime: &tokio::runtime::Runtime, secrets: impl DeviceSecrets + 'static) -> (Launched, Server, String, SecretKey) {
        let (server, key) = runtime.block_on(async {
            let server = Server::start(true).await;
            let (_, vault, _, key) = first_device(dir, &server.invite("alice"), &secrets).await;
            vault.set_kit_saved(true).unwrap();
            (server, key)
        });
        let app = Launched::over(dir, secrets);
        install(&app.ctx);
        assert_eq!(app.unlock_account(PW, None), "");
        app.wait(|ui| !ui.get_locked());
        let label = account_label("alice", &server.url).unwrap();
        (app, server, label, key)
    }

    #[test]
    fn a_new_secret_key_is_shown_by_the_dialog_that_asked_and_stored_also_when_that_is_gone() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            for gone in ["", "closed", "locked"] {
                let dir = TempDir::new();
                let (app, _server, label, old) = on_server(&dir, &runtime);
                let (a, b, ov) = (app.ui.global::<AccountUi>(), app.ui.global::<AuthBridge>(), app.ui.global::<Ov>());
                assert!(!b.get_kit_reminder());
                a.invoke_change_secret_key();
                a.invoke_submit_new_key(PW.into(), true);
                assert!(a.get_change_status().busy);
                match gone {
                    "closed" => ov.set_modal("".into()),
                    "locked" => app.ui.invoke_lock_vault(),
                    _ => {}
                }
                app.wait(|_| !CHANGING.get());

                let kept = vault_ui::device_secrets().secret_keys(&label).unwrap();
                assert_ne!(kept[0].id(), old.id(), "{gone}");
                assert!(!a.get_change_status().busy);
                if gone.is_empty() {
                    assert_eq!((a.get_secret_key().as_str(), ov.get_modal().as_str()), (kept[0].display().as_str(), CHANGE_KEY_MODAL));
                    app.ui.invoke_lock_vault();
                }
                assert_eq!((a.get_secret_key().as_str(), ov.get_modal().as_str()), ("", ""), "{gone}");
                assert!(NEW_KIT.with(|k| k.borrow().is_none()));
                if gone == "locked" || gone.is_empty() {
                    assert_eq!(app.unlock_account(PW, None), "");
                    app.wait(|ui| !ui.get_locked());
                }
                assert!(b.get_kit_reminder(), "the kit saved before holds the old key: {gone}");
            }
        });
    }

    /// A keychain that can always be read, and that stops taking anything new, or anything at all, when it is told to.
    #[derive(Default)]
    struct Stubborn {
        kept: MemDeviceSecrets,
        refuses: std::sync::Arc<std::sync::Mutex<Refuses>>,
    }

    #[derive(Clone, Copy, Default, PartialEq)]
    enum Refuses {
        #[default]
        Nothing,
        AnythingNew,
        Everything,
    }

    impl DeviceSecrets for Stubborn {
        fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>, String> {
            self.kept.read(service, account)
        }
        fn write(&self, service: &str, account: &str, value: &str) -> Result<(), String> {
            let known = self.kept.read(service, account)?.is_some_and(|held| held.as_str() == value);
            match *self.refuses.lock().unwrap() {
                Refuses::Nothing => self.kept.write(service, account, value),
                Refuses::AnythingNew if known => Ok(()),
                _ => Err("keychain is read-only".into()),
            }
        }
        fn remove(&self, service: &str, account: &str) -> Result<(), String> {
            self.kept.remove(service, account)
        }
    }

    /// Whether a new device can sign in to `alice`'s account with `key`.
    fn signs_in(runtime: &tokio::runtime::Runtime, server: &Server, key: &str) -> bool {
        let secret_key = SecretKey::parse(key).unwrap();
        let req = account::SignIn { login: "alice".into(), password: Zeroizing::new(PW.into()), secret_key, server: server.url.clone(), remember: false };
        runtime.block_on(account::sign_in(&TempDir::new().db(), &req, None, false, &MemDeviceSecrets::default())).is_ok()
    }

    #[test]
    fn a_secret_key_is_not_changed_when_the_keychain_takes_nothing() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let (dir, secrets) = (TempDir::new(), Stubborn::default());
            let refuses = secrets.refuses.clone();
            let (app, server, _, old) = on_server_with(&dir, &runtime, secrets);
            let a = app.ui.global::<AccountUi>();
            *refuses.lock().unwrap() = Refuses::Everything;
            a.invoke_change_secret_key();
            a.invoke_submit_new_key(PW.into(), true);
            app.wait(|_| !CHANGING.get());

            assert!(signs_in(&runtime, &server, &old.display()), "the server still has the old key");
            assert_eq!((a.get_secret_key().as_str(), a.get_change_unsure()), ("", false));
            assert!(a.get_change_status().error.contains("Nothing was changed"), "{}", a.get_change_status().error);
        });
    }

    /// Changes the Secret Key of the open vault while the keychain does not take the new one; the key the dialog shows.
    fn change_a_key_nothing_keeps(app: &Launched, refuses: &std::sync::Mutex<Refuses>) -> String {
        let a = app.ui.global::<AccountUi>();
        *refuses.lock().unwrap() = Refuses::AnythingNew;
        a.invoke_change_secret_key();
        a.invoke_submit_new_key(PW.into(), true);
        app.wait(|_| !CHANGING.get());
        a.get_secret_key().into()
    }

    #[test]
    fn a_new_secret_key_the_keychain_did_not_take_is_shown_and_handed_out_from_then_on() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let (dir, secrets) = (TempDir::new(), Stubborn::default());
            let refuses = secrets.refuses.clone();
            let (app, server, _, old) = on_server_with(&dir, &runtime, secrets);
            let (a, b, ov) = (app.ui.global::<AccountUi>(), app.ui.global::<AuthBridge>(), app.ui.global::<Ov>());
            let shown = change_a_key_nothing_keeps(&app, &refuses);
            assert_eq!(ov.get_modal(), CHANGE_KEY_MODAL);
            assert_ne!(shown, "");
            assert!(signs_in(&runtime, &server, &shown) && !signs_in(&runtime, &server, &old.display()));
            assert!(b.get_kit_reminder(), "the kit saved before holds the old key");
            // Signing in again on this very device uses it too, although the keychain has only the old one.
            let (store, key) = vault_ui::open_handle().unwrap();
            runtime.block_on(account::sign_in_again(store, key, PW, None, None, vault_ui::device_secrets().as_ref())).unwrap();

            a.invoke_ask_password(AccountReveal::ViewKey);
            a.invoke_submit_password(PW.into());
            app.wait(|ui| !ui.global::<AccountUi>().get_reveal_status().busy);
            assert_eq!(a.get_secret_key().as_str(), shown);
        });
    }

    #[test]
    fn a_change_finished_in_the_prompt_after_unlocking_brings_the_kit_reminder_back() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let (dir, secrets) = (TempDir::new(), Stubborn::default());
            let refuses = secrets.refuses.clone();
            let (app, _server, label, old) = on_server_with(&dir, &runtime, secrets);
            change_a_key_nothing_keeps(&app, &refuses);
            app.wait(|_| vault_ui::store().unwrap().pending_vault().unwrap().is_some());
            app.ui.invoke_lock_vault();
            assert_eq!(app.unlock_account(PW, None), "", "the old key still opens this device");
            app.wait(|ui| ui.global::<Ov>().get_modal() == "account-new-password");

            *refuses.lock().unwrap() = Refuses::Nothing;
            app.ui.global::<AuthBridge>().invoke_submit_new_password(PW.into(), "".into());
            app.wait(|ui| ui.global::<Ov>().get_modal() == "");
            assert_ne!(vault_ui::device_secrets().secret_keys(&label).unwrap()[0].id(), old.id());
            assert!(app.ui.global::<AuthBridge>().get_kit_reminder());
        });
    }

    #[test]
    fn typing_the_new_secret_key_gets_the_user_through_while_the_keychain_takes_nothing() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let (dir, secrets) = (TempDir::new(), Stubborn::default());
            let refuses = secrets.refuses.clone();
            let (app, _server, _, old) = on_server_with(&dir, &runtime, secrets);
            let (b, ov) = (app.ui.global::<AuthBridge>(), app.ui.global::<Ov>());
            let new = change_a_key_nothing_keeps(&app, &refuses);
            app.ui.invoke_lock_vault();
            assert_eq!(app.unlock_account(PW, None), "");
            app.wait(|ui| ui.global::<Ov>().get_modal() == "account-new-password");
            let submit = |key: &str| {
                b.invoke_submit_new_password(PW.into(), key.into());
                app.wait(|ui| !ui.global::<AuthBridge>().get_new_password_status().busy);
            };
            submit("");
            assert!(b.get_new_password_needs_key());
            submit(&old.display());
            assert_eq!(ov.get_modal(), "account-new-password", "the earlier key does not finish it");
            submit(&new);
            assert_eq!(ov.get_modal(), "");

            // The change is finished: from now on the vault opens with the new key only, which the user types.
            app.ui.invoke_lock_vault();
            assert_ne!(app.unlock_account(PW, None), "");
            assert_eq!(app.unlock_account(PW, Some(&new)), "");
            app.wait(|ui| !ui.get_locked());
            assert!(!b.get_kit_reminder(), "the user has it written down");
        });
    }

    #[test]
    fn the_key_of_an_authenticator_goes_when_its_dialog_closes_or_the_vault_locks() {
        on_ui_thread(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let dir = TempDir::new();
            let (app, _server, _, _) = on_server(&dir, &runtime);
            let (a, ov) = (app.ui.global::<AccountUi>(), app.ui.global::<Ov>());
            for lock in [false, true] {
                a.invoke_set_up_two_step();
                a.invoke_start_two_step("not the password".into());
                app.wait(|ui| !ui.global::<AccountUi>().get_change_status().busy);
                assert_eq!(a.get_two_step_key(), "");
                assert_ne!(a.get_change_status().error, "");

                a.invoke_start_two_step(PW.into());
                app.wait(|ui| !ui.global::<AccountUi>().get_change_status().busy);
                assert_ne!(a.get_two_step_key(), "");
                assert!(a.get_qr().size().width > 0);

                if lock {
                    app.ui.invoke_lock_vault();
                } else {
                    ov.set_modal("".into());
                    wait_for(&app, Duration::from_millis(100));
                }
                assert_eq!((a.get_two_step_key().as_str(), a.get_qr().size().width), ("", 0));
                assert!(TWO_STEP_KEY.with(|k| k.borrow().is_none()));
            }
        });
    }
}

//! Settings → Account of a signed-in vault: its devices, the Secret Key behind the master password, and signing out.
//!
//! What the master password opened is on screen only while its dialog is open. Work answers late: an answer for a
//! dialog that was closed, or for a vault that was locked or replaced meanwhile, shows nothing.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::account::{self as core_account, AccountError, DeviceRecord};
use altor_shell_core::secret_key::SecretKey;
use altor_shell_core::sync::SyncError;
use slint::{ComponentHandle, Image, Model, ModelRc, Timer, VecModel};
use zeroize::Zeroizing;

use crate::account::SignInError;
use crate::app_ctx::AppCtx;
use crate::{AccountDevice, AccountReveal, AccountUi, App, AuthBridge, AuthStatus, DevicesState, Ov, account, account_kit, auth_ui, overlay, vault_ui};

/// Modal ids of the dialogs in `ui/account-settings.slint`.
pub(crate) const PASSWORD_MODAL: &str = "account-reveal";
pub(crate) const KEY_MODAL: &str = "account-secret-key";
pub(crate) const ADD_DEVICE_MODAL: &str = "account-add-device";
/// The dialog that asked has faded out by then: the system's file dialog holds up everything drawn under it.
const FILE_DIALOG_AFTER: Duration = Duration::from_millis(250);
const REVOKE_WARNING: &str = "That device is signed out at once and stops syncing. This can't wipe data already on it. If it's lost, also change your master password and Secret Key.";
const SIGN_OUT_WARNING: &str = "This device stops syncing. Your vault stays unlocked here, your data is kept, and your Secret Key stays saved on this device. Offline changes sync after you sign in again.";

thread_local! {
    /// Number of the dialog open now, moved on whenever one opens or closes.
    static DIALOG: Cell<u64> = const { Cell::new(0) };
    /// Number of the latest request for the devices.
    static DEVICES: Cell<u64> = const { Cell::new(0) };
    /// The add-device link of the code shown.
    static LINK: RefCell<Option<Zeroizing<String>>> = const { RefCell::new(None) };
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
        if ![PASSWORD_MODAL, KEY_MODAL, ADD_DEVICE_MODAL].contains(&ui.global::<Ov>().get_modal().as_str()) {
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
    LINK.with(|l| l.borrow_mut().take());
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
            Ok((server, login, key)) => show(&ui, &server, &login, key),
            Err(why) => failed(&ui, &why),
        }
    });
}

/// Shows or saves what the master password was asked for.
fn show(ui: &App, server: &str, login: &str, key: SecretKey) {
    let a = ui.global::<AccountUi>();
    a.set_reveal_status(AuthStatus::default());
    match a.get_reveal() {
        AccountReveal::ViewKey => {
            a.set_secret_key(key.display().as_str().into());
            overlay::show_modal(ui, KEY_MODAL);
        }
        AccountReveal::AddDevice => {
            let link = core_account::add_device_uri(server, login, &key);
            a.set_qr(Image::from_rgb8(account_kit::qr_image(&link)));
            a.set_server(server.into());
            a.set_login(login.into());
            a.set_secret_key(key.display().as_str().into());
            LINK.with(|l| *l.borrow_mut() = Some(link));
            overlay::show_modal(ui, ADD_DEVICE_MODAL);
        }
        AccountReveal::DownloadKit => {
            overlay::close_modal(ui);
            let (weak, vault, server, login) = (ui.as_weak(), vault_ui::vault_id(), server.to_owned(), login.to_owned());
            Timer::single_shot(FILE_DIALOG_AFTER, move || {
                // Locked meanwhile, or another vault: this kit is not asked for any more.
                if let Some(ui) = weak.upgrade().filter(|_| vault_ui::vault_id() == vault) {
                    auth_ui::write_kit(&ui, &server, &login, &key);
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Devices

/// The list belongs to a session that is over, or to a vault that is locked.
pub(crate) fn forget_devices(ui: &App) {
    next(&DEVICES);
    let a = ui.global::<AccountUi>();
    a.set_devices(ModelRc::default());
    a.set_devices_state(DevicesState::Loading);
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
            }
            Err(e) => {
                note_ended(&e);
                a.set_devices_state(DevicesState::Failed);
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
    use altor_shell_core::store::{RawRow, Store};
    use altor_shell_core::vault::{ItemData, Vault};

    use super::*;
    use crate::account::tests::{PW, Server, account_vault, first_device, host, second_device};
    use crate::auth_ui::tests::{Launched, on_ui_thread};
    use crate::device_secrets::tests::MemDeviceSecrets;
    use crate::device_secrets::{DeviceSecrets, account_label};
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
}

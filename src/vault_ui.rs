//! The vault gate: the first-run Create screen, the Unlock screen, "Remember on this device" through the OS keychain,
//! changing the master password, and Lock.
//!
//! The open vault lives on the UI thread only. Key derivation runs on a worker thread and its result comes back
//! through the event loop. Lock drops the open vault (its key and decrypted items are zeroized) and shows the Unlock
//! screen; terminals, SSH connections and forwards are not touched and keep running behind it.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use altor_shell_core::settings as core_settings;
use altor_shell_core::store::{self, Store};
use altor_shell_core::vault::{KEY_LEN, KIND_FORWARD, KIND_HOST, KIND_KEY, KdfParams, UnlockedVault, Vault, VaultError};
use slint::{ComponentHandle, Weak};
use zeroize::Zeroizing;

use crate::{App, Ov, VaultUi, overlay};

/// The open vault, `None` while locked. Shared with the screens that read and write items.
pub type VaultCell = Rc<RefCell<Option<UnlockedVault>>>;

/// Keychain service name; the account is the vault id.
const KEYRING_SERVICE: &str = "altor-shell";
/// `meta` key recording that this device keeps the vault key in the keychain ("1") or not.
const META_REMEMBER: &str = "remember_device";
/// Modal id of the change-password dialog in `ui/vault-unlock.slint`.
const PASSWORD_MODAL: &str = "vault-password";
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Where "Remember on this device" keeps the vault key. The OS implementation is [`OsKeychain`]; tests use an
/// in-memory one so they never write to the real keychain.
pub trait KeyStore: Send + Sync {
    /// The key remembered for `vault_id`, `None` when there is none.
    fn get(&self, vault_id: &str) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, String>;
    fn set(&self, vault_id: &str, key: &[u8; KEY_LEN]) -> Result<(), String>;
    /// Forgets the key; forgetting one that is not there succeeds.
    fn delete(&self, vault_id: &str) -> Result<(), String>;
}

/// Windows Credential Manager, macOS Keychain, the Secret Service on Linux.
pub struct OsKeychain;

impl KeyStore for OsKeychain {
    fn get(&self, vault_id: &str) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, vault_id).map_err(|e| e.to_string())?;
        match entry.get_secret() {
            Ok(secret) => {
                let secret = Zeroizing::new(secret);
                // A secret of another length is not a vault key: treat it as absent and ask for the password.
                Ok(<[u8; KEY_LEN]>::try_from(secret.as_slice()).ok().map(Zeroizing::new))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn set(&self, vault_id: &str, key: &[u8; KEY_LEN]) -> Result<(), String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, vault_id).map_err(|e| e.to_string())?;
        entry.set_secret(key).map_err(|e| e.to_string())
    }

    fn delete(&self, vault_id: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, vault_id).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The keychain's name as the checkbox and the Settings help text show it.
fn keychain_name() -> &'static str {
    if cfg!(windows) {
        "Windows Credential Manager"
    } else if cfg!(target_os = "macos") {
        "macOS Keychain"
    } else {
        "the system keyring"
    }
}

/// Rejects a new master password that is too short or was not typed the same twice.
pub fn check_new_password(password: &str, confirm: &str) -> Result<(), &'static str> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err("Use at least 8 characters.");
    }
    if password != confirm {
        return Err("The two passwords do not match.");
    }
    Ok(())
}

fn remembered(store: &Store) -> bool {
    store.meta(META_REMEMBER).ok().flatten().as_deref() == Some("1")
}

/// Keeps (`on`) or forgets the vault key in the keychain, then records the choice for the next launch. The choice is
/// recorded only once the keychain did what was asked, so a failure leaves the password prompt in place.
fn set_remembered(store: &Store, keys: &dyn KeyStore, vault_id: &str, key: &[u8; KEY_LEN], on: bool) -> Result<(), String> {
    if on {
        keys.set(vault_id, key)?;
    } else if remembered(store) {
        keys.delete(vault_id)?;
    } else {
        return Ok(());
    }
    store.set_meta(META_REMEMBER, if on { "1" } else { "0" }).map_err(|e| e.to_string())
}

/// What launch shows.
enum Boot {
    /// No vault yet; the store when the database already exists.
    Create(Option<Store>),
    /// The password prompt.
    Locked(Store),
    /// Opened with the remembered key.
    Unlocked(Store, UnlockedVault),
}

/// No vault → Create. A remembered key that opens this vault → unlocked without a prompt. Anything else → the
/// password prompt; a keychain failure is returned as a warning and falls back to the password too.
fn boot(db: &Path, keys: &dyn KeyStore) -> Result<(Boot, Option<String>), String> {
    // The database is created together with the vault, so a first launch writes nothing.
    if !db.exists() {
        return Ok((Boot::Create(None), None));
    }
    let store = Store::open(db).map_err(|e| e.to_string())?;
    let Some(row) = store.vault_row().map_err(|e| e.to_string())? else {
        return Ok((Boot::Create(Some(store)), None));
    };
    if !remembered(&store) {
        return Ok((Boot::Locked(store), None));
    }
    match keys.get(&row.vault_id) {
        Ok(Some(key)) => match Vault::unlock_with_key(store.clone(), &key) {
            Ok(vault) => Ok((Boot::Unlocked(store, vault), None)),
            // A key that does not open this vault, or a vault that will not load: the password decides.
            Err(_) => Ok((Boot::Locked(store), None)),
        },
        Ok(None) => Ok((Boot::Locked(store), None)),
        Err(e) => Ok((Boot::Locked(store), Some(format!("Could not read the remembered key: {e}")))),
    }
}

/// Opens the vault with the master password, then applies the Remember choice. The keychain result comes back as a
/// warning: the vault is open either way.
fn unlock_with_password(
    store: Store,
    password: &str,
    remember: bool,
    keys: &dyn KeyStore,
) -> Result<(UnlockedVault, Option<String>), VaultError> {
    let vault = Vault::unlock(store.clone(), password)?;
    let warning = set_remembered(&store, keys, vault.vault_id(), &vault.export_key(), remember)
        .err()
        .map(|e| format!("Could not change the remembered key: {e}"));
    Ok((vault, warning))
}

/// Creates the vault (and the database, when it does not exist yet), then applies the Remember choice.
fn create_vault(
    db: &Path,
    existing: Option<Store>,
    password: &str,
    remember: bool,
    keys: &dyn KeyStore,
    params: KdfParams,
) -> Result<(Store, UnlockedVault, Option<String>), String> {
    let store = match existing {
        Some(store) => store,
        None => {
            if let Some(dir) = db.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            Store::open(db).map_err(|e| e.to_string())?
        }
    };
    let vault = Vault::create(store.clone(), password, params).map_err(|e| e.to_string())?;
    let warning = set_remembered(&store, keys, vault.vault_id(), &vault.export_key(), remember)
        .err()
        .map(|e| format!("Could not remember the vault on this device: {e}"));
    Ok((store, vault, warning))
}

/// Re-wraps the vault key under `new` after checking `old`. Works on its own handle opened with the current key, so
/// the open vault stays on the UI thread. Items and the remembered key are unchanged.
fn rewrap(store: Store, key: &[u8; KEY_LEN], old: &str, new: &str) -> Result<(), VaultError> {
    Vault::unlock_with_key(store, key)?.change_password(old, new)
}

/// "N hosts · N keys · N forwards" from the plaintext metadata; empty when it cannot be read.
fn counts_text(store: &Store) -> String {
    let Ok(counts) = store.count_live_by_kind() else { return String::new() };
    [(KIND_HOST, "host", "hosts"), (KIND_KEY, "key", "keys"), (KIND_FORWARD, "forward", "forwards")]
        .iter()
        .map(|(kind, one, many)| {
            let n = counts.get(*kind).copied().unwrap_or(0);
            format!("{n} {}", if n == 1 { one } else { many })
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn unlock_error(e: &VaultError) -> String {
    match e {
        VaultError::WrongPassword => "Wrong master password.".to_string(),
        other => format!("Could not unlock the vault: {other}"),
    }
}

/// What the gate's callbacks share. Lives on the UI thread; worker results find it through `GATE`.
struct Gate {
    vault: VaultCell,
    db: Option<PathBuf>,
    store: RefCell<Option<Store>>,
    keys: Arc<dyn KeyStore>,
    settings_path: Option<PathBuf>,
    /// Runs after every unlock (also the silent one at launch), once the vault is in `vault`.
    on_unlocked: Box<dyn Fn(&App)>,
}

thread_local! {
    static GATE: RefCell<Option<Rc<Gate>>> = const { RefCell::new(None) };
}

fn gate() -> Option<Rc<Gate>> {
    GATE.with(|g| g.borrow().clone())
}

/// Runs `job` on a worker thread and `done` with its result on the UI thread.
fn off_thread<T: Send + 'static>(weak: Weak<App>, job: impl FnOnce() -> T + Send + 'static, done: fn(&App, &Gate, T)) {
    std::thread::spawn(move || {
        let result = job();
        // The event loop is gone only when the app is quitting; the result is dropped (and zeroized) then.
        let _ = slint::invoke_from_event_loop(move || {
            if let (Some(ui), Some(gate)) = (weak.upgrade(), gate()) {
                done(&ui, &gate, result);
            }
        });
    });
}

/// Decides what launch shows and connects the screens, the Lock button and the change-password dialog.
/// `settings_path` is the pre-vault settings file; the database sits next to it.
pub fn start(ui: &App, vault: VaultCell, settings_path: Option<PathBuf>, on_unlocked: impl Fn(&App) + 'static) {
    let db = settings_path.as_deref().and_then(Path::parent).map(store::db_path);
    let gate = Rc::new(Gate {
        vault,
        db,
        store: RefCell::new(None),
        keys: Arc::new(OsKeychain),
        settings_path,
        on_unlocked: Box::new(on_unlocked),
    });
    GATE.with(|g| *g.borrow_mut() = Some(gate.clone()));

    let v = ui.global::<VaultUi>();
    v.set_keychain(keychain_name().into());
    v.on_unlock({
        let weak = ui.as_weak();
        move |password, remember| {
            if let Some(ui) = weak.upgrade() {
                submit_unlock(&ui, Zeroizing::new(password.to_string()), remember);
            }
        }
    });
    v.on_create({
        let weak = ui.as_weak();
        move |password, confirm, remember| {
            if let Some(ui) = weak.upgrade() {
                submit_create(&ui, Zeroizing::new(password.to_string()), Zeroizing::new(confirm.to_string()), remember);
            }
        }
    });
    v.on_change_password({
        let weak = ui.as_weak();
        move |old, new, confirm| {
            if let Some(ui) = weak.upgrade() {
                submit_change_password(
                    &ui,
                    Zeroizing::new(old.to_string()),
                    Zeroizing::new(new.to_string()),
                    Zeroizing::new(confirm.to_string()),
                );
            }
        }
    });
    ui.on_lock_vault({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                lock(&ui);
            }
        }
    });

    let Some(db) = gate.db.clone() else {
        show_locked(ui, &gate, false);
        ui.global::<VaultUi>().set_error("No home directory: the vault cannot be stored.".into());
        return;
    };
    match boot(&db, gate.keys.as_ref()) {
        Ok((Boot::Create(store), _)) => {
            *gate.store.borrow_mut() = store;
            show_locked(ui, &gate, true);
        }
        Ok((Boot::Locked(store), warning)) => {
            *gate.store.borrow_mut() = Some(store);
            show_locked(ui, &gate, false);
            if let Some(w) = warning {
                overlay::toast_error(&w);
            }
        }
        Ok((Boot::Unlocked(store, vault), _)) => {
            *gate.store.borrow_mut() = Some(store);
            opened(ui, &gate, vault);
        }
        Err(e) => {
            show_locked(ui, &gate, false);
            ui.global::<VaultUi>().set_error(format!("Could not open the vault database: {e}").into());
        }
    }
}

/// Shows the Create or Unlock card with empty fields and the current counts.
fn show_locked(ui: &App, gate: &Gate, creating: bool) {
    let v = ui.global::<VaultUi>();
    let store = gate.store.borrow();
    v.set_creating(creating);
    v.set_counts(store.as_ref().map(counts_text).unwrap_or_default().into());
    v.set_remember(store.as_ref().is_some_and(remembered));
    v.set_busy(false);
    v.set_error("".into());
    v.set_password("".into());
    v.set_confirm("".into());
    ui.set_locked(true);
}

/// The vault is open: keep it, move a pre-vault settings file into it, and show the app again.
fn opened(ui: &App, gate: &Gate, mut vault: UnlockedVault) {
    if let Some(path) = &gate.settings_path
        && let Err(e) = core_settings::import_into_vault(&mut vault, path)
    {
        overlay::toast_error(&format!("Could not move the settings into the vault: {e}"));
    }
    *gate.vault.borrow_mut() = Some(vault);
    let v = ui.global::<VaultUi>();
    v.set_busy(false);
    v.set_password("".into());
    v.set_confirm("".into());
    v.set_error("".into());
    v.set_remember(gate.store.borrow().as_ref().is_some_and(remembered));
    ui.set_locked(false);
    (gate.on_unlocked)(ui);
}

fn submit_unlock(ui: &App, password: Zeroizing<String>, remember: bool) {
    let Some(gate) = gate() else { return };
    let v = ui.global::<VaultUi>();
    if v.get_busy() {
        return;
    }
    v.set_password("".into());
    let Some(store) = gate.store.borrow().clone() else {
        v.set_error("The vault database is not available.".into());
        return;
    };
    if password.is_empty() {
        v.set_error("Enter the master password.".into());
        return;
    }
    v.set_error("".into());
    v.set_busy(true);
    let keys = gate.keys.clone();
    off_thread(
        ui.as_weak(),
        move || unlock_with_password(store, &password, remember, keys.as_ref()),
        |ui, gate, result| match result {
            Ok((vault, warning)) => {
                opened(ui, gate, vault);
                if let Some(w) = warning {
                    overlay::toast_error(&w);
                }
            }
            Err(e) => {
                let v = ui.global::<VaultUi>();
                v.set_busy(false);
                v.set_error(unlock_error(&e).into());
            }
        },
    );
}

fn submit_create(ui: &App, password: Zeroizing<String>, confirm: Zeroizing<String>, remember: bool) {
    let Some(gate) = gate() else { return };
    let v = ui.global::<VaultUi>();
    if v.get_busy() {
        return;
    }
    if let Err(why) = check_new_password(&password, &confirm) {
        v.set_error(why.into());
        return;
    }
    let Some(db) = gate.db.clone() else { return };
    v.set_password("".into());
    v.set_confirm("".into());
    v.set_error("".into());
    v.set_busy(true);
    let existing = gate.store.borrow().clone();
    let keys = gate.keys.clone();
    off_thread(
        ui.as_weak(),
        move || create_vault(&db, existing, &password, remember, keys.as_ref(), KdfParams::default()),
        |ui, gate, result| match result {
            Ok((store, vault, warning)) => {
                *gate.store.borrow_mut() = Some(store);
                opened(ui, gate, vault);
                if let Some(w) = warning {
                    overlay::toast_error(&w);
                }
            }
            Err(e) => {
                let v = ui.global::<VaultUi>();
                v.set_busy(false);
                v.set_error(format!("Could not create the vault: {e}").into());
            }
        },
    );
}

/// The footer's Lock button: drops the open vault and asks for the password. The remembered key is not used again
/// until the next launch.
fn lock(ui: &App) {
    let Some(gate) = gate() else { return };
    if ui.global::<VaultUi>().get_cp_busy() {
        return;
    }
    // Dropping the vault zeroizes its key and decrypted secrets.
    drop(gate.vault.borrow_mut().take());
    show_locked(ui, &gate, false);
}

/// Settings → Security → Change master password.
pub fn open_change_password(ui: &App) {
    let v = ui.global::<VaultUi>();
    v.set_cp_old("".into());
    v.set_cp_new("".into());
    v.set_cp_confirm("".into());
    v.set_cp_error("".into());
    overlay::show_modal(ui, PASSWORD_MODAL);
}

fn submit_change_password(ui: &App, old: Zeroizing<String>, new: Zeroizing<String>, confirm: Zeroizing<String>) {
    let Some(gate) = gate() else { return };
    let v = ui.global::<VaultUi>();
    if v.get_cp_busy() {
        return;
    }
    if old.is_empty() {
        v.set_cp_error("Enter the current password.".into());
        return;
    }
    if let Err(why) = check_new_password(&new, &confirm) {
        v.set_cp_error(why.into());
        return;
    }
    let key = gate.vault.borrow().as_ref().map(UnlockedVault::export_key);
    let (Some(key), Some(store)) = (key, gate.store.borrow().clone()) else {
        v.set_cp_error("The vault is locked.".into());
        return;
    };
    v.set_cp_old("".into());
    v.set_cp_new("".into());
    v.set_cp_confirm("".into());
    v.set_cp_error("".into());
    v.set_cp_busy(true);
    off_thread(
        ui.as_weak(),
        move || rewrap(store, &key, &old, &new),
        |ui, _gate, result| {
            let v = ui.global::<VaultUi>();
            v.set_cp_busy(false);
            let shown = ui.global::<Ov>().get_modal().as_str() == PASSWORD_MODAL;
            match result {
                Ok(()) => {
                    if shown {
                        overlay::close_modal(ui);
                    }
                    overlay::toast("Master password changed", None);
                }
                Err(e) => {
                    let why = match e {
                        VaultError::WrongPassword => "The current password is wrong.".to_string(),
                        other => format!("Could not change the password: {other}"),
                    };
                    if shown {
                        v.set_cp_error(why.into());
                    } else {
                        overlay::toast_error(&why);
                    }
                }
            }
        },
    );
}

/// Settings → Security → Remember on this device. A keychain failure is reported and the switch goes back.
pub fn set_remember(ui: &App, on: bool) {
    let Some(gate) = gate() else { return };
    let result = match (gate.vault.borrow().as_ref(), gate.store.borrow().as_ref()) {
        (Some(vault), Some(store)) => set_remembered(store, gate.keys.as_ref(), vault.vault_id(), &vault.export_key(), on),
        _ => Err("the vault is locked".to_string()),
    };
    if let Err(e) = result {
        overlay::toast_error(&format!("Could not change the remembered key: {e}"));
    }
    ui.global::<VaultUi>().set_remember(gate.store.borrow().as_ref().is_some_and(remembered));
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    const PW: &str = "correct horse battery staple";

    /// In-memory keychain; `broken` makes every call fail like an unavailable OS keychain.
    #[derive(Default)]
    struct MemKeys {
        keys: Mutex<HashMap<String, [u8; KEY_LEN]>>,
        broken: bool,
    }

    impl KeyStore for MemKeys {
        fn get(&self, vault_id: &str) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, String> {
            if self.broken {
                return Err("keychain unavailable".into());
            }
            Ok(self.keys.lock().unwrap().get(vault_id).copied().map(Zeroizing::new))
        }
        fn set(&self, vault_id: &str, key: &[u8; KEY_LEN]) -> Result<(), String> {
            if self.broken {
                return Err("keychain unavailable".into());
            }
            self.keys.lock().unwrap().insert(vault_id.to_owned(), *key);
            Ok(())
        }
        fn delete(&self, vault_id: &str) -> Result<(), String> {
            if self.broken {
                return Err("keychain unavailable".into());
            }
            self.keys.lock().unwrap().remove(vault_id);
            Ok(())
        }
    }

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let dir = std::env::temp_dir().join(format!("altor-vault-ui-{}", unique_suffix()));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn db(&self) -> PathBuf {
            store::db_path(&self.0)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn unique_suffix() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        format!("{}-{nanos}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed))
    }

    /// Cheap Argon2id params so the tests stay fast.
    fn cheap() -> KdfParams {
        KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
    }

    fn new_vault(dir: &TempDir, keys: &dyn KeyStore, remember: bool) -> String {
        let (_, vault, warning) = create_vault(&dir.db(), None, PW, remember, keys, cheap()).unwrap();
        assert_eq!(warning, None);
        vault.vault_id().to_owned()
    }

    fn is_locked(b: &Result<(Boot, Option<String>), String>) -> bool {
        matches!(b, Ok((Boot::Locked(_), _)))
    }

    #[test]
    fn first_launch_offers_create_and_writes_nothing() {
        let dir = TempDir::new();
        assert!(matches!(boot(&dir.db(), &MemKeys::default()), Ok((Boot::Create(None), None))));
        assert!(!dir.db().exists());
    }

    #[test]
    fn remembered_key_opens_the_vault_without_a_password() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        let id = new_vault(&dir, &keys, true);
        match boot(&dir.db(), &keys) {
            Ok((Boot::Unlocked(_, vault), None)) => assert_eq!(vault.vault_id(), id),
            _ => panic!("expected a silent unlock"),
        }
    }

    #[test]
    fn without_remember_the_password_is_asked() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        let id = new_vault(&dir, &keys, false);
        assert!(keys.get(&id).unwrap().is_none());
        assert!(is_locked(&boot(&dir.db(), &keys)));
    }

    #[test]
    fn turning_remember_off_forgets_the_key_and_the_password_is_asked_again() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        let id = new_vault(&dir, &keys, true);
        let store = Store::open(&dir.db()).unwrap();
        let (_, warning) = unlock_with_password(store, PW, false, &keys).unwrap();
        assert_eq!(warning, None);
        assert!(keys.get(&id).unwrap().is_none());
        assert!(is_locked(&boot(&dir.db(), &keys)));
    }

    #[test]
    fn keychain_failure_falls_back_to_the_password() {
        let dir = TempDir::new();
        new_vault(&dir, &MemKeys::default(), true);
        let broken = MemKeys { broken: true, ..MemKeys::default() };
        let b = boot(&dir.db(), &broken);
        assert!(is_locked(&b));
        assert!(matches!(b, Ok((_, Some(_)))), "the failure is reported");
        // The password still opens it; the keychain failure is only a warning.
        let store = Store::open(&dir.db()).unwrap();
        let (_, warning) = unlock_with_password(store, PW, true, &broken).unwrap();
        assert!(warning.is_some());
    }

    #[test]
    fn a_key_remembered_for_another_vault_does_not_open_this_one() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        let id = new_vault(&dir, &keys, true);
        keys.set(&id, &[7u8; KEY_LEN]).unwrap();
        assert!(is_locked(&boot(&dir.db(), &keys)));
    }

    #[test]
    fn wrong_password_is_refused() {
        let dir = TempDir::new();
        new_vault(&dir, &MemKeys::default(), false);
        let store = Store::open(&dir.db()).unwrap();
        let err = unlock_with_password(store, "not the password", false, &MemKeys::default()).unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword));
    }

    #[test]
    fn changed_password_replaces_the_old_one_and_the_remembered_key_still_works() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        new_vault(&dir, &keys, true);
        let store = Store::open(&dir.db()).unwrap();
        let key = Vault::unlock(store.clone(), PW).unwrap().export_key();

        assert!(matches!(rewrap(store.clone(), &key, "wrong old password", "new password 123"), Err(VaultError::WrongPassword)));
        rewrap(store.clone(), &key, PW, "new password 123").unwrap();

        assert!(matches!(Vault::unlock(store.clone(), PW), Err(VaultError::WrongPassword)));
        assert!(Vault::unlock(store, "new password 123").is_ok());
        assert!(matches!(boot(&dir.db(), &keys), Ok((Boot::Unlocked(..), None))));
    }

    #[test]
    fn new_master_password_needs_eight_characters_typed_the_same_twice() {
        assert!(check_new_password("short", "short").is_err());
        assert!(check_new_password("long enough", "long enougH").is_err());
        assert!(check_new_password("mậtkhẩu", "mậtkhẩu").is_err(), "counted in characters, not bytes");
        assert!(check_new_password("mậtkhẩu!", "mậtkhẩu!").is_ok());
        assert!(check_new_password("1234567", "1234567").is_err());
    }
}

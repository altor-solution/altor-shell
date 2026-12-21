//! The vault gate: the first-run Create screen, the Unlock screen, "Remember on this device" through the OS keychain,
//! changing the master password, and Lock.
//!
//! The open vault lives on the UI thread only. Key derivation runs on a worker thread and its result comes back
//! through the event loop. Lock drops the open vault (its key and decrypted items are zeroized) and shows the Unlock
//! screen; terminals, SSH connections and forwards are not touched and keep running behind it.
//!
//! Sync runs while the vault is open and its settings name a server: the engine gets a copy of the vault key, its
//! events are drained on the UI thread, and lock or quit stop it after a last push of what is still waiting. "Set up
//! from a sync server" builds this device's vault from the server's, replacing an existing one only behind a danger
//! confirm and keeping it as a backup file.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use altor_shell_core::settings as core_settings;
use altor_shell_core::store::{self, Store};
use altor_shell_core::sync::{self, FINAL_PUSH_TIMEOUT, SyncConfig, SyncEngine, SyncError, SyncEvent, SyncStatus};
use altor_shell_core::vault::{ChangeListener, KEY_LEN, KIND_FORWARD, KIND_HOST, KIND_KEY, KdfParams, UnlockedVault, Vault, VaultError};
use slint::{ComponentHandle, Timer, TimerMode, Weak};
use zeroize::Zeroizing;

use crate::{App, AuthBridge, Nav, Ov, Prefs, Tone, VaultUi, auth_ui, backup_ui, overlay};

/// The open vault, `None` while locked. Shared with the screens that read and write items.
pub type VaultCell = Rc<RefCell<Option<UnlockedVault>>>;

/// Keychain service name; the account is the vault id.
const KEYRING_SERVICE: &str = "altor-shell";
/// `meta` key recording that this device keeps the vault key in the keychain ("1") or not.
const META_REMEMBER: &str = "remember_device";
/// `meta` key: when the remembered key stops opening the vault (Unix ms).
const META_REMEMBER_UNTIL: &str = "remember_until";
/// `meta` key: how many days a key is remembered for, as picked in Settings → Security.
const META_REMEMBER_DAYS: &str = "remember_days";
const DEFAULT_REMEMBER_DAYS: u32 = 7;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// Modal id of the change-password dialog in `ui/vault-unlock.slint`.
const PASSWORD_MODAL: &str = "vault-password";
pub const MIN_PASSWORD_CHARS: usize = 8;
/// `meta` key: "0" when sync is turned off on this device; absent or "1" runs it whenever the vault names a server.
const META_SYNC: &str = "sync_enabled";
/// How often sync events are drained and the "Synced N minutes ago" text is refreshed.
const SYNC_TICK: Duration = Duration::from_millis(250);
/// What replacing this device's vault does, said before it happens.
const REPLACE_WARNING: &str = "Items on this device that are not on the server will be removed from this device. The current vault is kept as a backup file next to it (altor.db.bak).";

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
        return Err("The two passwords don't match.");
    }
    Ok(())
}

fn remembered(store: &Store) -> bool {
    store.meta(META_REMEMBER).ok().flatten().as_deref() == Some("1")
}

/// How many days this device remembers the vault key for.
fn period_of(store: &Store) -> u32 {
    store.meta(META_REMEMBER_DAYS).ok().flatten().and_then(|d| d.parse().ok()).filter(|d| *d > 0).unwrap_or(DEFAULT_REMEMBER_DAYS)
}

/// Starts the remembered key's period at `now`.
fn restart_period(store: &Store, now: i64) -> Result<i64, String> {
    let until = now.saturating_add(i64::from(period_of(store)).saturating_mul(DAY_MS));
    store.set_meta(META_REMEMBER_UNTIL, &until.to_string()).map_err(|e| e.to_string())?;
    Ok(until)
}

/// The remembered key's period has ended by `now`. A key remembered before periods were kept has none yet: it starts
/// now. A time that does not read counts as past.
fn remember_expired(store: &Store, now: i64) -> Result<bool, String> {
    let until = match store.meta(META_REMEMBER_UNTIL).map_err(|e| e.to_string())? {
        Some(until) => until.parse().unwrap_or(i64::MIN),
        None => restart_period(store, now)?,
    };
    Ok(now >= until)
}

/// Keeps (`on`) or forgets the vault key in the keychain, then records the choice for the next launch. The choice is
/// recorded only once the keychain did what was asked, so a failure leaves the password prompt in place. Keeping it
/// starts its period anew.
fn set_remembered(store: &Store, keys: &dyn KeyStore, vault_id: &str, key: &[u8; KEY_LEN], on: bool) -> Result<(), String> {
    if on {
        keys.set(vault_id, key)?;
        restart_period(store, now_ms())?;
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
/// password prompt; a keychain failure is returned as a warning and falls back to the password too. A key past its
/// period is deleted, and the password decides; the choice to remember stays, so the next unlock starts a new period.
fn boot(db: &Path, keys: &dyn KeyStore) -> Result<(Boot, Option<String>), String> {
    boot_at(db, keys, now_ms())
}

fn boot_at(db: &Path, keys: &dyn KeyStore, now: i64) -> Result<(Boot, Option<String>), String> {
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
    match remember_expired(&store, now) {
        Ok(false) => {}
        Ok(true) => {
            let warning = keys.delete(&row.vault_id).err().map(|e| format!("Could not remove the expired key: {e}"));
            return Ok((Boot::Locked(store), warning));
        }
        Err(e) => return Ok((Boot::Locked(store), Some(format!("Could not check how long the key is remembered for: {e}")))),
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

/// Live items per kind (`KIND_*` → count) from the plaintext metadata, so also while locked; `None` without a vault
/// database or when it cannot be read.
#[allow(dead_code, reason = "read by the Backup dialogs and the sign-in mode switch warning")]
pub(crate) fn live_counts() -> Option<BTreeMap<String, usize>> {
    let gate = gate()?;
    let store = gate.store.borrow();
    store.as_ref()?.count_live_by_kind().ok()
}

/// The vault database's store, open also while the vault is locked; `None` without one.
pub(crate) fn store() -> Option<Store> {
    gate()?.store.borrow().clone()
}

/// The store and key of the open vault, for work on a worker thread that needs a vault handle of its own (the open
/// one lives on the UI thread); `None` while locked.
pub(crate) fn open_handle() -> Option<(Store, Zeroizing<[u8; KEY_LEN]>)> {
    let gate = gate()?;
    let key = gate.vault.borrow().as_ref().map(UnlockedVault::export_key)?;
    let store = gate.store.borrow().clone()?;
    Some((store, key))
}

/// Runs `f` on the open vault; `None` while locked or while a callback holds the vault.
pub(crate) fn with_open_vault<R>(f: impl FnOnce(&mut UnlockedVault) -> R) -> Option<R> {
    let gate = gate()?;
    let mut vault = gate.vault.try_borrow_mut().ok()?;
    vault.as_mut().map(f)
}

/// Tells the sync engine that something changed, for a write made through a vault handle of its own; `None` when
/// no engine runs.
pub(crate) fn change_notifier() -> Option<ChangeListener> {
    gate()?.sync.borrow().engine.as_ref().map(SyncEngine::change_notifier)
}

/// The open vault re-reads `ids`, written through another handle, and the pages show them: what a sync pull does.
pub(crate) fn reload_items(ui: &App, ids: &[String]) -> Result<(), String> {
    let reloaded = with_open_vault(|vault| vault.reload(ids)).ok_or("the vault is locked")?;
    reloaded.map_err(|e| e.to_string())?;
    let hooks: Vec<ItemsChanged> = ITEMS_CHANGED.with(|h| h.borrow().clone());
    for hook in hooks {
        hook(ui, ids);
    }
    Ok(())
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
    /// The SSH runtime's handle (started on demand); sync runs on the same threads.
    runtime: Box<dyn Fn() -> Result<tokio::runtime::Handle, String>>,
    sync: RefCell<SyncSlot>,
    /// Replacing the vault was already confirmed (from Settings → Sync): the set-up form does not ask again.
    replace_confirmed: Cell<bool>,
}

/// The sync engine of the open vault and the runtime it runs on.
#[derive(Default)]
struct SyncSlot {
    /// Fetched on first use; the runtime lives until the app quits.
    runtime: Option<tokio::runtime::Handle>,
    engine: Option<SyncEngine>,
    events: Option<Receiver<SyncEvent>>,
    /// Server host shown in the sidebar footer while the engine runs.
    host: String,
    /// An engine stopped with a last push: its "stopped" signal, its event queue (kept so the push is not cut
    /// short) and how long it may still take.
    stopping: Option<(Receiver<()>, Receiver<SyncEvent>, Instant)>,
    status: Option<SyncStatus>,
    /// The last failure and when it happened (Unix ms).
    last_error: Option<(String, i64)>,
    /// Items a pull changed that the open vault has not re-read yet.
    reload: Vec<String>,
    timer: Timer,
    /// The screenshot harness's synced vault: shown as synced with its server, no engine and no connection.
    display_only: bool,
}

type ItemsChanged = Rc<dyn Fn(&App, &[String])>;

thread_local! {
    static GATE: RefCell<Option<Rc<Gate>>> = const { RefCell::new(None) };
    static ITEMS_CHANGED: RefCell<Vec<ItemsChanged>> = const { RefCell::new(Vec::new()) };
}

/// Runs `f` after a sync pull changed vault items (`ids`), once the open vault has re-read them.
pub fn on_items_changed(f: impl Fn(&App, &[String]) + 'static) {
    ITEMS_CHANGED.with(|hooks| hooks.borrow_mut().push(Rc::new(f)));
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
/// `settings_path` is the pre-vault settings file; the database sits next to it. `runtime` hands out the handle of
/// the runtime sync runs on.
pub fn start(
    ui: &App,
    vault: VaultCell,
    settings_path: Option<PathBuf>,
    runtime: impl Fn() -> Result<tokio::runtime::Handle, String> + 'static,
    on_unlocked: impl Fn(&App) + 'static,
) {
    let db = settings_path.as_deref().and_then(Path::parent).map(store::db_path);
    if let Some(db) = &db {
        sync::remove_stale_bootstrap(db);
    }
    let gate = Rc::new(Gate {
        vault,
        db,
        store: RefCell::new(None),
        keys: keychain(),
        settings_path,
        on_unlocked: Box::new(on_unlocked),
        runtime: Box::new(runtime),
        sync: RefCell::default(),
        replace_confirmed: Cell::new(false),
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
    v.on_setup_submit({
        let weak = ui.as_weak();
        move |url, token, password, remember| {
            if let Some(ui) = weak.upgrade() {
                submit_setup(&ui, url.trim(), Zeroizing::new(token.trim().to_owned()), Zeroizing::new(password.to_string()), remember);
            }
        }
    });
    v.on_setup_back({
        let weak = ui.as_weak();
        move || {
            let (Some(ui), Some(gate)) = (weak.upgrade(), self::gate()) else { return };
            gate.replace_confirmed.set(false);
            let v = ui.global::<VaultUi>();
            v.set_setup(false);
            v.set_setup_token("".into());
            v.set_password("".into());
            v.set_error("".into());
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
    // `ALTOR_NO_SEED=1` with the harness on: no demo vault, so an empty data directory launches as a first run.
    #[cfg(debug_assertions)]
    let no_seed = crate::screenshot_harness::active() && std::env::var_os("ALTOR_NO_SEED").is_some_and(|v| v == "1");
    #[cfg(debug_assertions)]
    if crate::screenshot_harness::active()
        && !no_seed
        && let Err(e) = crate::screenshot_harness::seed(&db)
    {
        overlay::toast_error(&format!("Demo vault: {e}"));
    }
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
    // The demo vault opens by itself, unless the Unlock card is the screen asked for (shown filled in) or there is no
    // demo vault.
    #[cfg(debug_assertions)]
    if crate::screenshot_harness::active() && ui.get_locked() && !no_seed {
        let password = crate::screenshot_harness::PASSWORD;
        if crate::screenshot_harness::wants_locked() {
            ui.global::<VaultUi>().set_password(password.into());
        } else {
            submit_unlock(ui, Zeroizing::new(password.to_owned()), false);
        }
    }
    // The lock screen is up: a harness page that lives on it sets itself up now.
    #[cfg(debug_assertions)]
    if ui.get_locked() {
        crate::screenshot_harness::show_locked_page(ui);
    }
}

/// The keychain "Remember on this device" uses; debug builds pointed at a throwaway data directory use none.
fn keychain() -> Arc<dyn KeyStore> {
    #[cfg(debug_assertions)]
    if crate::screenshot_harness::active() {
        return Arc::new(crate::screenshot_harness::NoKeychain);
    }
    Arc::new(OsKeychain)
}

/// Shows the Create or Unlock card with empty fields and the current counts.
fn show_locked(ui: &App, gate: &Gate, creating: bool) {
    let v = ui.global::<VaultUi>();
    let store = gate.store.borrow();
    v.set_creating(creating);
    v.set_counts(store.as_ref().map(counts_text).unwrap_or_default().into());
    v.set_remember(store.as_ref().is_some_and(remembered));
    let days = store.as_ref().map_or(DEFAULT_REMEMBER_DAYS, period_of);
    ui.global::<AuthBridge>().set_remember_period(if days == 1 { "1 day".into() } else { format!("{days} days").into() });
    v.set_busy(false);
    v.set_error("".into());
    v.set_password("".into());
    v.set_confirm("".into());
    v.set_setup(false);
    v.set_setup_token("".into());
    gate.replace_confirmed.set(false);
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
    v.set_setup(false);
    v.set_setup_token("".into());
    // Opened with the remembered key before the window is up: no lock screen was seen, so none leaves.
    let on_screen = ui.window().is_visible();
    if !on_screen {
        ui.set_locked(false);
    }
    // The pages fill under the lock screen while it plays its leave.
    (gate.on_unlocked)(ui);
    start_engine(ui, gate);
    if on_screen {
        auth_ui::leave(ui, |ui| {
            // Locked again while the screen was leaving: it stays.
            if self::gate().is_some_and(|g| g.vault.borrow().is_some()) {
                ui.set_locked(false);
                // The terminal could not take the keys while the screen was up.
                ui.invoke_focus_terminal();
            }
        });
    }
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
    // The engine's key copy goes with it, after a last push of what is still waiting.
    stop_engine(&gate, true);
    // A backup opened for a restore is a decrypted copy of items: it goes with the vault.
    backup_ui::drop_held();
    // Dropping the vault zeroizes its key and decrypted secrets.
    drop(gate.vault.borrow_mut().take());
    show_sync(ui, &gate);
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

/// How many days this device remembers the vault key for (the Settings select).
pub fn remember_days() -> u32 {
    gate().and_then(|g| g.store.borrow().as_ref().map(period_of)).unwrap_or(DEFAULT_REMEMBER_DAYS)
}

/// Settings → Security → Remember on this device, a period picked: the key is kept that long from now on.
pub fn remember_for(ui: &App, days: u32) {
    let Some(gate) = gate() else { return };
    let saved = gate.store.borrow().as_ref().map(|s| s.set_meta(META_REMEMBER_DAYS, &days.to_string()));
    if let Some(Err(e)) = saved {
        overlay::toast_error(&format!("Could not save how long to remember the key: {e}"));
        return;
    }
    set_remember(ui, true);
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

// ---------------------------------------------------------------------------------------------
// Sync

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// "just now", "1 minute ago", "5 minutes ago", "3 h ago", "2 days ago".
fn ago(ms: i64) -> String {
    let mins = ms.max(0) / 60_000;
    match mins {
        0 => "just now".to_owned(),
        1 => "1 minute ago".to_owned(),
        2..60 => format!("{mins} minutes ago"),
        60..1440 => format!("{} h ago", mins / 60),
        _ => match mins / 1440 {
            1 => "1 day ago".to_owned(),
            days => format!("{days} days ago"),
        },
    }
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

/// The runtime sync runs on (the SSH one): its workers carry the HTTP traffic, its blocking pool the store work.
fn runtime_handle(gate: &Gate) -> Result<tokio::runtime::Handle, String> {
    if let Some(handle) = &gate.sync.borrow().runtime {
        return Ok(handle.clone());
    }
    let handle = (gate.runtime)().map_err(|e| format!("sync could not start: {e}"))?;
    gate.sync.borrow_mut().runtime = Some(handle.clone());
    Ok(handle)
}

/// Runs `job` on the sync runtime and `done` with its result on the UI thread.
pub fn run_async<T: Send + 'static>(job: impl Future<Output = T> + Send + 'static, done: impl FnOnce(T) + 'static) -> Result<(), String> {
    let gate = gate().ok_or("the vault is not ready")?;
    let task = runtime_handle(&gate)?.spawn(job);
    slint::spawn_local(async move {
        if let Ok(value) = task.await {
            done(value);
        }
    })
    .map(drop)
    .map_err(|e| e.to_string())
}

/// Id of the open vault, `None` while locked.
pub fn vault_id() -> Option<String> {
    gate()?.vault.borrow().as_ref().map(|v| v.vault_id().to_owned())
}

fn sync_allowed(store: &Store) -> bool {
    store.meta(META_SYNC).ok().flatten().as_deref() != Some("0")
}

/// Whether sync runs on this device when the vault names a server (the Settings switch).
pub fn sync_enabled() -> bool {
    gate().and_then(|g| g.store.borrow().as_ref().map(sync_allowed)).unwrap_or(true)
}

/// Turns sync on or off for this device only; the server and token stay in the vault.
pub fn set_sync_enabled(on: bool) -> Result<(), String> {
    let gate = gate().ok_or("the vault is not ready")?;
    let store = gate.store.borrow();
    let store = store.as_ref().ok_or("the vault database is not available")?;
    store.set_meta(META_SYNC, if on { "1" } else { "0" }).map_err(|e| e.to_string())
}

/// An engine is running for the open vault.
pub fn sync_running() -> bool {
    gate().is_some_and(|g| g.sync.borrow().engine.is_some())
}

/// Settings → Sync → Sync now.
pub fn sync_now() {
    if let Some(gate) = gate()
        && let Some(engine) = &gate.sync.borrow().engine
    {
        engine.sync_now();
    }
}

/// Starts sync for the open vault with the server its settings name, replacing an engine already running; stops it
/// when no server is set or sync is off on this device.
pub fn restart_sync(ui: &App) {
    let Some(gate) = gate() else { return };
    stop_engine(&gate, false);
    start_engine(ui, &gate);
}

/// Stops sync after a last push of what is still waiting, until the next unlock or restart.
pub fn stop_sync(ui: &App) {
    let Some(gate) = gate() else { return };
    stop_engine(&gate, true);
    show_sync(ui, &gate);
}

/// Stops the running engine. With `final_push` it first sends what is still waiting (bounded by
/// [`FINAL_PUSH_TIMEOUT`]) without blocking here; otherwise it is cut off and the next engine sends it.
fn stop_engine(gate: &Gate, final_push: bool) {
    if let Ok(mut vault) = gate.vault.try_borrow_mut()
        && let Some(vault) = vault.as_mut()
    {
        vault.set_change_listener(None);
    }
    let mut slot = gate.sync.borrow_mut();
    slot.timer.stop();
    slot.status = None;
    slot.display_only = false;
    slot.reload.clear();
    let engine = slot.engine.take();
    let events = slot.events.take();
    if let (true, Some(engine), Some(events)) = (final_push, engine, events) {
        slot.stopping = Some((engine.stop(), events, Instant::now() + FINAL_PUSH_TIMEOUT));
    }
}

/// Waits, at most until its deadline, for an engine stopped with a last push to let go of the store.
fn wait_stopped(gate: &Gate) {
    let stopping = gate.sync.borrow_mut().stopping.take();
    if let Some((stopped, _events, deadline)) = stopping {
        let _ = stopped.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

/// Starts the engine when the open vault names a server and sync is on for this device.
fn start_engine(ui: &App, gate: &Gate) {
    let cfg = gate.vault.borrow().as_ref().and_then(core_settings::load_from_vault).and_then(|s| s.sync);
    let store = gate.store.borrow().clone();
    let key = gate.vault.borrow().as_ref().map(|v| Arc::new(v.export_key()));
    if let (Some(cfg), Some(store), Some(key)) = (cfg, store, key)
        && sync_allowed(&store)
    {
        let host = sync::validate_url(&cfg.url).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default();
        // The screenshot harness never dials: its vault reads as synced two minutes ago with the server it names.
        #[cfg(debug_assertions)]
        if crate::screenshot_harness::active() {
            let mut slot = gate.sync.borrow_mut();
            slot.host = host;
            slot.status = Some(SyncStatus::Synced(now_ms() - 2 * 60_000));
            slot.display_only = true;
            drop(slot);
            show_sync(ui, gate);
            return;
        }
        // Two engines on one store would push the same rows twice.
        wait_stopped(gate);
        let started = runtime_handle(gate).and_then(|rt| SyncEngine::start(&rt, &cfg, store, key).map_err(|e| e.to_string()));
        match started {
            Ok((engine, events)) => {
                if let Some(vault) = gate.vault.borrow_mut().as_mut() {
                    vault.set_change_listener(Some(engine.change_notifier()));
                }
                let mut slot = gate.sync.borrow_mut();
                slot.host = host;
                slot.engine = Some(engine);
                slot.events = Some(events);
                slot.status = Some(SyncStatus::Idle);
                let weak = ui.as_weak();
                slot.timer.start(TimerMode::Repeated, SYNC_TICK, move || {
                    if let (Some(ui), Some(gate)) = (weak.upgrade(), self::gate()) {
                        drain_sync(&ui, &gate);
                    }
                });
            }
            Err(e) => gate.sync.borrow_mut().last_error = Some((e, now_ms())),
        }
    }
    show_sync(ui, gate);
}

/// Applies what the engine reported: the status, items a pull changed (re-read by the open vault, then handed to
/// the pages), and a password changed on another device.
fn drain_sync(ui: &App, gate: &Gate) {
    let events: Vec<SyncEvent> = match &gate.sync.borrow().events {
        Some(events) => events.try_iter().collect(),
        None => return,
    };
    let mut vault_pending = false;
    let mut changed = Vec::new();
    {
        let mut slot = gate.sync.borrow_mut();
        for event in events {
            match event {
                SyncEvent::Status(status) => {
                    match &status {
                        SyncStatus::Error(why) => slot.last_error = Some((why.clone(), now_ms())),
                        SyncStatus::Offline => slot.last_error = Some(("the sync server could not be reached".to_owned(), now_ms())),
                        _ => {}
                    }
                    slot.status = Some(status);
                }
                SyncEvent::ItemsChanged(ids) => slot.reload.extend(ids),
                SyncEvent::VaultPending => vault_pending = true,
                SyncEvent::SignedOut => {
                    let why = "Signed out, sign in again".to_owned();
                    slot.last_error = Some((why.clone(), now_ms()));
                    slot.status = Some(SyncStatus::Error(why));
                }
            }
        }
        // A callback holding the vault right now: the ids wait for the next tick.
        if !slot.reload.is_empty()
            && let Ok(mut vault) = gate.vault.try_borrow_mut()
            && let Some(vault) = vault.as_mut()
        {
            changed = std::mem::take(&mut slot.reload);
            changed.sort();
            changed.dedup();
            if let Err(e) = vault.reload(&changed) {
                overlay::toast_error(&format!("Could not read the synced items: {e}"));
            }
        }
    }
    if vault_pending {
        overlay::toast("The master password was changed on another device. Use the new one next time you unlock.", None);
    }
    if !changed.is_empty() {
        let hooks: Vec<ItemsChanged> = ITEMS_CHANGED.with(|h| h.borrow().clone());
        for hook in hooks {
            hook(ui, &changed);
        }
    }
    show_sync(ui, gate);
}

/// Puts the sync state on the title bar, Settings → Sync and the sidebar footer; only what changed is set.
fn show_sync(ui: &App, gate: &Gate) {
    let slot = gate.sync.borrow();
    let running = slot.engine.is_some() || slot.display_only;
    let now = now_ms();
    let (label, status, tone, spinning) = match &slot.status {
        _ if !running => {
            let configured = gate.vault.borrow().as_ref().and_then(core_settings::load_from_vault).is_some_and(|s| s.sync.is_some());
            ("", if configured { "Off on this device" } else { "Not set up" }.to_owned(), Tone::Neutral, false)
        }
        None | Some(SyncStatus::Idle) | Some(SyncStatus::Syncing) => ("Syncing", "Syncing…".to_owned(), Tone::Accent, true),
        Some(SyncStatus::Synced(at)) => {
            let counts = live_counts().map(|c| format!(" · {}", auth_ui::counts_text(&c))).unwrap_or_default();
            ("Synced", format!("Synced {}{counts}", ago(now - at)), Tone::Ok, false)
        }
        Some(SyncStatus::Offline) => ("Offline", "Offline".to_owned(), Tone::Neutral, false),
        Some(SyncStatus::Error(why)) => ("Error", capitalized(why), Tone::Danger, false),
    };
    let last_error = match (&slot.last_error, &slot.status) {
        // The status row already reads the error itself.
        (Some(_), Some(SyncStatus::Error(_))) => String::new(),
        (Some((why, at)), _) => format!("Last error {}: {why}", ago(now - at)),
        (None, _) => String::new(),
    };
    let mismatch = matches!(&slot.status, Some(SyncStatus::Error(why)) if *why == SyncError::VaultMismatch.to_string());
    let subline = if running && !slot.host.is_empty() { slot.host.clone() } else { "Local only".to_owned() };
    drop(slot);

    let p = ui.global::<Prefs>();
    if p.get_sync_on() != running {
        p.set_sync_on(running);
    }
    if p.get_sync_label() != label {
        p.set_sync_label(label.into());
    }
    if p.get_sync_status() != status.as_str() {
        p.set_sync_status(status.into());
    }
    if p.get_sync_tone() != tone {
        p.set_sync_tone(tone);
    }
    if p.get_sync_spinning() != spinning {
        p.set_sync_spinning(spinning);
    }
    if p.get_sync_last_error() != last_error.as_str() {
        p.set_sync_last_error(last_error.into());
    }
    // Only raised here: Settings lowers it once the user resolves it.
    if mismatch && !p.get_sync_mismatch() {
        p.set_sync_mismatch(true);
    }
    let nav = ui.global::<Nav>();
    if nav.get_vault_subline() != subline.as_str() {
        nav.set_vault_subline(subline.into());
    }
}

/// Stops sync for good when the app quits, after a last push of what is still waiting (at most
/// [`FINAL_PUSH_TIMEOUT`]). Call once the event loop has returned.
pub fn shutdown() {
    if let Some(gate) = gate() {
        stop_engine(&gate, true);
        wait_stopped(&gate);
    }
}

/// What a failed set-up from a sync server tells the user.
fn setup_error(e: &SyncError) -> String {
    match e {
        SyncError::InvalidUrl(_) => "Use an https:// address (http:// only for this computer).".to_owned(),
        SyncError::NoVaultOnServer => "No vault on the server yet. Turn on sync on the device that has your vault first.".to_owned(),
        SyncError::Vault(VaultError::WrongPassword) => "Wrong master password for the vault on the server.".to_owned(),
        SyncError::Unauthorized => "Unauthorized: the server refused the access token.".to_owned(),
        SyncError::Offline(_) => "Unreachable: could not connect to the sync server.".to_owned(),
        SyncError::Integrity(_) => "Verification failed: the server sent data that does not belong to this vault. Nothing was changed.".to_owned(),
        SyncError::Io(err) => format!("Could not replace the vault file: {err}. This device's vault is unchanged."),
        other => format!("Set-up failed: {other}"),
    }
}

/// Settings → Sync → "Replace this device's vault…": after the danger confirm, locks the vault (sync stops) and
/// opens the set-up form with this server filled in; the server vault's master password is asked there.
pub fn begin_replace(ui: &App, cfg: SyncConfig) {
    let weak = ui.as_weak();
    let pending = RefCell::new(Some(cfg));
    let body = format!("{REPLACE_WARNING} Next, enter the master password of the vault on the server.");
    overlay::show_confirm(ui, "Replace this device's vault?", &body, "Continue", "Cancel", true, move || {
        let (Some(ui), Some(gate), Some(cfg)) = (weak.upgrade(), gate(), pending.borrow_mut().take()) else { return };
        lock(&ui);
        if !ui.get_locked() {
            return;
        }
        gate.replace_confirmed.set(true);
        let v = ui.global::<VaultUi>();
        v.set_setup_url(cfg.url.into());
        v.set_setup_token(cfg.token.into());
        v.set_setup(true);
    });
}

/// The set-up form's button. Over an existing vault it first asks for the danger confirm (unless Settings already
/// did).
fn submit_setup(ui: &App, url: &str, token: Zeroizing<String>, password: Zeroizing<String>, remember: bool) {
    let Some(gate) = gate() else { return };
    let v = ui.global::<VaultUi>();
    if v.get_busy() {
        return;
    }
    let problem = if url.is_empty() {
        Some("Enter the server address.".to_owned())
    } else if let Err(e) = sync::validate_url(url) {
        Some(setup_error(&e))
    } else if token.is_empty() {
        Some("Paste the access token from the server.".to_owned())
    } else if password.is_empty() {
        Some("Enter the vault master password.".to_owned())
    } else if gate.db.is_none() {
        Some("No home directory: the vault cannot be stored.".to_owned())
    } else {
        None
    };
    if let Some(why) = problem {
        v.set_error(why.into());
        return;
    }
    let cfg = SyncConfig { url: url.to_owned(), token: token.to_string() };
    let has_vault = gate.store.borrow().as_ref().is_some_and(|s| s.vault_row().ok().flatten().is_some());
    if has_vault && !gate.replace_confirmed.get() {
        let weak = ui.as_weak();
        let pending = RefCell::new(Some((cfg, password)));
        overlay::show_confirm(ui, "Replace this device's vault?", REPLACE_WARNING, "Replace vault", "Cancel", true, move || {
            if let (Some(ui), Some((cfg, password))) = (weak.upgrade(), pending.borrow_mut().take()) {
                run_setup(&ui, cfg, password, remember);
            }
        });
        return;
    }
    run_setup(ui, cfg, password, remember);
}

/// Builds this device's vault from the server's next to the current database, swaps it in (the old one kept as
/// `altor.db.bak`) and opens it with the same password. Any failure leaves the current database as it was.
fn run_setup(ui: &App, cfg: SyncConfig, password: Zeroizing<String>, remember: bool) {
    let Some(gate) = gate() else { return };
    let Some(db) = gate.db.clone() else { return };
    let v = ui.global::<VaultUi>();
    if v.get_busy() {
        return;
    }
    v.set_password("".into());
    v.set_error("".into());
    v.set_busy(true);
    // The file is renamed: every handle on it is closed first (Windows refuses otherwise), the engine's included.
    stop_engine(&gate, true);
    wait_stopped(&gate);
    drop(gate.vault.borrow_mut().take());
    // The new vault's file starts without this device's choice of period.
    let days = remember_days();
    drop(gate.store.borrow_mut().take());

    let keys = gate.keys.clone();
    let saved = cfg.clone();
    let weak = ui.as_weak();
    let job = async move {
        sync::bootstrap_replacing(&cfg, &password, &db).await.map_err(|e| setup_error(&e))?;
        // Key derivation is slow: kept off the runtime's workers, which also carry the SSH connections.
        tokio::task::spawn_blocking(move || {
            let store = Store::open(&db).map_err(|e| format!("Could not open the new vault: {e}"))?;
            store.set_meta(META_REMEMBER_DAYS, &days.to_string()).map_err(|e| e.to_string())?;
            let (vault, warning) = unlock_with_password(store.clone(), &password, remember, keys.as_ref()).map_err(|e| unlock_error(&e))?;
            Ok((store, vault, warning))
        })
        .await
        .map_err(|e| e.to_string())?
    };
    let started = run_async(job, move |result: Result<(Store, UnlockedVault, Option<String>), String>| {
        if let (Some(ui), Some(gate)) = (weak.upgrade(), self::gate()) {
            setup_done(&ui, &gate, saved, result);
        }
    });
    if let Err(e) = started {
        setup_done(ui, &gate, SyncConfig { url: String::new(), token: String::new() }, Err(e));
    }
}

fn setup_done(ui: &App, gate: &Gate, cfg: SyncConfig, result: Result<(Store, UnlockedVault, Option<String>), String>) {
    match result {
        Ok((store, mut vault, warning)) => {
            gate.replace_confirmed.set(false);
            // A settings file from before any vault existed moves in first, as on any first unlock.
            if let Some(path) = &gate.settings_path {
                let _ = core_settings::import_into_vault(&mut vault, path);
            }
            // This device reached the server with `cfg`: it is kept, so sync starts at once.
            let mut s = core_settings::load_from_vault(&vault).unwrap_or_default();
            if s.sync.as_ref() != Some(&cfg) {
                s.sync = Some(cfg);
                if let Err(e) = core_settings::save_to_vault(&mut vault, &s) {
                    overlay::toast_error(&format!("Could not save the sync server: {e}"));
                }
            }
            *gate.store.borrow_mut() = Some(store);
            ui.global::<VaultUi>().set_creating(false);
            opened(ui, gate, vault);
            if let Some(w) = warning {
                overlay::toast_error(&w);
            }
        }
        Err(why) => {
            // The set-up left the database as it was, or absent: open whatever is there again.
            if let Some(db) = &gate.db
                && db.exists()
            {
                match Store::open(db) {
                    Ok(store) => *gate.store.borrow_mut() = Some(store),
                    Err(e) => overlay::toast_error(&format!("Could not open the vault database: {e}")),
                }
            }
            let v = ui.global::<VaultUi>();
            v.set_busy(false);
            v.set_error(why.into());
        }
    }
}

/// Lock screen → Restore from a backup: closes every handle on this device's vault file, runs `build` (which puts
/// the restored database at that path, keeping a vault already there as `altor.db.bak`) and opens the result with
/// `password` as an unlock does. `done` gets the number of items restored, or why nothing changed.
pub(crate) fn open_restored(
    ui: &App,
    password: Zeroizing<String>,
    remember: bool,
    build: impl FnOnce(&Path) -> Result<usize, String> + Send + 'static,
    done: impl FnOnce(&App, Result<usize, String>) + 'static,
) {
    let Some(gate) = gate() else { return done(ui, Err("The vault is not ready.".to_owned())) };
    let Some(db) = gate.db.clone() else { return done(ui, Err("No home directory: the vault cannot be stored.".to_owned())) };
    // The file is renamed: every handle on it is closed first (Windows refuses otherwise), the engine's included.
    stop_engine(&gate, true);
    wait_stopped(&gate);
    drop(gate.vault.borrow_mut().take());
    drop(gate.store.borrow_mut().take());

    let keys = gate.keys.clone();
    let job = async move {
        // Key derivation is slow: kept off the runtime's workers, which also carry the SSH connections.
        tokio::task::spawn_blocking(move || {
            let items = build(&db)?;
            let store = Store::open(&db).map_err(|e| format!("Could not open the new vault: {e}"))?;
            let (vault, warning) = unlock_with_password(store.clone(), &password, remember, keys.as_ref()).map_err(|e| unlock_error(&e))?;
            Ok::<_, String>((items, store, vault, warning))
        })
        .await
        .map_err(|e| e.to_string())?
    };
    let done = Rc::new(RefCell::new(Some(done)));
    let weak = ui.as_weak();
    let report = {
        let done = done.clone();
        move |result: Result<(usize, Store, UnlockedVault, Option<String>), String>| {
            let (Some(ui), Some(gate), Some(done)) = (weak.upgrade(), self::gate(), done.borrow_mut().take()) else { return };
            match result {
                Ok((items, store, vault, warning)) => {
                    *gate.store.borrow_mut() = Some(store);
                    ui.global::<VaultUi>().set_creating(false);
                    opened(&ui, &gate, vault);
                    if let Some(w) = warning {
                        overlay::toast_error(&w);
                    }
                    done(&ui, Ok(items));
                }
                Err(why) => {
                    // The restore left the database as it was, or absent: open whatever is there again.
                    if let Some(db) = &gate.db
                        && db.exists()
                    {
                        match Store::open(db) {
                            Ok(store) => *gate.store.borrow_mut() = Some(store),
                            Err(e) => overlay::toast_error(&format!("Could not open the vault database: {e}")),
                        }
                    }
                    done(&ui, Err(why));
                }
            }
        }
    };
    if let Err(e) = run_async(job, report.clone()) {
        report(Err(e));
    }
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
    fn a_remembered_key_past_its_period_is_deleted_and_the_password_is_asked() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        let id = new_vault(&dir, &keys, true);
        let start = now_ms();
        assert!(matches!(boot_at(&dir.db(), &keys, start + 6 * DAY_MS), Ok((Boot::Unlocked(..), None))));

        assert!(is_locked(&boot_at(&dir.db(), &keys, start + 8 * DAY_MS)));
        assert!(keys.get(&id).unwrap().is_none(), "the key is gone from the keychain");

        // Typing the password with Remember on starts a new period.
        let store = Store::open(&dir.db()).unwrap();
        unlock_with_password(store, PW, true, &keys).unwrap();
        assert!(matches!(boot_at(&dir.db(), &keys, now_ms() + 6 * DAY_MS), Ok((Boot::Unlocked(..), None))));
    }

    #[test]
    fn an_expired_key_the_keychain_will_not_delete_still_does_not_open_the_vault() {
        let dir = TempDir::new();
        new_vault(&dir, &MemKeys::default(), true);
        let broken = MemKeys { broken: true, ..MemKeys::default() };
        let b = boot_at(&dir.db(), &broken, now_ms() + 8 * DAY_MS);
        assert!(is_locked(&b));
        assert!(matches!(b, Ok((_, Some(_)))), "the failure is reported");
    }

    #[test]
    fn a_vault_remembered_before_periods_existed_counts_from_its_next_launch() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        let (store, vault, _) = create_vault(&dir.db(), None, PW, false, &keys, cheap()).unwrap();
        // As earlier versions left it: the key kept, the choice recorded, no period.
        keys.set(vault.vault_id(), &vault.export_key()).unwrap();
        store.set_meta(META_REMEMBER, "1").unwrap();
        drop((store, vault));

        let update = now_ms() + 100 * DAY_MS;
        assert!(matches!(boot_at(&dir.db(), &keys, update), Ok((Boot::Unlocked(..), None))));
        assert!(matches!(boot_at(&dir.db(), &keys, update + 6 * DAY_MS), Ok((Boot::Unlocked(..), None))));
        assert!(is_locked(&boot_at(&dir.db(), &keys, update + 8 * DAY_MS)));
    }

    #[test]
    fn the_period_picked_decides_how_long_the_key_opens_the_vault() {
        let dir = TempDir::new();
        let keys = MemKeys::default();
        new_vault(&dir, &keys, false);
        let store = Store::open(&dir.db()).unwrap();
        store.set_meta(META_REMEMBER_DAYS, "30").unwrap();
        unlock_with_password(store, PW, true, &keys).unwrap();
        assert!(matches!(boot_at(&dir.db(), &keys, now_ms() + 29 * DAY_MS), Ok((Boot::Unlocked(..), None))));
        assert!(is_locked(&boot_at(&dir.db(), &keys, now_ms() + 31 * DAY_MS)));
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

    /// The app on this test's thread: Windows lets winit's event loop live off the main thread. The loop never runs,
    /// and winit allows one per process, so only this test builds it.
    #[cfg(windows)]
    fn test_app() -> App {
        use slint::winit_030::winit::event_loop::EventLoop;
        use slint::winit_030::winit::platform::windows::EventLoopBuilderExtWindows;
        let mut events = EventLoop::with_user_event();
        events.with_any_thread(true);
        slint::BackendSelector::new().with_winit_event_loop_builder(events).select().unwrap();
        App::new().unwrap()
    }

    /// Settings → Security → Remember on this device, then Lock: the lock screen's switch shows the choice the user
    /// made, so an unlock does not quietly put the key back in the keychain after the user turned remembering off
    /// (and a user who keeps it on is not asked again).
    #[cfg(windows)]
    #[test]
    fn locking_shows_remember_as_the_user_left_it() {
        let ui = test_app();
        for remember in [false, true] {
            let dir = TempDir::new();
            let keys = Arc::new(MemKeys::default());
            let id = new_vault(&dir, keys.as_ref(), !remember);
            let store = Store::open(&dir.db()).unwrap();
            let vault = Vault::unlock(store.clone(), PW).unwrap();
            GATE.with(|g| {
                *g.borrow_mut() = Some(Rc::new(Gate {
                    vault: Rc::new(RefCell::new(Some(vault))),
                    db: Some(dir.db()),
                    store: RefCell::new(Some(store.clone())),
                    keys: keys.clone(),
                    settings_path: None,
                    on_unlocked: Box::new(|_| {}),
                    runtime: Box::new(|| Err("no runtime in tests".to_owned())),
                    sync: RefCell::default(),
                    replace_confirmed: Cell::new(false),
                }));
            });

            set_remember(&ui, remember);
            lock(&ui);
            // What the lock screen runs as it comes in.
            crate::auth_ui::refresh_device(&ui);
            let offered = ui.global::<VaultUi>().get_remember();
            assert_eq!(offered, remember, "the lock screen offers what the user chose");

            unlock_with_password(store, PW, offered, keys.as_ref()).unwrap();
            assert_eq!(keys.get(&id).unwrap().is_some(), remember, "the keychain holds the key only when asked to");
            GATE.with(|g| g.borrow_mut().take());
        }
    }

    #[test]
    fn sync_status_counts_minutes_in_words() {
        assert_eq!(ago(30_000), "just now");
        assert_eq!(ago(60_000), "1 minute ago");
        assert_eq!(ago(2 * 60_000 + 5_000), "2 minutes ago");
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

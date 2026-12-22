//! Debug builds only: puts every screen on display without typing into the app, so it can be captured and compared
//! with the design boards. `ALTOR_DATA_DIR` names a throwaway data directory (core settings resolves its paths
//! there); while it is set the OS keychain is never read or written, and a vault filled with made-up items is created
//! in it on first launch. Every screen shows the boards' three terminals in the sidebar (ovh-relay pinned, staging-api,
//! a local pwsh) and the postgres rule running. `ALTOR_START_PAGE` picks the screen, by the part of the app it shows:
//! - shell and sidebar: hosts-list (Hosts, no host selected; also the hover pages of the sidebar and of the Hosts
//!   list), terminal (ovh-relay's terminal), settings, sidebar-hidden, sidebar-group (Group mode, "Local" folded),
//!   sidebar-custom (Custom mode), sidebar-drag (a terminal mid-drag over an empty group), menu-tab (a terminal's
//!   context menu in Custom mode, "Move to group" open), menu-term-group (the context menu of the custom group
//!   Deploy); motion: motion-page (Hosts, then Keychain: the page, the sidebar indicator and the key cards),
//!   motion-seg (Group to Custom and back), motion-settings-slide (into Settings and back), motion-sidebar-collapse
//!   (the sidebar folds away and returns), motion-fold (Production folds and unfolds), motion-term-drag (pwsh dragged
//!   over the empty Database group, then dropped there);
//! - hosts: hosts (drawer open on ovh-relay), hosts-narrow (1180 px wide, drawer beside a narrower list), hosts-group
//!   (Production picked), hosts-drag-column / hosts-drag-heading (raspberry held over Production's row in the group
//!   column / over its list heading), hosts-moved (raspberry just dropped into Production), menu-host (a host's
//!   context menu with its child menu open and a child row highlighted from the keyboard), menu-group (Production's
//!   context menu), group-dialog (host group); motion: motion-drawer (ovh-relay's drawer opens and closes),
//!   motion-host-rows (Production, then All hosts), motion-flash (raspberry moved into Production), motion-host-drop
//!   (raspberry dropped on Production's column row);
//! - keychain, known hosts, port forwarding: keychain (laptop-2026 open), keygen (Generate key), menu-key
//!   (laptop-2026's context menu), known-hosts, menu-known (the first entry's context menu), known-details (its "Show
//!   key details"), forwards (postgres open), forwards-new (a new rule), menu-rule (postgres's context menu);
//! - files: ovh-relay's Files view with made-up listings (`C:\Users\tu\app` and `/srv/app`, none selected, build.tar.gz
//!   uploading at 62%), files-menu (the same with a server row's context menu open), files-crumbs (the folders menu of
//!   the server's "srv" crumb), files-edit (the server's address bar being typed in), files-filter (the server pane
//!   filtered by "sh"), files-new-folder (the server pane's "New folder" row), files-queue (the transfers list open), files-edit-with
//!   (the program picker over it), files-filter-typed ("sh" typed into the server's filter through the window; ends the
//!   process with exit code 3 when it does not filter);
//!   motion: motion-queue (the transfers list opens and closes), motion-file-rows (the server pane opens logs),
//!   motion-view-swap (ovh-relay's terminal turns to its files and back);
//! - settings and backup: settings-terminal, settings-sync, settings-security, settings-about, settings-backup (each
//!   section of Settings), select (the Settings font list), change-password, export (the Export dialog over Backup),
//!   export-master (the Export dialog with the master password asked), restore-review-replace /
//!   restore-review-replace-sync / restore-review-notes / restore-review-changed / restore-error (the Restore dialog
//!   with Replace picked, on a synced vault, with the merge notes, after the vault changed, after a refused password),
//!   restore-file / restore-password / restore-review (the Restore dialog at each step, the boards' backup file
//!   picked); motion: motion-restore-step (the Restore dialog takes a file), motion-scheme (Solarized Dark picked and
//!   back);
//! - lock screen, shown after it has read the device: auth-local (first run), auth-local-restore (first run, restore
//!   from a backup), auth-self and auth-self-probe (first run, Self-hosted, its address checked), auth-cloud and
//!   auth-totp (first run, Altor Cloud, its two-step code asked), auth-unlock (the demo vault locked), auth-switch (the
//!   demo vault locked, the Self-hosted tab picked), export-locked (the same with its Export dialog);
//! - account vaults, first run: auth-cloud-server (the account server unfolded), auth-cloud-error (a refused sign-in),
//!   auth-cloud-narrow (the smallest window), auth-self-accounts / auth-self-error (a server that keeps accounts); over
//!   the locked demo vault, drawn as an account's: auth-unlock-account, auth-unlock-self (on a server of one's own),
//!   auth-unlock-key (its Secret Key asked for), auth-unlock-key-wrong, auth-unlock-key-changed (changed on another
//!   device); auth-replace (the question before an account
//!   replaces the demo vault); once open: account-new-password, account-new-key (-here: made on this device; -typed: its
//!   key asked for as well), account-finish, account-finish-code,
//!   account-finish-out; settings-sync-account (Settings → Sync of an account's vault); Settings → Account:
//!   settings-account, settings-account-none (the demo vault, which has none), settings-account-offline,
//!   settings-account-kit (the kit not saved yet), settings-account-unfinished, settings-signed-out,
//!   settings-signed-out-key, settings-account-loading and settings-account-failed (its devices on their way, or not
//!   to be had), settings-account-revoke (the question first), settings-account-revoking; over it, the master password
//!   asked for: account-reveal, account-reveal-wrong, account-reveal-kit, account-reveal-device; and then account-key,
//!   account-add-device (each also -unsure: a newer key is not confirmed); account-sign-out; settings-account-two-step (two-step verification off); changing how to sign
//!   in: change-password-account, -wrong, -mismatch, -busy, -offline and -unsure (the answer was lost); change-key,
//!   -busy, -done (the new key), -not-kept (the keychain refused it) and -unsure; two-step-on, two-step-scan, two-step-scan-wrong, two-step-off and
//!   two-step-off-wrong;
//! - setting an account up, first run: auth-setup (the form empty), auth-setup-link, auth-setup-code (a code alone, its
//!   server and login typed), auth-setup-busy, auth-setup-finishing, auth-setup-offline, auth-setup-invalid,
//!   auth-setup-kept (refused with an earlier setup's vault in place), auth-kit
//!   (the Emergency Kit), auth-kit-saved, auth-kit-failed, auth-kit-later (its dialog); over the locked demo vault:
//!   auth-setup-vault, auth-replace-setup;
//! - more of the lock screen's motion:
//!   motion-auth-mode (first run, Local to Self-hosted), motion-auth-view (first run, Local's restore view),
//!   motion-auth-enter (the open vault locks). The first-run pages need `ALTOR_NO_SEED=1` and an empty data directory;
//! - shared dialogs, menus and toasts: confirm (a dangerous text confirm), hostkey-new, hostkey-mismatch, unlock,
//!   quick-connect; motion: motion-menu (a host's context menu opens and closes), motion-dialog (a confirm opens and
//!   closes), motion-toast (a toast comes and goes);
//! - text: calibrate-text (the calibration sheet over the whole window: fixed lines of text in every UI size, weight
//!   and text tier, for measuring the visual gate's text tolerances).
//!
//! A motion page runs its transition once the page has settled; one with two legs runs the second as soon as the
//! boards' first leg would have ended. Any other page name is reported on stderr and ends the process with exit code
//! 2. The vault holds the design boards' data, with a copy of it kept as the vault a replace left behind
//! (`altor.db.bak`, Dec 8); nothing in it connects or starts by itself, the rules marked to start with the vault
//! included.
//!
//! More switches, all optional:
//! - `ALTOR_POINTER=x,y[,down]`: once the page has settled the pointer moves to that point (logical pixels of the
//!   window), with the left button held when `down` is given;
//! - `ALTOR_MOTION_SCALE=<n>`: every `Theme.d-*` transition runs n times slower, also when the OS turned animations off;
//! - `ALTOR_MOTION_MARK=<file>`: a motion page writes the Unix time (ms) its transition fires at into that file shortly
//!   before firing it, so a capture can time its frames;
//! - `ALTOR_MOTION_SNAPSHOTS=<dir>` and `ALTOR_MOTION_SNAPSHOT_AT=<ms>:<offset>,…`: a motion page also renders its own
//!   frames at those times from the fire into that directory (`snapshot_frames`).

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use altor_shell_core::backup::BackupError;
use altor_shell_core::keys::generate_ed25519_from_seed;
use altor_shell_core::settings::{self as core_settings, Settings};
use altor_shell_core::sftp::{EntryKind, FsEntry};
use altor_shell_core::sftp_transfer::{Direction, TransferState, TransferUpdate};
use altor_shell_core::ssh::{ConnKey, Target};
use altor_shell_core::store::Store;
use altor_shell_core::sync;
use altor_shell_core::vault::{
    AuthMethod, Forward, ForwardKind, Group, Host, Item, ItemData, KdfParams, Key, KnownHost, KnownHostSource, Vault,
};
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::device_secrets::DeviceSecrets;
use crate::tabs::{Active, GroupId, ROW_DROP, ROW_TERM, Signin, Status, TabId, TabView};
use crate::vault_ui::KeyStore;
use crate::{
    AccountDevice, AccountReveal, AccountState, AccountUi, App, AuthBridge, DevicesState, AuthMode, AuthStatus, AuthView, BackupBridge, BackupFile, BackupKindRow, FilesBridge, ForwardsBridge, HostsBridge, KeysBridge, MenuRow, Nav, Ov, Page, Prefs, ProbeKind, SshUi, Terms, Theme, VaultUi, overlay, ssh_session, BackupStatus, RestoreMode, TwoStep,
};

/// Master password of the demo vault.
pub const PASSWORD: &str = "correct horse battery";

const HOST_OVH: &str = "demo-host-ovh-relay";
const HOST_API: &str = "demo-host-staging-api";
const HOST_DB: &str = "demo-host-db-primary";
const HOST_BASTION: &str = "demo-host-bastion";
const HOST_PI: &str = "demo-host-raspberry";
const KEY_LAPTOP: &str = "demo-key-laptop";
const GROUP_PRODUCTION: &str = "demo-group-production";
const FORWARD_POSTGRES: &str = "demo-forward-postgres";
const KNOWN_FIRST: &str = "demo-known-0";
/// The group column's "All hosts" row.
const ALL_HOSTS: &str = "@all";
/// Where the boards open the context menus (window points): a host's, Production's in the group column, the custom
/// group Deploy's, laptop-2026's, the first known host's and postgres's.
const MENU_HOST_AT: (f32, f32) = (560.0, 230.0);
const MENU_GROUP_AT: (f32, f32) = (365.0, 169.0);
const MENU_TERM_GROUP_AT: (f32, f32) = (120.0, 290.0);
const MENU_KEY_AT: (f32, f32) = (460.0, 200.0);
const MENU_KNOWN_AT: (f32, f32) = (700.0, 248.0);
const MENU_RULE_AT: (f32, f32) = (600.0, 206.0);
/// Where the boards' drag of raspberry ends: the middle of Production's row in the group column, and of its heading
/// in the list, measured on the board with its groups in the app's order (Home lab, then Production).
const DROP_ON_COLUMN: (f32, f32) = (365.0, 203.0);
const DROP_ON_HEADING: (f32, f32) = (578.0, 367.0);
/// The boards' durations (ms) of the first leg of the two-leg motion pages.
const MENU_IN_MS: u64 = 160;
const DIALOG_IN_MS: u64 = 260;
const TOAST_IN_MS: u64 = 340;
const SEG_MS: u64 = 320;
const SETTINGS_SLIDE_MS: u64 = 360;
const SIDEBAR_MS: u64 = 320;
const FOLD_MS: u64 = 300;
const TERM_DRAG_MS: u64 = 260;
const DRAWER_MS: u64 = 300;
/// How long after its page shows hosts-moved drops raspberry. A capture with the script's default wait lands about
/// 5.5 s after the page shows, so about 3 s after the drop: after the row's highlight (1.4 s), before the toast with
/// Undo leaves.
const MOVED_AFTER: Duration = Duration::from_millis(2500);
/// Between writing the motion marker and firing the transition: time for the capture to read the marker before its
/// first frame is due.
const MOTION_LEAD: Duration = Duration::from_millis(1000);
/// How long before its first frame is due each leg of a motion page fires. None: the gate sets the boards' animations
/// to each frame's time from their start, so both sides fire on time.
const LEG_LEAD: Duration = Duration::from_millis(0);
/// Mockup ms between the end of a motion page's first leg and its second, so the first leg's last frame and the second
/// leg's first are two states (`LEG_GAP_MS` in scripts/visual-gate-cdp.mjs; a gate test keeps them equal).
const LEG_GAP_MS: u64 = 50;
/// Top-left corner and width of the Settings font trigger, for the select start page.
const SELECT_AT: (f32, f32) = (886.0, 168.0);
const SELECT_W: f32 = 204.0;
/// The boards' font list, and the font they show picked (the bundled one, as a fresh vault has it).
const BOARD_FONTS: [&str; 4] = ["JetBrains Mono (bundled)", "Cascadia Mono", "Consolas", "Geist Mono"];
const BOARD_FONT: &str = "JetBrains Mono (bundled)";
/// Where the boards open a server row's context menu, and the folders menu of the server's "srv" crumb (4 px under its
/// ›, where the crumb asks for it).
const FILES_MENU_AT: (f32, f32) = (1138.0, 415.0);
const CRUMB_MENU_AT: (f32, f32) = (1011.0, 133.0);
/// More of the boards' first-leg durations (ms): the transfers list, the terminal / files swap, a colour scheme pick.
const QUEUE_MS: u64 = 340;
const VIEW_SWAP_MS: u64 = 300;
const SCHEME_MS: u64 = 260;
/// How long after its page shows a dialog over Settings opens: opened together, Settings takes the keys back.
const DIALOG_AFTER: Duration = Duration::from_millis(300);
/// Settings sections, as `Prefs.section` numbers them.
const SECTION_APPEARANCE: i32 = 0;
const SECTION_TERMINAL: i32 = 1;
const SECTION_SYNC: i32 = 2;
const SECTION_SECURITY: i32 = 3;
const SECTION_ABOUT: i32 = 4;
const SECTION_BACKUP: i32 = 5;
const SECTION_ACCOUNT: i32 = 6;
/// Where the Export dialog's "Use my master password" switch sits (window points).
const EXPORT_SAME_SWITCH: (f32, f32) = (465.0, 464.0);
/// When the demo vault's copy was left behind by a replace: Dec 8 2026, 12:00 UTC.
const OLD_VAULT_REPLACED_AT: u64 = 1_796_731_200;
/// Lock-screen pages: they show once the lock screen is up, the vault still locked. The first-run ones run without the
/// demo vault (`ALTOR_NO_SEED`); the others keep it locked (`LOCKED_VAULT_PAGES`).
const LOCK_PAGES: [&str; 36] = [
    "auth-local",
    "auth-local-restore",
    "auth-unlock",
    "auth-self",
    "auth-self-probe",
    "auth-switch",
    "auth-cloud",
    "auth-totp",
    "export-locked",
    "motion-auth-mode",
    "motion-auth-view",
    "auth-cloud-server",
    "auth-cloud-error",
    "auth-cloud-narrow",
    "auth-self-accounts",
    "auth-self-error",
    "auth-unlock-account",
    "auth-unlock-self",
    "auth-unlock-key",
    "auth-unlock-key-wrong",
    "auth-unlock-key-changed",
    "auth-replace",
    "auth-setup",
    "auth-setup-link",
    "auth-setup-code",
    "auth-setup-busy",
    "auth-setup-finishing",
    "auth-setup-offline",
    "auth-setup-invalid",
    "auth-setup-kept",
    "auth-setup-vault",
    "auth-replace-setup",
    "auth-kit",
    "auth-kit-saved",
    "auth-kit-failed",
    "auth-kit-later",
];
const LOCKED_VAULT_PAGES: [&str; 11] = [
    "auth-unlock",
    "auth-switch",
    "export-locked",
    "auth-unlock-account",
    "auth-unlock-self",
    "auth-unlock-key",
    "auth-unlock-key-wrong",
    "auth-unlock-key-changed",
    "auth-replace",
    "auth-setup-vault",
    "auth-replace-setup",
];
/// How long after the lock screen comes up a lock-screen page sets itself up: the window is showing by then.
const LOCK_SCREEN_AFTER: Duration = Duration::from_millis(400);
/// The boards' Self-hosted server, its check's answer and the Altor Cloud account.
const SYNC_URL: &str = "https://sync.example.net";
/// The access token the demo vault keeps for that server; never sent anywhere.
const SYNC_TOKEN: &str = "altor_tk_8a7d6f";
/// How long the boards' SSH sessions have been connected.
const CONNECTED_FOR: Duration = Duration::from_secs(11 * 60);
const PROBE_ANSWER: &str = "altor-server 0.3.1 · access-token mode · 38 ms";
const ACCOUNT_EMAIL: &str = "tu@altor.dev";
/// Reads as a setup link; no server knows its code.
const SETUP_LINK: &str = "altor://setup?server=https%3A%2F%2Fapi-shell.altor.dev&login=tu%40altor.dev&code=9F2K-7QXM-31PD";
const SETUP_CODE: &str = "9F2K-7QXM-31PD";
/// Reads as a Secret Key; no account has it.
const ACCOUNT_KEY: &str = "A1-QX7M2K-9TR4V-WB3HN-6PZDY-F8CJE-5GSKA2-W";

/// The harness is on: a throwaway data directory was named.
pub fn active() -> bool {
    std::env::var_os("ALTOR_DATA_DIR").is_some_and(|d| !d.is_empty())
}

fn page() -> String {
    std::env::var("ALTOR_START_PAGE").unwrap_or_default()
}

/// The start screen is on the lock screen of the demo vault, which stays locked.
pub fn wants_locked() -> bool {
    let page = page();
    page == "unlock" || LOCKED_VAULT_PAGES.contains(&page.as_str())
}

/// `ALTOR_POINTER`'s `x,y[,down]`: a point in logical pixels and whether the left button is held there.
fn parse_pointer(text: &str) -> Option<(f32, f32, bool)> {
    let mut parts = text.split(',').map(str::trim);
    let mut coord = || parts.next()?.parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0);
    let (x, y) = (coord()?, coord()?);
    let down = match parts.next() {
        None => false,
        Some("down") => true,
        Some(_) => return None,
    };
    parts.next().is_none().then_some((x, y, down))
}

/// `ALTOR_MOTION_SCALE`: how many times slower transitions run; 1 when unset.
fn motion_scale() -> Result<f32, String> {
    let Ok(text) = std::env::var("ALTOR_MOTION_SCALE") else { return Ok(1.0) };
    text.trim().parse::<f32>().ok().filter(|v| v.is_finite() && *v > 0.0).ok_or_else(|| format!("ALTOR_MOTION_SCALE={text:?} is not a positive number"))
}

/// How long a page gets before the pointer moves or its transition fires: its own entry transitions, up to 500 ms
/// each at full speed, have ended by then.
fn settle(scale: f32) -> Duration {
    Duration::from_millis(1000 + (500.0 * scale) as u64)
}

/// A harness switch the capture depends on is unusable: say why and end the run, so no capture is taken of a page the
/// switch did not reach.
fn fail(why: &str) -> ! {
    eprintln!("screenshot harness: {why}");
    std::process::exit(2);
}

/// Stands in for the OS keychain: remembers nothing, so the real one is never touched.
pub struct NoKeychain;

impl KeyStore for NoKeychain {
    fn get(&self, _: &str) -> Result<Option<Zeroizing<[u8; altor_shell_core::vault::KEY_LEN]>>, String> {
        Ok(None)
    }
    fn set(&self, _: &str, _: &[u8; altor_shell_core::vault::KEY_LEN]) -> Result<(), String> {
        Ok(())
    }
    fn delete(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

impl DeviceSecrets for NoKeychain {
    fn read(&self, _: &str, _: &str) -> Result<Option<Zeroizing<String>>, String> {
        Ok(None)
    }
    fn write(&self, _: &str, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn remove(&self, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// The window size the design boards are drawn at.
pub fn size_window(ui: &App) {
    if !active() {
        return;
    }
    ui.window().set_size(slint::LogicalSize::new(1440.0, 900.0));
}

/// Creates the demo vault at `db` when there is none yet.
pub fn seed(db: &Path) -> Result<(), String> {
    if db.exists() {
        return Ok(());
    }
    if let Some(dir) = db.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let store = Store::open(db).map_err(|e| e.to_string())?;
    let mut vault = Vault::create(store, PASSWORD, KdfParams::default()).map_err(|e| e.to_string())?;
    for item in demo_items()? {
        vault.put(item).map_err(|e| e.to_string())?;
    }
    // Closed first, so the copy holds everything written.
    drop(vault);
    seed_old_vault(db)
}

/// Keeps a copy of the demo vault where a replace leaves the vault it replaced, dated as the boards date it.
fn seed_old_vault(db: &Path) -> Result<(), String> {
    let bak = sync::backup_path(db);
    std::fs::copy(db, &bak).map_err(|e| e.to_string())?;
    let file = std::fs::File::options().write(true).open(&bak).map_err(|e| e.to_string())?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(OLD_VAULT_REPLACED_AT)).map_err(|e| e.to_string())
}

fn item(id: &str, data: ItemData) -> Item {
    Item { id: id.to_owned(), data }
}

fn demo_items() -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    items.push(item(GROUP_PRODUCTION, ItemData::Group(Group { name: "Production".into(), parent_id: None })));
    items.push(item("demo-group-homelab", ItemData::Group(Group { name: "Home lab".into(), parent_id: None })));

    // The RSA keys carry Ed25519 material under their RSA label: generating RSA keys would slow every fresh launch.
    // Each key comes from a fixed seed, so its fingerprint and public key read the same on every launch.
    let keys = [
        (KEY_LAPTOP, "laptop-2026", None, [1; 32]),
        ("demo-key-deploy", "deploy-rsa", Some("RSA 4096"), [2; 32]),
        ("demo-key-hiep", "hiep", Some("RSA 2048"), [3; 32]),
    ];
    for (id, label, rsa, seed) in keys {
        let made = generate_ed25519_from_seed(&seed, label)?;
        let kind = rsa.map_or(made.info.kind, str::to_owned);
        items.push(item(
            id,
            ItemData::Key(Key {
                label: label.into(),
                kind,
                private: made.private,
                public: made.info.public,
                passphrase: Zeroizing::new(String::new()),
            }),
        ));
    }

    let (prod, home) = (Some(GROUP_PRODUCTION), Some("demo-group-homelab"));
    let (by_key, password, interactive) = (AuthMethod::Key, AuthMethod::Password, AuthMethod::KeyboardInteractive);
    let hosts = [
        (HOST_OVH, "ovh-relay", "203.0.113.50", 22, "root", prod, by_key, Some(KEY_LAPTOP), "debian"),
        (HOST_API, "staging-api", "10.0.4.21", 22, "deploy", prod, by_key, Some(KEY_LAPTOP), "ubuntu"),
        (HOST_DB, "db-primary", "10.0.4.10", 2222, "postgres", prod, by_key, Some("demo-key-deploy"), "debian"),
        (HOST_PI, "raspberry", "192.168.1.99", 22, "root", home, password, None, "ubuntu"),
        ("demo-host-nas-home", "nas-home", "192.168.1.20", 22, "admin", home, password, None, "synology"),
        (HOST_BASTION, "bastion", "bastion.example.net", 22, "ops", None, interactive, None, "alpine"),
    ];
    for (id, label, address, port, user, group, auth, key, os) in hosts {
        items.push(item(
            id,
            ItemData::Host(Host {
                label: label.into(),
                address: address.into(),
                port,
                user: user.into(),
                group_id: group.map(str::to_owned),
                auth,
                key_id: key.map(str::to_owned),
                os: os.into(),
                ..Host::default()
            }),
        ));
    }

    // postgres and socks-proxy start with the vault, as on the boards; with the harness on, `forwards::on_unlocked`
    // starts nothing, so the hosts are never dialled.
    let forwards = [
        (FORWARD_POSTGRES, "postgres", ForwardKind::Local, HOST_DB, "127.0.0.1", 5432, "localhost", 5432, true),
        ("demo-forward-socks", "socks-proxy", ForwardKind::Dynamic, HOST_BASTION, "127.0.0.1", 1080, "", 0, true),
        ("demo-forward-webhook", "webhook-dev", ForwardKind::Remote, HOST_API, "0.0.0.0", 8080, "localhost", 3000, false),
    ];
    for (id, label, kind, host, bind_addr, bind_port, dest_host, dest_port, auto_start) in forwards {
        items.push(item(
            id,
            ItemData::Forward(Forward {
                label: label.into(),
                kind,
                host_id: Some(host.into()),
                bind_addr: bind_addr.into(),
                bind_port,
                dest_host: dest_host.into(),
                dest_port,
                auto_start,
            }),
        ));
    }

    // Host names as known_hosts writes them (a port only when it is not 22); added Nov 28, Dec 2, Dec 5 and Dec 6
    // 2026 (UTC); fingerprints open and close as the boards abbreviate them.
    let known = [
        ("203.0.113.50", "ssh-ed25519", "SHA256:q9XcR2mLw0pV7nYqT8yH3bB5vD1sE6gJ4kL0oP2T4aE", false, KnownHostSource::Tofu, 1_795_824_000_000),
        ("[10.0.4.10]:2222", "ssh-ed25519", "SHA256:7Hn1Hk4Pz8bNs3yTq1mWr5Lx7Vd2Ce9Fg6Ja0KokL0p", false, KnownHostSource::Tofu, 1_796_169_600_000),
        ("10.0.4.21", "ecdsa-sha2-nistp256", "SHA256:Vb3rQz7Lm2xVb5nRk0tYp8Ws3Dh6Jf1Gc4Ae9MuQ81z", false, KnownHostSource::Tofu, 1_796_428_800_000),
        ("192.168.1.99", "ssh-ed25519", "SHA256:RKxtb3Tn8QwLp6cYz2mK5Rv1Xs9Dg4Hj7Fa0Ue30Sf4", false, KnownHostSource::Tofu, 1_796_515_200_000),
        ("|1|kXq3vT9mPa1bC2dE3fG4hI5jK6o=|aB1cD2eF3gH4iJ5kL6mN7oP8qR9=", "ssh-rsa", "SHA256:Lm2PZx9q3rT0mPa1bC2dE3fG4hI5jK6lM7nO8pQ9wQe", true, KnownHostSource::Imported, 0),
    ];
    for (i, (host_port, alg, fingerprint, hashed, source, added_at)) in known.into_iter().enumerate() {
        items.push(item(
            &format!("demo-known-{i}"),
            ItemData::KnownHost(KnownHost {
                host_port: host_port.into(),
                key_type: alg.into(),
                fingerprint: fingerprint.into(),
                public_key: String::new(),
                hashed,
                source,
                algorithm: alg.into(),
                added_at,
            }),
        ));
    }

    // Sync set up with the boards' server, so the open vault reads as synced with it (the harness never dials it).
    // Not on motion-auth-enter: the vault locks there, and the boards' lock screen is a local vault's.
    if page() != "motion-auth-enter" {
        let sync = sync::SyncConfig { url: SYNC_URL.into(), token: SYNC_TOKEN.into() };
        items.push(item(core_settings::VAULT_ITEM_ID, ItemData::Settings(Settings { sync: Some(sync), ..Settings::default() })));
    }
    Ok(items)
}

/// Shows a start screen that lives on the lock screen, once the vault gate has put the lock screen up and the lock
/// screen has read the device. Any other page: does nothing.
pub fn show_locked_page(ui: &App) {
    let page = page();
    if !active() || !LOCK_PAGES.contains(&page.as_str()) {
        return;
    }
    let (scale, pointer) = read_switches(ui);
    // `size_window` lays the window out before the lock screen's bridge is wired, so `AuthScreen` init has already run
    // and its `refresh-device` went unheard: read the device as init would, so the page's state is set on top of it.
    ui.global::<AuthBridge>().invoke_refresh_device();
    later(ui, LOCK_SCREEN_AFTER, move |ui| {
        show_on_lock_screen(ui, &page, scale);
        point_when_settled(ui, scale, pointer);
    });
}

/// Shows the start screen once the vault is open and the pages have read it.
pub fn show_start_page(ui: &App, ctx: &Rc<AppCtx>) {
    if !active() {
        return;
    }
    let (scale, pointer) = read_switches(ui);
    let ctx = ctx.clone();
    later(ui, Duration::from_millis(400), move |ui| {
        show(ui, &ctx, scale);
        point_when_settled(ui, scale, pointer);
    });
}

/// The switches every page obeys: the motion scale, set on the theme here, and the pointer. A page captured still (no
/// motion marker asked for) shows its loops at rest, as the boards' still frames do; a motion page holds its status
/// pulse rings at one time of their loop, as the gate holds the boards' (the rings loop for ever, so each side would
/// otherwise show them at whatever phase its clock had reached).
fn read_switches(ui: &App) -> (f32, Option<(f32, f32, bool)>) {
    let scale = motion_scale().unwrap_or_else(|e| fail(&e));
    if std::env::var_os("ALTOR_MOTION_MARK").is_none_or(|m| m.is_empty()) {
        ui.global::<Theme>().set_still(true);
    } else {
        ui.global::<Theme>().set_pulse_pinned(true);
    }
    if scale != 1.0 {
        let theme = ui.global::<Theme>();
        theme.set_motion_scale(scale);
        // Slowed frames are compared with the boards' motion, whatever the OS animation switch says.
        theme.set_reduced_motion(false);
    }
    let pointer = match std::env::var("ALTOR_POINTER") {
        Ok(text) if !text.trim().is_empty() => {
            Some(parse_pointer(&text).unwrap_or_else(|| fail(&format!("ALTOR_POINTER={text:?} is not x,y or x,y,down"))))
        }
        _ => None,
    };
    (scale, pointer)
}

/// Puts the pointer where `ALTOR_POINTER` said once the page shown has settled.
fn point_when_settled(ui: &App, scale: f32, pointer: Option<(f32, f32, bool)>) {
    let Some((x, y, down)) = pointer else { return };
    later(ui, settle(scale), move |ui| put_pointer(ui, x, y, down));
}

/// Sets the lock screen up as `page` shows it. Every password field starts empty, as on the boards.
fn show_on_lock_screen(ui: &App, page: &str, scale: f32) {
    ui.global::<VaultUi>().set_password("".into());
    // The boards show "Remember on this device" on; the harness keychain keeps nothing, so it is only drawn.
    ui.global::<VaultUi>().set_remember(true);
    let b = ui.global::<AuthBridge>();
    match page {
        "auth-local-restore" => b.set_local_view(AuthView::Restore),
        "auth-self" | "auth-switch" => b.set_mode(AuthMode::SelfHosted),
        // The address typed and its check answered, as the check would answer a reachable server.
        "auth-self-probe" => {
            b.set_mode(AuthMode::SelfHosted);
            ui.global::<VaultUi>().set_setup_url(SYNC_URL.into());
            b.set_probe(ProbeKind::Ok);
            b.set_probe_text(PROBE_ANSWER.into());
        }
        "auth-cloud" => b.set_mode(AuthMode::Cloud),
        // As a sign-in that needs the two-step code leaves it.
        "auth-totp" => {
            b.set_mode(AuthMode::Cloud);
            b.set_totp_email(ACCOUNT_EMAIL.into());
            b.set_totp_open(true);
        }
        // The switch warning's "Export a backup first".
        "export-locked" => {
            b.set_mode(AuthMode::SelfHosted);
            b.invoke_export_first();
        }
        "motion-auth-mode" => fire_motion(ui, scale, |ui| ui.global::<AuthBridge>().set_mode(AuthMode::SelfHosted)),
        "motion-auth-view" => fire_motion(ui, scale, |ui| ui.global::<AuthBridge>().set_local_view(AuthView::Restore)),
        "auth-cloud-server" => {
            b.set_mode(AuthMode::Cloud);
            b.set_cloud_server_open(true);
        }
        "auth-cloud-error" => {
            b.set_mode(AuthMode::Cloud);
            later(ui, DIALOG_AFTER, |ui| fill_sign_in(ui, ACCOUNT_EMAIL, "Email, master password or Secret Key doesn't match."));
        }
        "auth-cloud-narrow" => {
            ui.window().set_size(slint::LogicalSize::new(900.0, 700.0));
            b.set_mode(AuthMode::Cloud);
        }
        "auth-self-accounts" | "auth-self-error" => {
            b.set_mode(AuthMode::SelfHosted);
            ui.global::<VaultUi>().set_setup_url(SYNC_URL.into());
            b.set_probe(ProbeKind::Ok);
            b.set_probe_text("altor-server · accounts mode".into());
            b.set_self_accounts(true);
            if page == "auth-self-error" {
                later(ui, DIALOG_AFTER, |ui| {
                    fill_sign_in(ui, "alex", "This Secret Key belongs to another account. Check it against your Emergency Kit.");
                });
            }
        }
        "auth-unlock-account" => account_vault(ui, AuthMode::Cloud, true),
        "auth-unlock-self" => account_vault(ui, AuthMode::SelfHosted, true),
        "auth-unlock-key" => account_vault(ui, AuthMode::Cloud, false),
        "auth-unlock-key-wrong" => {
            account_vault(ui, AuthMode::Cloud, false);
            b.set_unlock_key_mismatch(true);
            b.set_cloud_unlock_status(refused("That Secret Key doesn't match this vault."));
        }
        "auth-unlock-key-changed" => {
            account_vault(ui, AuthMode::SelfHosted, false);
            b.set_unlock_key_changed(true);
            b.set_cloud_unlock_status(refused("That password doesn't open this vault."));
        }
        "auth-replace" => {
            b.set_mode(AuthMode::Cloud);
            b.set_replace_action(format!("Signing in as {ACCOUNT_EMAIL}").into());
            later(ui, DIALOG_AFTER, |ui| overlay::show_modal(ui, "account-replace"));
        }
        page if page.starts_with("auth-setup") || page == "auth-replace-setup" => setup_form(ui, page),
        page if page.starts_with("auth-kit") => {
            b.set_mode(AuthMode::Cloud);
            b.set_kit_secret_key(ACCOUNT_KEY.into());
            b.set_kit_open(true);
            match page {
                "auth-kit-saved" => b.set_kit_file(format!("Altor-Emergency-Kit-{ACCOUNT_EMAIL}.pdf").into()),
                "auth-kit-failed" => b.set_kit_error("Couldn't save the file. Pick another folder and try again.".into()),
                "auth-kit-later" => later(ui, DIALOG_AFTER, |ui| overlay::show_modal(ui, "account-kit-later")),
                _ => {}
            }
        }
        // auth-local, auth-unlock: the lock screen as it comes up.
        _ => {}
    }
}

/// The setup form as `page` shows it: from the Altor Cloud tab with a link, from the Self-hosted one with a code.
fn setup_form(ui: &App, page: &str) {
    ui.global::<AuthBridge>().set_mode(if page == "auth-setup-code" { AuthMode::SelfHosted } else { AuthMode::Cloud });
    // Picking another tab closes the form and empties the fields, once the change is noticed.
    let page = page.to_owned();
    later(ui, DIALOG_AFTER, move |ui| fill_setup_form(ui, &page));
}

fn fill_setup_form(ui: &App, page: &str) {
    let (b, v) = (ui.global::<AuthBridge>(), ui.global::<VaultUi>());
    b.set_setup_code_open(true);
    b.set_setup_host("api-shell.altor.dev".into());
    if page == "auth-setup" {
        return;
    }
    b.set_setup_text(SETUP_LINK.into());
    if page != "auth-setup-link" {
        v.set_password("Correct-horse-battery-7".into());
        v.set_confirm("Correct-horse-battery-7".into());
    }
    match page {
        "auth-setup-code" => {
            b.set_setup_text(SETUP_CODE.into());
            b.set_setup_server(SYNC_URL.into());
            b.set_setup_login("alex".into());
            b.set_probe(ProbeKind::Ok);
            b.set_probe_text("altor-server · accounts mode".into());
        }
        "auth-setup-busy" => b.set_setup_status(AuthStatus { busy: true, error: "".into() }),
        "auth-setup-finishing" => {
            b.set_setup_status(AuthStatus { busy: true, error: "".into() });
            b.set_setup_finishing(true);
        }
        "auth-setup-offline" => {
            b.set_setup_pending(crate::account::setup_pending(&altor_shell_core::account::AccountError::Offline, crate::account::ALTOR_CLOUD_URL).into());
        }
        "auth-setup-invalid" => {
            b.set_setup_status(refused("This setup code is invalid or already used."));
            b.set_setup_note("Ask for a new setup code. Nothing on this device was changed.".into());
        }
        "auth-setup-kept" => {
            let refused_code = crate::account::SetUpError::Kept { error: altor_shell_core::account::AccountError::InvalidSetupCode, old_vault: true };
            b.set_setup_status(refused("This setup code is invalid or already used."));
            b.set_setup_note(crate::account::set_up_note(&refused_code).into());
        }
        "auth-replace-setup" => {
            b.set_replace_action(format!("Setting up {ACCOUNT_EMAIL}").into());
            later(ui, DIALOG_AFTER, |ui| overlay::show_modal(ui, "account-replace"));
        }
        _ => {}
    }
}

fn refused(why: &str) -> AuthStatus {
    AuthStatus { busy: false, error: why.into() }
}

/// The sign-in form filled in, and refused.
fn fill_sign_in(ui: &App, login: &str, why: &'static str) {
    let b = ui.global::<AuthBridge>();
    b.set_cloud_fill_email(login.into());
    b.set_cloud_fill_sk(ACCOUNT_KEY.into());
    b.set_cloud_fill_tick(b.get_cloud_fill_tick() + 1);
    later(ui, DIALOG_AFTER, move |ui| ui.global::<AuthBridge>().set_cloud_status(refused(why)));
}

/// Draws the locked demo vault as an account's, with or without its Secret Key on this device.
fn account_vault(ui: &App, mode: AuthMode, key: bool) {
    let b = ui.global::<AuthBridge>();
    let cloud = mode == AuthMode::Cloud;
    b.set_device_account(true);
    b.set_device_mode(mode);
    b.set_device_title(if cloud { ACCOUNT_EMAIL } else { "alex" }.into());
    b.set_device_sub(if cloud { "api-shell.altor.dev" } else { "sync.example.net" }.into());
    b.set_device_initial(if cloud { "T" } else { "A" }.into());
    b.set_secret_key_found(key);
    b.set_unlock_needs_key(!key);
    b.set_mode(mode);
    if cloud {
        b.set_cloud_view(AuthView::Unlock);
    } else {
        b.set_self_view(AuthView::Unlock);
    }
}

/// Settings → Account as an account vault in `state` shows it.
fn account_settings(ui: &App, state: AccountState) {
    settings_page(ui, SECTION_ACCOUNT);
    let (b, p) = (ui.global::<AuthBridge>(), ui.global::<Prefs>());
    b.set_account_state(state);
    b.set_account_login("alex".into());
    b.set_account_server(SYNC_URL.into());
    b.set_account_host("sync.example.net".into());
    let device = |id: &str, name: &str, detail: &str| AccountDevice {
        id: id.into(),
        name: name.into(),
        detail: detail.into(),
        current: id == "1",
        revoking: id == "2" && page() == "settings-account-revoking",
    };
    let a = ui.global::<AccountUi>();
    a.set_devices(ModelRc::new(VecModel::from(vec![
        device("1", "DESKTOP-ALEX", "Windows · last seen just now · 203.0.113.7"),
        device("2", "MacBook Pro", "macOS · last seen 2 days ago · 198.51.100.24"),
        device("3", "iPhone", "iOS · last seen 9 days ago · 192.0.2.58"),
    ])));
    a.set_devices_state(DevicesState::Shown);
    a.set_two_step(if page() == "settings-account-two-step" || page().starts_with("two-step-on") { TwoStep::Off } else { TwoStep::On });
    if state == AccountState::SignedOut {
        p.set_sync_on(false);
        p.set_sync_label("Signed out".into());
        p.set_sync_status("Signed out · your changes sync after you sign in again".into());
        p.set_sync_tone(crate::Tone::Warn);
    }
}

/// A dialog of Settings → Account → Sign-in, opened as the page opens it and put in the state `page` names.
fn sign_in_dialog(ui: &App, page: &str) {
    use crate::account::{SignInError, TwoStepWork, change_failure, two_step_error};
    use altor_shell_core::account::AccountError;
    let a = ui.global::<AccountUi>();
    match page {
        p if p.starts_with("change-password") => a.invoke_change_password(),
        p if p.starts_with("change-key") => a.invoke_change_secret_key(),
        p if p.starts_with("two-step-off") => a.invoke_turn_off_two_step(),
        _ => a.invoke_set_up_two_step(),
    }
    if page.starts_with("two-step-scan") {
        const KEY: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        let uri = format!("otpauth://totp/Altor%20Shell:alex?secret={KEY}&issuer=Altor%20Shell&algorithm=SHA1&digits=6&period=30");
        a.set_qr(slint::Image::from_rgb8(crate::account_kit::qr_image(&uri)));
        a.set_two_step_key(crate::account_settings::in_fours(KEY).as_str().into());
    }
    let lost = || SignInError::Refused(AccountError::Unconfirmed);
    if page.ends_with("-busy") {
        a.set_change_status(AuthStatus { busy: true, error: "".into() });
    } else if page.ends_with("-unsure") {
        a.set_change_status(refused(&change_failure(&lost(), page.starts_with("change-key")).text));
        a.set_change_unsure(true);
    } else if page.ends_with("-mismatch") {
        a.set_change_status(refused("The two passwords don't match."));
    } else if page.ends_with("-offline") {
        ui.global::<Prefs>().set_sync_label("Offline".into());
    } else if page == "change-key-done" || page == "change-key-not-kept" {
        a.set_secret_key(ACCOUNT_KEY.into());
        if page == "change-key-not-kept" {
            a.set_key_note(crate::account_settings::key_not_kept("the keyring is locked").into());
        }
    } else if page == "change-password-account-wrong" {
        a.set_change_status(refused("That password doesn't open this account."));
    } else if page.ends_with("-wrong") {
        a.set_change_status(refused(&two_step_error(&SignInError::Refused(AccountError::InvalidTotp), TwoStepWork::Confirm)));
    }
}

/// Runs `f` `after` this long, while the window exists.
fn later(ui: &App, after: Duration, f: impl FnOnce(&App) + 'static) {
    let weak = ui.as_weak();
    Timer::single_shot(after, move || {
        if let Some(ui) = weak.upgrade() {
            f(&ui);
        }
    });
}

/// Moves the pointer to `x`, `y` and presses the left button there when `down`, as the window would hear it.
fn put_pointer(ui: &App, x: f32, y: f32, down: bool) {
    let position = slint::LogicalPosition::new(x, y);
    ui.window().dispatch_event(WindowEvent::PointerMoved { position });
    if down {
        ui.window().dispatch_event(WindowEvent::PointerPressed { position, button: PointerEventButton::Left });
    }
}

/// A click at `x`, `y`: the pointer goes there, presses and lets go.
fn click_at(ui: &App, x: f32, y: f32) {
    put_pointer(ui, x, y, true);
    ui.window().dispatch_event(WindowEvent::PointerReleased { position: slint::LogicalPosition::new(x, y), button: PointerEventButton::Left });
}

/// A motion page with two legs: `enter` fires as `fire_motion` fires a transition, `exit` `LEG_GAP_MS` after the
/// boards' first leg (`enter_ms`) has ended, both slowed as the app is. The exit is timed from the time written into
/// the marker, not from when `enter` ran, and `LEG_LEAD` early, as the enter is: the capture takes the exit leg's first
/// frame at that time.
fn fire_motion_legs(ui: &App, scale: f32, enter_ms: u64, enter: impl FnOnce(&App) + 'static, exit: impl FnOnce(&App) + 'static) {
    fire_motion_at(ui, scale, move |ui, fired_at| {
        enter(ui);
        let due = fired_at + Duration::from_millis(((enter_ms + LEG_GAP_MS) as f32 * scale) as u64);
        leg_fires_at(due);
        later(ui, due.saturating_duration_since(Instant::now() + LEG_LEAD + WAKE_EARLY), move |ui| {
            let at = Instant::now();
            wait_until(due - LEG_LEAD);
            exit(ui);
            render_due(ui, due, at);
        });
    });
}

/// Runs a motion page's transition once the page has settled. With `ALTOR_MOTION_MARK` set, the Unix time (ms) it
/// fires at goes into that file first, `MOTION_LEAD` ahead, so the capture can time its frames from it; it fires
/// `LEG_LEAD` before that time.
fn fire_motion(ui: &App, scale: f32, fire: impl FnOnce(&App) + 'static) {
    fire_motion_at(ui, scale, move |ui, _| fire(ui));
}

/// `fire_motion`, telling `fire` the time the marker gave for it.
fn fire_motion_at(ui: &App, scale: f32, fire: impl FnOnce(&App, Instant) + 'static) {
    let weak = ui.as_weak();
    Timer::single_shot(settle(scale), move || {
        // The time the marker gives, on the clock the second leg is timed with.
        let fired_at = Instant::now() + MOTION_LEAD;
        if let Some(mark) = std::env::var_os("ALTOR_MOTION_MARK").filter(|m| !m.is_empty()) {
            let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() + MOTION_LEAD;
            // Written aside and renamed into place, so the capture never reads a half-written time.
            let mark = PathBuf::from(mark);
            let part = mark.with_extension("part");
            if let Err(e) = std::fs::write(&part, at.as_millis().to_string()).and_then(|()| std::fs::rename(&part, &mark)) {
                fail(&format!("cannot write the motion marker {}: {e}", mark.display()));
            }
        }
        let frames = weak.clone();
        Timer::single_shot(MOTION_LEAD - LEG_LEAD - WAKE_EARLY, move || {
            if let Some(ui) = weak.upgrade() {
                let at = Instant::now();
                wait_until(fired_at - LEG_LEAD);
                fire(&ui, fired_at);
                render_due(&ui, fired_at, at);
            }
        });
        if let Some(ui) = frames.upgrade() {
            snapshot_frames(&ui, fired_at);
        }
    });
}

/// How long before its time a leg's or a frame's timer runs: longer than the window takes to draw one of its own frames
/// (a transition or a looping pulse keeps it drawing), so the timer is not held behind one; it waits out the rest
/// itself (`wait_until`).
const WAKE_EARLY: Duration = Duration::from_millis(50);

/// Holds the UI thread until `at`, then has the animations read that instant rather than the start of the event loop
/// pass that ran the timer: a leg fired then starts its transitions on that tick, a frame rendered then shows them on it.
fn wait_until(at: Instant) {
    while Instant::now() < at {
        std::hint::spin_loop();
    }
    slint::platform::update_timers_and_animations();
}

/// The frames `snapshot_frames` has still to render: where they go, each one's mockup ms and due time, and when the
/// legs fire.
struct Snapshots {
    dir: PathBuf,
    pending: Vec<(u64, Instant)>,
    fires: Vec<Instant>,
}

thread_local! {
    static SNAPSHOTS: std::cell::RefCell<Option<Snapshots>> = const { std::cell::RefCell::new(None) };
}

/// `ALTOR_MOTION_SNAPSHOTS=<dir>` with `ALTOR_MOTION_SNAPSHOT_AT=<ms>:<offset>,…`: the page renders its own frames,
/// each `offset` wall ms after the time the marker gives (before it when negative), into `<dir>/f<ms>.rgba` (the
/// window's RGBA rows) and `<dir>/f<ms>.txt` (`<width> <height> late <ms> render <ms>`). A frame shows the transition
/// on the tick of its due time: its timer runs `WAKE_EARLY` ahead and holds the UI thread until then, while a grab
/// of the window by another process is served on the UI thread behind whatever frame it is drawing, and can return a
/// frame drawn tens of ms later. A frame due when a leg fires is rendered by that leg right after it fired, on the tick
/// it fired on: the transition's first frame, which can take tens of ms to draw, does not come between.
fn snapshot_frames(ui: &App, fired_at: Instant) {
    let Some(dir) = std::env::var_os("ALTOR_MOTION_SNAPSHOTS").filter(|d| !d.is_empty()) else { return };
    let at = std::env::var("ALTOR_MOTION_SNAPSHOT_AT").unwrap_or_default();
    let frames = parse_snapshot_at(&at).unwrap_or_else(|| fail(&format!("ALTOR_MOTION_SNAPSHOT_AT={at:?} is not a list of ms:offset")));
    let pending: Vec<(u64, Instant)> = frames
        .into_iter()
        .map(|(ms, offset)| {
            let shift = Duration::from_millis(offset.unsigned_abs());
            (ms, if offset < 0 { fired_at.checked_sub(shift).unwrap_or(fired_at) } else { fired_at + shift })
        })
        .collect();
    for &(_, due) in &pending {
        let weak = ui.as_weak();
        Timer::single_shot(due.saturating_duration_since(Instant::now() + WAKE_EARLY), move || {
            let Some(ui) = weak.upgrade() else { return };
            let at_fire = SNAPSHOTS.with(|s| {
                s.borrow().as_ref().is_some_and(|s| s.fires.iter().any(|&f| f.max(due) - f.min(due) < Duration::from_millis(1)))
            });
            if at_fire {
                return;
            }
            let at = Instant::now();
            wait_until(due);
            render_due(&ui, due, at);
        });
    }
    SNAPSHOTS.with(|s| *s.borrow_mut() = Some(Snapshots { dir: PathBuf::from(dir), pending, fires: vec![fired_at] }));
}

/// A leg fires at `at`: the frame due then is the leg's to render (`render_due` right after it fired).
fn leg_fires_at(at: Instant) {
    SNAPSHOTS.with(|s| {
        if let Some(s) = s.borrow_mut().as_mut() {
            s.fires.push(at);
        }
    });
}

/// Renders every frame still to render that is due by `until`; `at` is when the timer that does it began to run, which
/// the frame's text reports as how late it was.
fn render_due(ui: &App, until: Instant, at: Instant) {
    let Some((dir, due)) = SNAPSHOTS.with(|s| {
        let mut s = s.borrow_mut();
        let s = s.as_mut()?;
        let (due, rest) = s.pending.drain(..).partition(|&(_, d)| d <= until);
        s.pending = rest;
        Some((s.dir.clone(), due))
    }) else {
        return;
    };
    for (ms, when) in due {
        let late = at.saturating_duration_since(when);
        let started = Instant::now();
        let shot = ui.window().take_snapshot().unwrap_or_else(|e| fail(&format!("cannot render frame f{ms}: {e}")));
        let render = started.elapsed();
        let (raw, txt) = (dir.join(format!("f{ms}.rgba")), dir.join(format!("f{ms}.txt")));
        let line = format!("{} {} late {} render {}", shot.width(), shot.height(), late.as_millis(), render.as_millis());
        // Written aside and renamed into place, the text last: the capture reads a frame once its text exists.
        let written = std::fs::write(raw.with_extension("part"), shot.as_bytes())
            .and_then(|()| std::fs::rename(raw.with_extension("part"), &raw))
            .and_then(|()| std::fs::write(txt.with_extension("tpart"), line))
            .and_then(|()| std::fs::rename(txt.with_extension("tpart"), &txt));
        if let Err(e) = written {
            fail(&format!("cannot write frame f{ms} into {}: {e}", dir.display()));
        }
    }
}

/// `ALTOR_MOTION_SNAPSHOT_AT`'s `<ms>:<offset>` pairs: a frame's mockup ms (its file name) and when it is rendered, in
/// wall ms from the fire.
fn parse_snapshot_at(text: &str) -> Option<Vec<(u64, i64)>> {
    let frames = text
        .split(',')
        .map(|pair| {
            let (ms, offset) = pair.split_once(':')?;
            Some((ms.trim().parse().ok()?, offset.trim().parse().ok()?))
        })
        .collect::<Option<Vec<_>>>()?;
    (!frames.is_empty()).then_some(frames)
}

fn vault_page(ui: &App, page: Page) {
    let nav = ui.global::<Nav>();
    nav.set_page(page);
    nav.invoke_navigate(page);
    ui.invoke_show_vault();
}

/// The terminals of the boards: ovh-relay (pinned) and staging-api (Production) running for 11 minutes, signed in
/// with the key laptop-2026, ovh-relay showing the boards' screen, and a local pwsh; the tabs the app opened itself
/// are closed. Returns the ids in that order.
fn demo_terminals(ctx: &Rc<AppCtx>) -> Option<[TabId; 3]> {
    let mut tabs = ctx.tabs.try_borrow_mut().ok()?;
    let first: Vec<TabId> = tabs.model().iter().map(|t| t.id).collect();
    let ssh = |tabs: &mut crate::tabs::Tabs, host: &str, label: &str, address: &str, user: &str, os: &str| {
        let target = Target { host: address.into(), port: 22, user: user.into() };
        let signin = Signin::SavedKey { id: KEY_LAPTOP.into(), label: "laptop-2026".into() };
        let avatar = Some(crate::hosts::avatar(os, label));
        let id = tabs.open_ssh(ConnKey::Host(host.into()), target, label, avatar, signin);
        tabs.set_status_for_harness(id, Status::Running);
        tabs.set_connected_for_harness(id, CONNECTED_FOR);
        id
    };
    let ovh = ssh(&mut tabs, HOST_OVH, "ovh-relay", "203.0.113.50", "root", "debian");
    let api = ssh(&mut tabs, HOST_API, "staging-api", "10.0.4.21", "deploy", "ubuntu");
    tabs.show_output_for_harness(ovh, ovh_relay_screen());
    let pwsh = tabs.new_local();
    tabs.rename(pwsh, "pwsh");
    for id in first {
        tabs.close(id);
    }
    tabs.toggle_pin(ovh);
    tabs.activate(Active::Tab(ovh));
    Some([ovh, api, pwsh])
}

/// What ovh-relay's terminal shows on the boards, each part in the colour the boards give it, the cursor after the
/// last prompt.
fn ovh_relay_screen() -> Vec<u8> {
    const GREEN: &str = "\x1b[38;2;52;211;153m";
    const BLUE: &str = "\x1b[38;2;96;205;255m";
    const DIM: &str = "\x1b[38;2;111;118;127m";
    const BRIGHT: &str = "\x1b[1;38;2;255;255;255m";
    const OFF: &str = "\x1b[0m";
    let prompt = format!("{GREEN}root@ovh-relay{OFF}:{BLUE}~{OFF}#");
    let log = |status: &str, ts: &str| format!("{DIM}{{\"level\":\"info\",\"ts\":{ts},\"msg\":\"handled request\",\"status\":{status}}}{OFF}");
    let lines = [
        "Welcome to Debian GNU/Linux 12 (bookworm) (GNU/Linux 6.8.0-49-generic x86_64)".to_owned(),
        String::new(),
        "  System load:  0.08               Processes:             142".to_owned(),
        "  Usage of /:   41.2% of 77.35GB   Users logged in:       1".to_owned(),
        "  Memory usage: 23%                IPv4 address for eth0: 203.0.113.50".to_owned(),
        String::new(),
        format!("{DIM}Last login: Mon Dec  8 19:42:11 2026 from 198.51.100.4{OFF}"),
        format!("{prompt} systemctl status caddy --no-pager"),
        format!("{GREEN}\u{25cf}{OFF} caddy.service - Caddy"),
        format!("     Loaded: loaded (/lib/systemd/system/caddy.service; {GREEN}enabled{OFF})"),
        format!("     Active: {BRIGHT}active (running){OFF} since Mon 2026-12-08 08:02:17 UTC; 11h ago"),
        "   Main PID: 812 (caddy)".to_owned(),
        "      Tasks: 9 (limit: 4553)".to_owned(),
        "     Memory: 38.4M".to_owned(),
        format!("{prompt} tail -n 3 /var/log/caddy/access.log"),
        log("200", "1796731201.2"),
        log("200", "1796731204.9"),
        log("304", "1796731210.4"),
        format!("{prompt} "),
    ];
    lines.join("\r\n").into_bytes()
}

/// Custom mode: Deploy (ovh-relay and staging-api of `terms`), the empty Database, and pwsh in Ungrouped. Returns
/// Deploy.
fn sidebar_custom(ui: &App, ctx: &Rc<AppCtx>, terms: [TabId; 3]) -> Option<GroupId> {
    let [ovh, api, _] = terms;
    let deploy = {
        let mut tabs = ctx.tabs.try_borrow_mut().ok()?;
        let deploy = tabs.new_group("Deploy");
        tabs.new_group("Database");
        tabs.move_to_group(ovh, Some(deploy));
        tabs.move_to_group(api, Some(deploy));
        deploy
    };
    ui.global::<Terms>().invoke_set_mode(true);
    Some(deploy)
}

/// The Group-mode key of Production's terminals in the sidebar.
fn production_bucket() -> SharedString {
    format!("h:{GROUP_PRODUCTION}").into()
}

/// Hosts, with `host` held mid-drag at the window point `at`; the list works out what it is over.
fn drag_host(ui: &App, host: &str, at: (f32, f32)) {
    vault_page(ui, Page::Hosts);
    let b = ui.global::<HostsBridge>();
    b.set_drag_id(host.into());
    b.set_drag_x(at.0);
    b.set_drag_y(at.1);
}

/// Drops `host` into `group` as the list's release does, then ends any drag.
fn drop_host(ui: &App, host: &str, group: &str) {
    let b = ui.global::<HostsBridge>();
    b.invoke_drop_host(host.into(), group.into());
    b.set_drag_id("".into());
}

/// Keychain with laptop-2026 open: keys are listed by label, it is the third, the one the hosts use.
fn keychain_page(ui: &App) {
    vault_page(ui, Page::Keychain);
    ui.global::<KeysBridge>().invoke_select(2);
}

fn forwards_page(ui: &App) {
    vault_page(ui, Page::Forwards);
    ui.global::<ForwardsBridge>().invoke_select(FORWARD_POSTGRES.into());
}

/// The context menu of the key labelled `label`, which the menu knows by its place in the list.
fn key_menu(ui: &App, label: &str, at: (f32, f32)) {
    let keys = ui.global::<KeysBridge>().get_keys();
    let Some(key) = (0..keys.row_count()).filter_map(|i| keys.row_data(i)).find(|k| k.label == label) else { return };
    ui.global::<Ov>().invoke_context_menu("key".into(), key.index.to_string().into(), at.0, at.1);
}

/// Opens the child menu of row `row` of the open menu as the Right key would, its first row highlighted from the
/// keyboard; once the rows exist, so the child menu can line up with its row.
fn open_child_menu_by_key(ui: &App, row: i32) {
    later(ui, Duration::from_millis(150), move |ui| {
        let ov = ui.global::<Ov>();
        ov.set_pop_kb(true);
        ov.set_pop_cur(row);
        ov.set_sub_parent(row);
        ov.invoke_submenu_open(row);
        ov.set_sub_cur(0);
    });
}

/// Closes the open menu as a click outside it would.
fn close_menu(ui: &App) {
    let ov = ui.global::<Ov>();
    ov.set_pop_open(false);
    ov.set_sub_parent(-1);
}

/// Sends the first toast on its way out.
fn dismiss_toast(ui: &App) {
    let ov = ui.global::<Ov>();
    if let Some(toast) = ov.get_toasts().row_data(0) {
        ov.invoke_toast_dismiss(toast.id);
    }
}

/// Leaves Settings as its Back row does.
fn leave_settings(ui: &App) {
    ui.set_settings_shown(false);
    ui.invoke_show_vault();
    let nav = ui.global::<Nav>();
    nav.invoke_navigate(nav.get_page());
}

/// The vertical extent, in the Terminals list, of the first row `pick` accepts.
fn term_row(ctx: &Rc<AppCtx>, pick: impl Fn(&crate::TermRow) -> bool) -> Option<(f32, f32)> {
    let rows = ctx.tabs.try_borrow().ok()?.terms_model();
    (0..rows.row_count()).filter_map(|i| rows.row_data(i)).find(|r| pick(r)).map(|r| (r.y, r.h))
}

/// Presses `id`'s row and moves it over the empty group, the button still down.
fn drag_over_empty_group(ui: &App, ctx: &Rc<AppCtx>, id: TabId) {
    let Some((y, h)) = term_row(ctx, |r| r.kind == ROW_TERM && r.id == id) else { return };
    let terms = ui.global::<Terms>();
    terms.invoke_press(y + h / 2.0);
    // Past the drag threshold the rows lay out again, with the drop zones in place.
    terms.invoke_move(y + h / 2.0 + 12.0);
    if let Some((zone, zone_h)) = term_row(ctx, |r| r.kind == ROW_DROP) {
        terms.invoke_move(zone + zone_h / 2.0);
    }
}

/// Unix seconds of `month`/`day` this year (UTC) at `hour`:`minute`; today's date when `month` is 0.
fn stamp(month: i64, day: i64, hour: i64, minute: i64) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let today = i64::try_from(now / 86_400).unwrap_or_default();
    let days = if month == 0 { today } else { days_from_civil(year_of(today), month, day) };
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60).unwrap_or_default()
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// The year of a day counted from 1970-01-01.
fn year_of(days: i64) -> i64 {
    let mut year = 1970 + days.div_euclid(366);
    while days_from_civil(year + 1, 1, 1) <= days {
        year += 1;
    }
    year
}

/// A listed entry: kind, size in bytes, modified (`stamp`'s month, day, hour, minute) and permission bits.
fn fs_entry(name: &str, kind: EntryKind, size: u64, (month, day, hour, minute): (i64, i64, i64, i64), mode: u32) -> FsEntry {
    FsEntry { name: name.into(), kind, size, mtime: stamp(month, day, hour, minute), mode }
}

const TODAY: i64 = 0;
const KB: u64 = 1_024;
const GB: u64 = 1_024 * 1_024 * 1_024;

/// The boards' server folder `/srv/app`.
fn srv_app() -> Vec<FsEntry> {
    use EntryKind::{Dir, File};
    vec![
        fs_entry("releases", Dir, 0, (TODAY, 0, 8, 2), 0o755),
        fs_entry("shared", Dir, 0, (11, 28, 12, 0), 0o755),
        fs_entry("logs", Dir, 0, (TODAY, 0, 19, 44), 0o755),
        fs_entry(".env", File, 1_229, (11, 28, 12, 0), 0o600),
        fs_entry("docker-compose.yml", File, 2_458, (12, 6, 12, 0), 0o644),
        fs_entry("Caddyfile", File, 612, (12, 1, 12, 0), 0o644),
        fs_entry("deploy.sh", File, 3_174, (12, 6, 12, 0), 0o755),
    ]
}

/// The boards' server folder `/srv/app/logs`.
fn srv_app_logs() -> Vec<FsEntry> {
    vec![
        fs_entry("access.log", EntryKind::File, 19_293_798, (TODAY, 0, 19, 44), 0o644),
        fs_entry("error.log", EntryKind::File, 212 * KB, (TODAY, 0, 17, 2), 0o644),
    ]
}

/// ovh-relay's Files view with the boards' listings (`C:\Users\tu\app` and the server's `dir`, `server_filter` typed in
/// its filter) and transfers (build.tar.gz uploading at 62 %, two more queued), put through the Files hub so every row,
/// foot and the bar read as the hub words them. Nothing goes to disk or the network. No row is selected.
fn files_page_at(ctx: &Rc<AppCtx>, ovh: TabId, dir: &str, server: Vec<FsEntry>, server_filter: &str) {
    use EntryKind::{Dir, File};
    if let Ok(mut tabs) = ctx.tabs.try_borrow_mut() {
        tabs.set_view(ovh, TabView::Files);
    }
    let key = ConnKey::Host(HOST_OVH.into());
    let local = vec![
        fs_entry("dist", Dir, 0, (TODAY, 0, 19, 40), 0o755),
        fs_entry("src", Dir, 0, (TODAY, 0, 19, 12), 0o755),
        fs_entry("scripts", Dir, 0, (12, 2, 12, 0), 0o755),
        fs_entry("build.tar.gz", File, 50_541_363, (TODAY, 0, 19, 41), 0o644),
        fs_entry("docker-compose.yml", File, 2_458, (12, 6, 12, 0), 0o644),
        fs_entry("package.json", File, 1_843, (12, 6, 12, 0), 0o644),
        fs_entry("README.md", File, 6 * KB, (11, 30, 12, 0), 0o644),
    ];
    let update = |job, batch, name: &str, state| TransferUpdate { key: key.clone(), job, batch, name: name.into(), state };
    let running = TransferState::Running { done: 31_352_422, total: 50_541_363, bytes_per_sec: 4_299_161 };
    crate::files::show_for_harness(ovh, key.clone(), crate::files::HarnessFiles {
        local_dir: PathBuf::from(r"C:\Users\tu\app"),
        local,
        server_dir: dir.into(),
        server,
        free: 41 * GB,
        server_filter: server_filter.into(),
        sent: vec![
            (Direction::Upload, "/srv/app".into(), vec![("build.tar.gz".into(), 50_541_363, 0), ("docker-compose.yml".into(), 2_458, 0)]),
            (Direction::Download, r"C:\Users\tu\app".into(), vec![("access.log".into(), 19_293_798, 0)]),
        ],
        updates: vec![
            update(7, 1, "build.tar.gz", running),
            update(8, 1, "docker-compose.yml", TransferState::Queued),
            update(9, 2, "access.log", TransferState::Queued),
        ],
    });
}

fn files_page(ui: &App, ctx: &Rc<AppCtx>, ovh: TabId) {
    files_page_at(ctx, ovh, "/srv/app", srv_app(), "");
    ui.global::<FilesBridge>().set_active_side(0);
}

/// Clicks the server pane's filter and types "sh", then checks that the text stayed there and narrowed the rows.
fn type_filter(ui: &App) {
    let geo = ui.global::<FilesBridge>().get_srv_geo();
    click_at(ui, geo.x + geo.w - 85.0, geo.y + 23.0);
    // Each step after the focus changes of the one before have run.
    let step = Duration::from_millis(200);
    for (n, key) in ["s", "h"].into_iter().enumerate() {
        later(ui, step * (n as u32 + 1), move |ui| {
            ui.window().dispatch_event(WindowEvent::KeyPressed { text: key.into() });
            ui.window().dispatch_event(WindowEvent::KeyReleased { text: key.into() });
        });
    }
    later(ui, step * 5, |ui| {
        let bridge = ui.global::<FilesBridge>();
        let rows: Vec<String> = bridge.get_server_rows().iter().map(|r| r.name.to_string()).collect();
        if bridge.get_server_filter() != "sh" || rows.is_empty() || rows.iter().any(|name| !name.contains("sh")) {
            eprintln!("typed into the filter: {:?}, rows: {rows:?}", bridge.get_server_filter());
            std::process::exit(3);
        }
        eprintln!("the filter took the keys, rows: {rows:?}");
    });
}

/// The server pane of the Files view filtered by "sh".
fn files_filtered(ctx: &Rc<AppCtx>, ovh: TabId) {
    files_page_at(ctx, ovh, "/srv/app", srv_app(), "sh");
}

/// The server pane of the Files view showing /srv/app/logs.
fn files_logs(ctx: &Rc<AppCtx>, ovh: TabId) {
    files_page_at(ctx, ovh, "/srv/app/logs", srv_app_logs(), "");
}

/// The context menu of the server's docker-compose.yml, opened as a right click on its row opens it (the row is
/// selected first), with no row lit.
fn files_menu(ctx: &Rc<AppCtx>) {
    // "..", the three folders, then .env, Caddyfile, deploy.sh: the eighth row.
    crate::files::row_menu_for_harness(ctx, 7, FILES_MENU_AT.0, FILES_MENU_AT.1);
}

/// Settings open on `section`.
fn settings_page(ui: &App, section: i32) {
    ui.invoke_show_vault();
    ui.global::<Prefs>().set_section(section);
    ui.set_settings_shown(true);
}

/// Settings → Backup with the Restore dialog open at its first step.
fn restore_page(ui: &App) {
    settings_page(ui, SECTION_BACKUP);
    later(ui, DIALOG_AFTER, |ui| ui.global::<BackupBridge>().invoke_open_restore());
}

/// The Restore dialog at its password step with the boards' backup file picked.
fn restore_picked(ui: &App) {
    let b = ui.global::<BackupBridge>();
    b.set_restore_file(BackupFile {
        name: "altor-backup-2026-12-09.altorbackup".into(),
        meta: "Exported Dec 9, 2026 · 21 items · 14.2 KB".into(),
        is_vault: false,
    });
    b.set_restore_step(1);
}

/// The review step as one of the restore pages draws it: `restore-review-replace` (Replace picked, the vault not
/// synced), `restore-review-replace-sync` (the same on a synced vault), `restore-review-notes` (a merge with the notes
/// under the table), `restore-review-changed` (the same after the vault changed under the review), `restore-error`
/// (the password step after a refused password).
fn restore_variant(ui: &App, page: &str) {
    let b = ui.global::<BackupBridge>();
    if page == "restore-error" {
        restore_picked(ui);
        b.set_restore_status(BackupStatus { busy: false, error: BackupError::WrongPassword.to_string().into() });
        return;
    }
    restore_reviewed(ui);
    let replace = page.starts_with("restore-review-replace");
    b.set_restore_synced(page == "restore-review-replace-sync");
    b.set_restore_mode(if replace { RestoreMode::Replace } else { RestoreMode::Merge });
    if page == "restore-review-notes" || page == "restore-review-changed" {
        let notes = ["1 known host is left out: it could conflict with one you already trust.", "2 port forwards are added with auto-start off: other forwards already start on those ports."];
        b.set_restore_notes(ModelRc::new(VecModel::from(notes.map(SharedString::from).to_vec())));
    }
    if page == "restore-review-changed" {
        let error = "The vault changed while you were reviewing. Check the updated list, then restore again.";
        b.set_restore_status(BackupStatus { busy: false, error: error.into() });
    }
}

/// The Restore dialog at its review step: the boards' backup compared with the vault.
fn restore_reviewed(ui: &App) {
    restore_picked(ui);
    let row = |kind: &str, in_file, new, already, copies| BackupKindRow { kind: kind.into(), in_file, new, already, copies };
    let b = ui.global::<BackupBridge>();
    b.set_restore_rows(ModelRc::new(VecModel::from(vec![
        row("Hosts", 8, 3, 4, 1),
        row("SSH keys", 3, 1, 2, 0),
        row("Known hosts", 6, 4, 2, 0),
        row("Port forwards", 2, 1, 1, 0),
        row("Groups", 2, 0, 2, 0),
    ])));
    b.set_restore_step(2);
}

/// Picks terminal colour scheme `name` as its chip in Settings does.
fn pick_scheme(ui: &App, name: &str) {
    let p = ui.global::<Prefs>();
    p.set_terminal_theme(name.into());
    p.invoke_terminal_theme_picked(name.into());
}

fn show(ui: &App, ctx: &Rc<AppCtx>, scale: f32) {
    let terms = demo_terminals(ctx);
    crate::forwards::set_running_for_harness(ctx, FORWARD_POSTGRES);
    match page().as_str() {
        "hosts" | "" => {
            vault_page(ui, Page::Hosts);
            ui.global::<HostsBridge>().invoke_select_host(HOST_OVH.into());
        }
        "keychain" => keychain_page(ui),
        "forwards" => forwards_page(ui),
        "known-hosts" => vault_page(ui, Page::KnownHosts),
        "settings" => {
            ui.invoke_show_vault();
            ui.set_settings_shown(true);
        }
        // ovh-relay is the terminal shown.
        "terminal" => {}
        // The sidebar slides away a second after launch (the log shows one terminal resize for it), a group folded on
        // the Hosts page, and the host drawer floating over a page too narrow to sit beside it.
        "sidebar-hidden" => later(ui, Duration::from_millis(1000), |ui| ui.set_sidebar_visible(false)),
        "hosts-list" => vault_page(ui, Page::Hosts),
        // The boards show the sidebar pages over Hosts.
        "sidebar-group" => {
            vault_page(ui, Page::Hosts);
            ui.global::<Terms>().invoke_toggle_fold("local".into());
        }
        "sidebar-custom" => {
            vault_page(ui, Page::Hosts);
            if let Some(terms) = terms {
                sidebar_custom(ui, ctx, terms);
            }
        }
        "sidebar-drag" => {
            vault_page(ui, Page::Hosts);
            let Some(terms @ [_, _, pwsh]) = terms else { return };
            if sidebar_custom(ui, ctx, terms).is_some() {
                drag_over_empty_group(ui, ctx, pwsh);
            }
        }
        "menu-term-group" => {
            vault_page(ui, Page::Hosts);
            let Some(deploy) = terms.and_then(|terms| sidebar_custom(ui, ctx, terms)) else { return };
            ui.global::<Terms>().invoke_group_menu(deploy, MENU_TERM_GROUP_AT.0, MENU_TERM_GROUP_AT.1);
        }
        "hosts-group" => {
            vault_page(ui, Page::Hosts);
            ui.global::<HostsBridge>().invoke_pick_group(GROUP_PRODUCTION.into());
        }
        "hosts-drag-column" => drag_host(ui, HOST_PI, DROP_ON_COLUMN),
        "hosts-drag-heading" => drag_host(ui, HOST_PI, DROP_ON_HEADING),
        // Dropped while the capture is still a while off, so it shows the list after the row's highlight has faded
        // and the toast with Undo still up.
        "hosts-moved" => {
            vault_page(ui, Page::Hosts);
            later(ui, MOVED_AFTER, |ui| drop_host(ui, HOST_PI, GROUP_PRODUCTION));
        }
        "menu-group" => {
            vault_page(ui, Page::Hosts);
            ui.global::<Ov>().invoke_context_menu("group".into(), GROUP_PRODUCTION.into(), MENU_GROUP_AT.0, MENU_GROUP_AT.1);
        }
        "menu-key" => {
            keychain_page(ui);
            key_menu(ui, "laptop-2026", MENU_KEY_AT);
        }
        "menu-known" | "known-details" => {
            vault_page(ui, Page::KnownHosts);
            let ov = ui.global::<Ov>();
            ov.invoke_context_menu("known-host".into(), KNOWN_FIRST.into(), MENU_KNOWN_AT.0, MENU_KNOWN_AT.1);
            if page() == "known-details" {
                // The menu's "Show key details" row.
                ov.invoke_menu_pick("details".into());
            }
        }
        "forwards-new" => {
            vault_page(ui, Page::Forwards);
            ui.global::<ForwardsBridge>().invoke_new_rule();
        }
        "menu-rule" => {
            forwards_page(ui);
            // Once the rule's drawer is up: opened with it, the menu does not stay.
            later(ui, Duration::from_millis(300), |ui| {
                ui.global::<Ov>().invoke_context_menu("forward".into(), FORWARD_POSTGRES.into(), MENU_RULE_AT.0, MENU_RULE_AT.1);
            });
        }
        "quick-connect" => {
            vault_page(ui, Page::Hosts);
            ssh_session::open_quick_connect(ui, &ctx.shared);
        }
        "keygen" => {
            vault_page(ui, Page::Keychain);
            ui.global::<KeysBridge>().invoke_generate();
        }
        "group-dialog" => {
            vault_page(ui, Page::Hosts);
            ui.global::<HostsBridge>().invoke_new_group();
        }
        "hosts-narrow" => {
            ui.window().set_size(slint::LogicalSize::new(1180.0, 900.0));
            // After the window has taken its new size.
            later(ui, Duration::from_millis(500), |ui| {
                vault_page(ui, Page::Hosts);
                ui.global::<HostsBridge>().invoke_select_host(HOST_OVH.into());
            });
        }
        "hostkey-new" | "hostkey-mismatch" => {
            let s = ui.global::<SshUi>();
            let mismatch = page() == "hostkey-mismatch";
            s.set_hk_mismatch(mismatch);
            if mismatch {
                s.set_hk_label("ovh-relay".into());
                s.set_hk_host("203.0.113.50:22".into());
                let trusted: Vec<SharedString> = vec!["ED25519 · SHA256:9aKf…T2wQ".into()];
                s.set_hk_trusted(ModelRc::new(VecModel::from(trusted)));
                s.set_hk_presented("RSA · SHA256:Xc7b…pL0s".into());
            } else {
                s.set_hk_label("db-primary".into());
                s.set_hk_host("198.51.100.7:22".into());
                s.set_hk_key_type("ED25519".into());
                s.set_hk_fingerprint("SHA256:Lq3v9cXk2mJ7pQwE8tYrB5nH1fZsD4aG6uKoIcVx0eM".into());
            }
            s.set_countdown("1:54".into());
            overlay::show_modal(ui, "ssh-hostkey");
            ui.global::<Ov>().set_modal_danger(mismatch);
        }
        "menu-host" => {
            vault_page(ui, Page::Hosts);
            ui.global::<Ov>().invoke_context_menu("host".into(), HOST_OVH.into(), MENU_HOST_AT.0, MENU_HOST_AT.1);
            // "Move to group" is the sixth row of a host's menu.
            open_child_menu_by_key(ui, 5);
        }
        "menu-tab" => {
            // "Move to group" is the fifth row of a terminal's menu in Custom mode.
            vault_page(ui, Page::Hosts);
            let Some(terms @ [ovh, ..]) = terms else { return };
            if sidebar_custom(ui, ctx, terms).is_none() {
                return;
            }
            ui.global::<Ov>().invoke_context_menu("tab".into(), ovh.to_string().into(), 150.0, 330.0);
            open_child_menu_by_key(ui, 4);
        }
        "confirm" => {
            vault_page(ui, Page::Hosts);
            let body = "ovh-relay and its saved settings are removed from this vault. Open sessions stay connected.";
            overlay::show_confirm(ui, "Delete ovh-relay?", body, "Delete host", "Cancel", true, || {});
        }
        "files" => {
            if let Some([ovh, ..]) = terms {
                files_page(ui, ctx, ovh);
            }
        }
        "files-menu" => {
            let Some([ovh, ..]) = terms else { return };
            files_page(ui, ctx, ovh);
            let ctx = ctx.clone();
            later(ui, Duration::from_millis(300), move |_| files_menu(&ctx));
        }
        "files-crumbs" | "files-edit" | "files-filter" | "files-new-folder" | "files-queue" | "files-filter-typed"
        | "files-edit-with" => {
            let Some([ovh, ..]) = terms else { return };
            files_page(ui, ctx, ovh);
            let f = ui.global::<FilesBridge>();
            match page().as_str() {
                // Once the Files view is up, as files-menu.
                // Once the Files view is up, as files-menu, listing the boards' /srv: the harness tab has no server to
                // read it from.
                "files-crumbs" => {
                    use EntryKind::Dir;
                    let ctx = ctx.clone();
                    later(ui, Duration::from_millis(300), move |_| {
                        let srv = vec![fs_entry("app", Dir, 0, (TODAY, 0, 8, 2), 0o755), fs_entry("backups", Dir, 0, (12, 7, 12, 0), 0o750)];
                        crate::files::crumb_menu_for_harness(&ctx, 1, 1, CRUMB_MENU_AT.0, CRUMB_MENU_AT.1, srv);
                    });
                }
                // Once the window has settled: the address field ends its edit when it loses focus, and the window can
                // change activation while it starts.
                "files-edit" => later(ui, settle(scale), |ui| ui.global::<FilesBridge>().set_server_editing(true)),
                "files-filter" => files_filtered(ctx, ovh),
                "files-new-folder" => f.set_server_new_folder(true),
                "files-filter-typed" => later(ui, settle(scale), type_filter),
                "files-edit-with" => {
                    let ctx = ctx.clone();
                    later(ui, Duration::from_millis(300), move |_| crate::files::edit_with_for_harness(&ctx, "/srv/app/deploy.sh"));
                }
                _ => f.set_xfer_open(true),
            }
        }
        "motion-queue" => {
            let Some([ovh, ..]) = terms else { return };
            files_page(ui, ctx, ovh);
            let open = |open: bool| move |ui: &App| ui.global::<FilesBridge>().set_xfer_open(open);
            fire_motion_legs(ui, scale, QUEUE_MS, open(true), open(false));
        }
        // The listing reaches the pane on the fire's tick, as the board's rows change on its click: the Files hub hands
        // it over on the app's 16 ms pump, which would otherwise run after the frame due at the fire.
        "motion-file-rows" => {
            let Some([ovh, ..]) = terms else { return };
            files_page(ui, ctx, ovh);
            let ctx = ctx.clone();
            fire_motion(ui, scale, move |ui| {
                files_logs(&ctx, ovh);
                if let (Ok(mut ssh), Ok(mut tabs)) = (ctx.ssh.try_borrow_mut(), ctx.tabs.try_borrow_mut()) {
                    ssh.drain(ui, &mut tabs);
                }
            });
        }
        // ovh-relay's terminal is shown.
        "motion-view-swap" => {
            let Some([ovh, ..]) = terms else { return };
            let (files_ctx, term_ctx) = (ctx.clone(), ctx.clone());
            let files = move |ui: &App| files_page(ui, &files_ctx, ovh);
            let terminal = move |_: &App| {
                if let Ok(mut tabs) = term_ctx.tabs.try_borrow_mut() {
                    tabs.set_view(ovh, TabView::Terminal);
                }
            };
            fire_motion_legs(ui, scale, VIEW_SWAP_MS, files, terminal);
        }
        "settings-terminal" => settings_page(ui, SECTION_TERMINAL),
        "settings-sync" => settings_page(ui, SECTION_SYNC),
        "settings-account" => account_settings(ui, AccountState::SignedIn),
        "settings-sync-account" => {
            account_settings(ui, AccountState::SignedIn);
            settings_page(ui, SECTION_SYNC);
        }
        "settings-account-none" => settings_page(ui, SECTION_ACCOUNT),
        "settings-account-offline" => {
            account_settings(ui, AccountState::SignedIn);
            ui.global::<Prefs>().set_sync_label("Offline".into());
            ui.global::<Prefs>().set_sync_status("Offline".into());
        }
        "settings-account-kit" => {
            account_settings(ui, AccountState::SignedIn);
            ui.global::<AuthBridge>().set_kit_reminder(true);
        }
        "settings-account-unfinished" => account_settings(ui, AccountState::Unfinished),
        "settings-signed-out" => account_settings(ui, AccountState::SignedOut),
        "settings-account-loading" => {
            account_settings(ui, AccountState::SignedIn);
            ui.global::<AccountUi>().set_devices_state(DevicesState::Loading);
        }
        "settings-account-failed" => {
            account_settings(ui, AccountState::SignedIn);
            ui.global::<AccountUi>().set_devices_state(DevicesState::Failed);
        }
        "settings-account-revoking" => account_settings(ui, AccountState::SignedIn),
        "settings-account-revoke" => {
            account_settings(ui, AccountState::SignedIn);
            later(ui, DIALOG_AFTER, |ui| ui.global::<AccountUi>().invoke_revoke("2".into(), "MacBook Pro".into()));
        }
        "account-sign-out" => {
            account_settings(ui, AccountState::SignedIn);
            later(ui, DIALOG_AFTER, |ui| ui.global::<AccountUi>().invoke_sign_out());
        }
        "account-reveal" | "account-reveal-wrong" | "account-reveal-kit" | "account-reveal-device" => {
            account_settings(ui, AccountState::SignedIn);
            later(ui, DIALOG_AFTER, |ui| {
                let a = ui.global::<AccountUi>();
                a.invoke_ask_password(match page().as_str() {
                    "account-reveal-kit" => AccountReveal::DownloadKit,
                    "account-reveal-device" => AccountReveal::AddDevice,
                    _ => AccountReveal::ViewKey,
                });
                if page() == "account-reveal-wrong" {
                    a.set_reveal_status(refused("That password doesn't open this vault."));
                }
            });
        }
        "account-key" | "account-key-unsure" | "account-add-device" | "account-add-device-unsure" => {
            account_settings(ui, AccountState::SignedIn);
            later(ui, DIALOG_AFTER, |ui| {
                let a = ui.global::<AccountUi>();
                a.set_secret_key(ACCOUNT_KEY.into());
                if page().ends_with("-unsure") {
                    a.set_key_note(crate::account_settings::KEY_UNSURE.into());
                }
                if page().starts_with("account-key") {
                    return overlay::show_modal(ui, crate::account_settings::KEY_MODAL);
                }
                a.set_server(SYNC_URL.into());
                a.set_login("alex".into());
                let link = format!("altor://add-device?v=1&server=https%3A%2F%2Fsync.example.net&login=alex&sk={ACCOUNT_KEY}");
                a.set_qr(slint::Image::from_rgb8(crate::account_kit::qr_image(&link)));
                overlay::show_modal(ui, crate::account_settings::ADD_DEVICE_MODAL);
            });
        }
        "settings-account-two-step" => account_settings(ui, AccountState::SignedIn),
        "change-password-account" | "change-password-account-wrong" | "change-password-account-mismatch" | "change-password-account-busy"
        | "change-password-account-offline" | "change-password-account-unsure" | "change-key" | "change-key-busy" | "change-key-done"
        | "change-key-not-kept" | "change-key-unsure" | "two-step-on" | "two-step-scan" | "two-step-scan-wrong" | "two-step-off" | "two-step-off-wrong" => {
            account_settings(ui, AccountState::SignedIn);
            later(ui, DIALOG_AFTER, |ui| sign_in_dialog(ui, &page()));
        }
        "settings-signed-out-key" => {
            account_settings(ui, AccountState::SignedOut);
            let b = ui.global::<AuthBridge>();
            b.set_again_needs_key(true);
            b.set_again_needs_code(true);
            b.set_again_status(refused("No Secret Key on this device fits. Enter the one from your Emergency Kit."));
        }
        "account-new-password" | "account-new-key" | "account-new-key-here" | "account-new-key-typed" => {
            vault_page(ui, Page::Hosts);
            let b = ui.global::<AuthBridge>();
            b.set_new_password_key_changed(page() != "account-new-password");
            b.set_new_password_changed_here(page().starts_with("account-new-key-"));
            if page() == "account-new-key-typed" {
                b.set_new_password_needs_key(true);
                b.set_new_password_status(refused(&crate::account::type_new_key("the keyring is locked")));
            }
            later(ui, DIALOG_AFTER, |ui| overlay::show_modal(ui, "account-new-password"));
        }
        "account-finish" | "account-finish-code" | "account-finish-out" => {
            vault_page(ui, Page::Hosts);
            let b = ui.global::<AuthBridge>();
            b.set_finish_server("sync.example.net".into());
            b.set_finish_ask_code(page() == "account-finish-code");
            b.set_finish_way_out(page() == "account-finish-out");
            if page() == "account-finish-code" {
                b.set_finish_status(refused("This setup code is invalid or already used."));
            }
            later(ui, DIALOG_AFTER, |ui| overlay::show_modal(ui, "account-finish"));
        }
        // The boards' Remember select reads "For 7 days", which it does while the vault key is remembered: drawn only,
        // the harness keychain keeps nothing.
        "settings-security" => {
            settings_page(ui, SECTION_SECURITY);
            ui.global::<VaultUi>().set_remember(true);
        }
        "settings-about" => settings_page(ui, SECTION_ABOUT),
        "settings-backup" => settings_page(ui, SECTION_BACKUP),
        "change-password" => {
            settings_page(ui, SECTION_SECURITY);
            ui.global::<VaultUi>().set_remember(true);
            later(ui, DIALOG_AFTER, |ui| ui.global::<Prefs>().invoke_change_password());
        }
        "export" => {
            settings_page(ui, SECTION_BACKUP);
            later(ui, DIALOG_AFTER, |ui| ui.global::<BackupBridge>().invoke_open_export(false));
        }
        // The Export dialog with "Use my master password" switched on: it asks for the vault's master password.
        "export-master" => {
            settings_page(ui, SECTION_BACKUP);
            later(ui, DIALOG_AFTER, |ui| ui.global::<BackupBridge>().invoke_open_export(false));
            later(ui, DIALOG_AFTER + Duration::from_millis(400), |ui| click_at(ui, EXPORT_SAME_SWITCH.0, EXPORT_SAME_SWITCH.1));
        }
        "restore-review-replace" |"restore-review-replace-sync" | "restore-review-notes" | "restore-review-changed" | "restore-error" => {
            restore_page(ui);
            // Once the dialog is open.
            later(ui, DIALOG_AFTER + Duration::from_millis(100), |ui| restore_variant(ui, &page()));
        }
        "restore-file" => restore_page(ui),
        "restore-password" | "restore-review" => {
            restore_page(ui);
            let review = page() == "restore-review";
            // Once the dialog is open.
            later(ui, DIALOG_AFTER + Duration::from_millis(100), move |ui| if review { restore_reviewed(ui) } else { restore_picked(ui) });
        }
        "motion-restore-step" => {
            restore_page(ui);
            fire_motion(ui, scale, restore_picked);
        }
        "motion-scheme" => {
            settings_page(ui, SECTION_APPEARANCE);
            let pick = |name: &'static str| move |ui: &App| pick_scheme(ui, name);
            fire_motion_legs(ui, scale, SCHEME_MS, pick("Solarized Dark"), pick("Altor Dark"));
        }
        "motion-auth-enter" => {
            vault_page(ui, Page::Hosts);
            // The lock screen comes up with Remember on, as on the boards (drawn only).
            fire_motion(ui, scale, |ui| {
                ui.invoke_lock_vault();
                ui.global::<VaultUi>().set_remember(true);
            });
        }
        "select" => {
            ui.invoke_show_vault();
            ui.set_settings_shown(true);
            ui.global::<Prefs>().invoke_font_open();
            let ov = ui.global::<Ov>();
            // Where the Font trigger sits on the 1440 x 900 Settings page, read off a capture of it. It opens the list
            // without a search field, as the boards' select does.
            ov.set_sel_x(SELECT_AT.0);
            ov.set_sel_y(SELECT_AT.1);
            ov.set_sel_w(SELECT_W);
            ov.set_sel_search(false);
            // This machine's monospace fonts are not the boards': the list shows the boards' four.
            let fonts = BOARD_FONTS.map(|name| MenuRow { id: name.into(), label: name.into(), check: name == BOARD_FONT, ..Default::default() });
            ov.set_sel_options(ModelRc::new(VecModel::from(fonts.to_vec())));
            ov.set_sel_h(34.0);
            ov.set_sel_id("font".into());
            ov.set_sel_query("".into());
            ov.set_sel_open(true);
            ov.set_sel_kc(1);
        }
        "motion-page" => {
            vault_page(ui, Page::Hosts);
            fire_motion(ui, scale, |ui| vault_page(ui, Page::Keychain));
        }
        "motion-menu" => {
            vault_page(ui, Page::Hosts);
            let open = |ui: &App| ui.global::<Ov>().invoke_context_menu("host".into(), HOST_OVH.into(), MENU_HOST_AT.0, MENU_HOST_AT.1);
            fire_motion_legs(ui, scale, MENU_IN_MS, open, close_menu);
        }
        "motion-dialog" => {
            vault_page(ui, Page::Hosts);
            let open = |ui: &App| {
                let body = "The host and its saved password are removed from your vault. Keys in the keychain stay.";
                overlay::show_confirm(ui, "Delete ovh-relay?", body, "Delete", "Cancel", true, || {});
            };
            fire_motion_legs(ui, scale, DIALOG_IN_MS, open, overlay::close_modal);
        }
        "motion-toast" => {
            vault_page(ui, Page::Hosts);
            fire_motion_legs(ui, scale, TOAST_IN_MS, |_| overlay::toast("Public key copied", None), dismiss_toast);
        }
        "motion-seg" => {
            vault_page(ui, Page::Hosts);
            let mode = |custom: bool| move |ui: &App| ui.global::<Terms>().invoke_set_mode(custom);
            fire_motion_legs(ui, scale, SEG_MS, mode(true), mode(false));
        }
        "motion-settings-slide" => {
            vault_page(ui, Page::Hosts);
            fire_motion_legs(ui, scale, SETTINGS_SLIDE_MS, |ui| ui.set_settings_shown(true), leave_settings);
        }
        "motion-sidebar-collapse" => {
            vault_page(ui, Page::Hosts);
            let shown = |visible: bool| move |ui: &App| ui.set_sidebar_visible(visible);
            fire_motion_legs(ui, scale, SIDEBAR_MS, shown(false), shown(true));
        }
        "motion-fold" => {
            vault_page(ui, Page::Hosts);
            let fold = |ui: &App| ui.global::<Terms>().invoke_toggle_fold(production_bucket());
            fire_motion_legs(ui, scale, FOLD_MS, fold, fold);
        }
        "motion-term-drag" => {
            vault_page(ui, Page::Hosts);
            let Some(terms @ [_, _, pwsh]) = terms else { return };
            if sidebar_custom(ui, ctx, terms).is_none() {
                return;
            }
            let ctx = ctx.clone();
            let drag = move |ui: &App| drag_over_empty_group(ui, &ctx, pwsh);
            fire_motion_legs(ui, scale, TERM_DRAG_MS, drag, |ui| ui.global::<Terms>().invoke_release());
        }
        "motion-drawer" => {
            vault_page(ui, Page::Hosts);
            let open = |ui: &App| ui.global::<HostsBridge>().invoke_select_host(HOST_OVH.into());
            fire_motion_legs(ui, scale, DRAWER_MS, open, |ui| ui.global::<HostsBridge>().invoke_ed_close());
        }
        "motion-host-rows" => {
            vault_page(ui, Page::Hosts);
            let hosts = ui.global::<HostsBridge>();
            hosts.invoke_pick_group(GROUP_PRODUCTION.into());
            fire_motion(ui, scale, |ui| ui.global::<HostsBridge>().invoke_pick_group(ALL_HOSTS.into()));
        }
        "motion-flash" => {
            vault_page(ui, Page::Hosts);
            fire_motion(ui, scale, |ui| drop_host(ui, HOST_PI, GROUP_PRODUCTION));
        }
        "motion-host-drop" => {
            drag_host(ui, HOST_PI, DROP_ON_COLUMN);
            fire_motion(ui, scale, |ui| drop_host(ui, HOST_PI, GROUP_PRODUCTION));
        }
        "calibrate-text" => ui.set_calibrate(true),
        other => fail(&format!("unknown start page {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{TODAY, days_from_civil, parse_pointer, parse_snapshot_at, stamp, year_of};

    #[test]
    fn pointer_takes_a_point_and_an_optional_press() {
        assert_eq!(parse_pointer("560,230"), Some((560.0, 230.0, false)));
        assert_eq!(parse_pointer(" 12.5, 40 ,down"), Some((12.5, 40.0, true)));
    }

    #[test]
    fn pointer_rejects_what_the_capture_script_never_sends() {
        for bad in ["", "560", "560,", "a,230", "560,230,up", "560,230,down,1", "-1,230", "inf,230"] {
            assert_eq!(parse_pointer(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn snapshot_frames_name_each_frame_and_its_time_from_the_fire() {
        assert_eq!(parse_snapshot_at("0:-150,25:650, 210 : 2100"), Some(vec![(0, -150), (25, 650), (210, 2100)]));
        for bad in ["", "0", "0:", ":650", "a:650", "-1:650", "0:650,", "0:6.5"] {
            assert_eq!(parse_snapshot_at(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn calendar_days_count_from_1970() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2026, 12, 10), 20_797);
        assert_eq!(year_of(20_797), 2026);
        assert_eq!(year_of(days_from_civil(2024, 12, 31)), 2024);
        assert_eq!(year_of(days_from_civil(2025, 1, 1)), 2025);
    }

    #[test]
    fn listing_dates_read_as_the_boards_word_them() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(crate::files::format_modified(stamp(TODAY, 0, 19, 40), now, 0), "Today 19:40");
        // A date of this year other than today reads as month and day.
        let dec2_is_today = stamp(12, 2, 0, 0) / 86_400 == now / 86_400;
        let want = if dec2_is_today { "Today 12:00" } else { "Dec 2" };
        assert_eq!(crate::files::format_modified(stamp(12, 2, 12, 0), now, 0), want);
    }
}

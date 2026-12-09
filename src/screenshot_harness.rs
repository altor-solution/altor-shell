//! Debug builds only: puts every screen on display without typing into the app, so it can be captured and compared
//! with the design boards. `ALTOR_DATA_DIR` names a throwaway data directory (core settings resolves its paths
//! there); while it is set the OS keychain is never read or written, and a vault filled with made-up items is created
//! in it on first launch. `ALTOR_START_PAGE` picks the screen:
//! - pages: hosts (drawer open on ovh-relay), hosts-list (no host selected), hosts-narrow (1180 px wide, drawer
//!   beside a narrower list), keychain, forwards, known-hosts, settings, terminal, sidebar-hidden;
//! - sidebar Terminals section: sidebar-group (Group mode, "Local" folded), sidebar-custom (Custom mode),
//!   sidebar-drag (a terminal mid-drag over an empty group);
//! - menus: menu-host (a host's context menu with its child menu open and a child row highlighted from the keyboard),
//!   menu-tab (a terminal's context menu in Custom mode, "Move to group" open), select (the Settings font list);
//! - dialogs: confirm (a dangerous text confirm), hostkey-new, hostkey-mismatch, unlock, quick-connect, keygen
//!   (Generate key), group-dialog (host group);
//! - files: ovh-relay's Files view with made-up listings (`C:\Users\tu\app` and `/srv/app`, build.tar.gz selected and
//!   uploading at 62%), files-menu (the same with a server row's context menu open).

use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::keys::{GenKind, generate_key};
use altor_shell_core::ssh::{ConnKey, Target};
use altor_shell_core::store::Store;
use altor_shell_core::vault::{
    AuthMethod, Forward, ForwardKind, Group, Host, Item, ItemData, KdfParams, Key, KnownHost, KnownHostSource, Vault,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::tabs::{Active, ROW_DROP, ROW_TERM, Signin, Status, TabId, TabView};
use crate::vault_ui::KeyStore;
use crate::{
    App, FileRow, FilesBridge, ForwardsBridge, HostsBridge, Icons, KeysBridge, KnownHostsBridge, Nav, Ov, Page, Prefs, SshUi, Terms,
    overlay, ssh_session,
};

/// Master password of the demo vault.
pub const PASSWORD: &str = "correct horse battery";

const HOST_OVH: &str = "demo-host-ovh-relay";
const FORWARD_POSTGRES: &str = "demo-forward-postgres";
/// Top-left corner of the Settings font trigger, for the select start page.
const SELECT_AT: (f32, f32) = (1022.0, 311.0);

/// The harness is on: a throwaway data directory was named.
pub fn active() -> bool {
    std::env::var_os("ALTOR_DATA_DIR").is_some_and(|d| !d.is_empty())
}

fn page() -> String {
    std::env::var("ALTOR_START_PAGE").unwrap_or_default()
}

/// The start screen is the Unlock card.
pub fn wants_locked() -> bool {
    page() == "unlock"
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
    Ok(())
}

fn item(id: &str, data: ItemData) -> Item {
    Item { id: id.to_owned(), data }
}

fn demo_items() -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    items.push(item("demo-group-production", ItemData::Group(Group { name: "Production".into(), parent_id: None })));
    items.push(item("demo-group-homelab", ItemData::Group(Group { name: "Home lab".into(), parent_id: None })));

    let keys = [("demo-key-laptop", "laptop-2026", None), ("demo-key-legacy", "legacy-rsa", Some("demo")), ("demo-key-ci", "ci-deploy", None)];
    for (id, label, pass) in keys {
        let made = generate_key(GenKind::Ed25519, "altor-shell", pass)?;
        let kind = if id == "demo-key-legacy" { "RSA 4096".to_owned() } else { made.info.kind };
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

    let hosts = [
        (HOST_OVH, "ovh-relay", "203.0.113.50", 22, "root", "demo-group-production", Some("demo-key-laptop"), "ubuntu"),
        ("demo-host-db-primary", "db-primary", "198.51.100.7", 22, "deploy", "demo-group-production", Some("demo-key-laptop"), "ubuntu"),
        ("demo-host-build-runner", "build-runner", "198.51.100.21", 2222, "ci", "demo-group-production", Some("demo-key-laptop"), "debian"),
        ("demo-host-raspberry", "raspberry", "192.168.1.99", 22, "pi", "demo-group-homelab", Some("demo-key-legacy"), "debian"),
        ("demo-host-nas", "nas", "192.168.1.20", 22, "admin", "demo-group-homelab", None, "linux"),
    ];
    for (id, label, address, port, user, group, key, os) in hosts {
        items.push(item(
            id,
            ItemData::Host(Host {
                label: label.into(),
                address: address.into(),
                port,
                user: user.into(),
                group_id: Some(group.into()),
                auth: if key.is_some() { AuthMethod::Key } else { AuthMethod::Password },
                key_id: key.map(str::to_owned),
                os: os.into(),
                ..Host::default()
            }),
        ));
    }

    // Nothing starts by itself: the addresses are documentation ranges and must not be dialled.
    let forwards = [
        (FORWARD_POSTGRES, "postgres tunnel", ForwardKind::Local, "demo-host-db-primary", "127.0.0.1", 5433, "localhost", 5432),
        ("demo-forward-webhook", "webhook dev", ForwardKind::Remote, HOST_OVH, "", 8080, "127.0.0.1", 3000),
        ("demo-forward-socks", "socks via relay", ForwardKind::Dynamic, HOST_OVH, "127.0.0.1", 1080, "", 0),
        ("demo-forward-grafana", "grafana for LAN", ForwardKind::Local, "demo-host-nas", "0.0.0.0", 3001, "localhost", 3000),
    ];
    for (id, label, kind, host, bind_addr, bind_port, dest_host, dest_port) in forwards {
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
                auto_start: false,
            }),
        ));
    }

    let known = [
        ("203.0.113.50:22", "ssh-ed25519", "SHA256:9aKfR2cLw0pV7mXqT8yH3nB5vD1sE6gJ4kL0oP2T2wQ", false, KnownHostSource::Tofu, 1_764_892_800_000),
        ("192.168.1.99:22", "ssh-ed25519", "SHA256:Hk4Pz8bNs3yTq1mWr5Lx7Vd2Ce9Fg6Ja0Ko3Uh8c9Ev", false, KnownHostSource::Tofu, 1_764_288_000_000),
        ("[198.51.100.21]:2222", "ecdsa-sha2-nistp256", "SHA256:Qz7Lm2xVb5nRk0tYp8Ws3Dh6Jf1Gc4Ae9Mu2Ko7Wd3a", false, KnownHostSource::Tofu, 1_762_041_600_000),
        ("|1|Zx9q3rT0mPa1bC2dE3fG4hI5jK=|aB1cD2eF3gH4iJ5kL6mN7oP8qR=", "ssh-rsa", "SHA256:b3Tn8QwLp6cYz2mK5Rv1Xs9Dg4Hj7Fa0Ue3Lo2Ni8Hf0r", true, KnownHostSource::Imported, 0),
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
    Ok(items)
}

/// Shows the start screen once the vault is open and the pages have read it.
pub fn show_start_page(ui: &App, ctx: &Rc<AppCtx>) {
    if !active() {
        return;
    }
    let (weak, ctx) = (ui.as_weak(), ctx.clone());
    Timer::single_shot(Duration::from_millis(400), move || {
        if let Some(ui) = weak.upgrade() {
            show(&ui, &ctx);
        }
    });
}

fn vault_page(ui: &App, page: Page) {
    let nav = ui.global::<Nav>();
    nav.set_page(page);
    nav.invoke_navigate(page);
    ui.invoke_show_vault();
}

/// Two more terminals next to the first, so the tab strip shows several.
fn more_tabs(ctx: &Rc<AppCtx>) {
    let Ok(mut tabs) = ctx.tabs.try_borrow_mut() else { return };
    let first = tabs.new_local();
    tabs.rename(first, "ovh-relay");
    let second = tabs.new_local();
    tabs.rename(second, "raspberry");
    tabs.activate_nth(0);
}

const HOST_DB: &str = "demo-host-db-primary";
const HOST_RASPBERRY: &str = "demo-host-raspberry";

/// The terminals of the sidebar boards: ovh-relay and db-primary (Production) running, raspberry (Home lab)
/// reconnecting, and a local pwsh; the tabs the app opened itself are closed. Returns the ids in that order.
fn demo_terminals(ctx: &Rc<AppCtx>) -> Option<[TabId; 4]> {
    let mut tabs = ctx.tabs.try_borrow_mut().ok()?;
    let first: Vec<TabId> = tabs.model().iter().map(|t| t.id).collect();
    let ssh = |tabs: &mut crate::tabs::Tabs, host: &str, label: &str, address: &str, user: &str, status: Status| {
        let target = Target { host: address.into(), port: 22, user: user.into() };
        let id = tabs.open_ssh(ConnKey::Host(host.into()), target, label, None, Signin::Password);
        tabs.set_status_for_harness(id, status);
        id
    };
    let ovh = ssh(&mut tabs, HOST_OVH, "ovh-relay", "203.0.113.50", "root", Status::Running);
    let db = ssh(&mut tabs, HOST_DB, "db-primary", "198.51.100.7", "deploy", Status::Running);
    let pi = ssh(&mut tabs, HOST_RASPBERRY, "raspberry", "192.168.1.99", "pi", Status::Reconnecting);
    let pwsh = tabs.new_local();
    tabs.rename(pwsh, "pwsh");
    for id in first {
        tabs.close(id);
    }
    tabs.activate(Active::Tab(ovh));
    Some([ovh, db, pi, pwsh])
}

/// Group mode: db-primary and pwsh pinned, the Local group folded.
fn sidebar_group(ui: &App, ctx: &Rc<AppCtx>) {
    let Some([_, db, _, pwsh]) = demo_terminals(ctx) else { return };
    if let Ok(mut tabs) = ctx.tabs.try_borrow_mut() {
        tabs.toggle_pin(db);
        tabs.toggle_pin(pwsh);
    }
    ui.global::<Terms>().invoke_toggle_fold("local".into());
}

/// Custom mode: Deploy (db-primary pinned, ovh-relay), the empty Monitoring, and the rest in Ungrouped. Returns the
/// ids of the demo terminals.
fn sidebar_custom(ui: &App, ctx: &Rc<AppCtx>) -> Option<[TabId; 4]> {
    let ids @ [ovh, db, _, _] = demo_terminals(ctx)?;
    {
        let mut tabs = ctx.tabs.try_borrow_mut().ok()?;
        let deploy = tabs.new_group("Deploy");
        tabs.new_group("Monitoring");
        tabs.move_to_group(db, Some(deploy));
        tabs.move_to_group(ovh, Some(deploy));
        tabs.toggle_pin(db);
    }
    ui.global::<Terms>().invoke_set_mode(true);
    Some(ids)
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

/// A pane row as `files::draw` puts it on the bridge. kind: 0 up, 1 folder, 2 file.
fn file_row(name: &str, kind: i32, size: &str, modified: &str, perms: &str, selected: bool) -> FileRow {
    FileRow { name: name.into(), kind, link: false, size: size.into(), modified: modified.into(), perms: perms.into(), selected }
}

fn trail(parts: &[&str]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(parts.iter().map(|p| SharedString::from(*p)).collect::<Vec<_>>()))
}

/// ovh-relay's Files view with made-up listings, written straight onto the bridge: the Files hub never hears of the
/// tab, so it draws nothing over them and nothing goes to the network. Rows are in the hub's order (folders first, by
/// name) and the feet and the bar read as the hub words them.
fn files_page(ui: &App, ctx: &Rc<AppCtx>) {
    let Some([ovh, ..]) = demo_terminals(ctx) else { return };
    if let Ok(mut tabs) = ctx.tabs.try_borrow_mut() {
        tabs.set_view(ovh, TabView::Files);
    }
    let f = ui.global::<FilesBridge>();
    f.set_local_trail(trail(&["C:", "Users", "tu", "app"]));
    f.set_local_rows(ModelRc::new(VecModel::from(vec![
        file_row("..", 0, "", "", "", false),
        file_row("dist", 1, "—", "Today 19:40", "", false),
        file_row("scripts", 1, "—", "Dec 2", "", false),
        file_row("src", 1, "—", "Today 19:12", "", false),
        file_row("build.tar.gz", 2, "48.2 MB", "Today 19:41", "", true),
        file_row("docker-compose.yml", 2, "2.4 KB", "Dec 6", "", false),
        file_row("package.json", 2, "1.8 KB", "Dec 6", "", false),
        file_row("README.md", 2, "6.0 KB", "Nov 30", "", false),
    ])));
    f.set_local_foot("7 items · 1 selected (48.2 MB)".into());
    f.set_local_up(true);
    f.set_server_title("OVH-RELAY".into());
    f.set_server_trail(trail(&["/", "srv", "app"]));
    f.set_server_rows(ModelRc::new(VecModel::from(vec![
        file_row("..", 0, "", "", "", false),
        file_row("logs", 1, "—", "Today 19:44", "drwxr-xr-x", false),
        file_row("releases", 1, "—", "Today 08:02", "drwxr-xr-x", false),
        file_row("shared", 1, "—", "Nov 28", "drwxr-xr-x", false),
        file_row(".env", 2, "1.2 KB", "Nov 28", "-rw-------", false),
        file_row("Caddyfile", 2, "612 B", "Dec 1", "-rw-r--r--", false),
        file_row("deploy.sh", 2, "3.1 KB", "Dec 6", "-rwxr-xr-x", false),
        file_row("docker-compose.yml", 2, "2.4 KB", "Dec 6", "-rw-r--r--", true),
    ])));
    f.set_server_foot("7 items · 1 selected (2.4 KB) · 41.0 GB free on /srv/app".into());
    f.set_server_up(true);
    f.set_active_side(0);
    f.set_xfer_visible(true);
    f.set_xfer_text("Uploading build.tar.gz · 62% · 29.9 MB of 48.2 MB · 4.1 MB/s · 4 s left · 2 more queued".into());
    f.set_xfer_progress(0.62);
    f.set_xfer_job(7);
    f.set_xfer_failed(0);
}

/// The context menu of the server's docker-compose.yml, with the rows the Files view gives one file
/// (`files::server_menu`) and "Download to this device" lit from the keyboard.
fn files_menu(ui: &App) {
    let icons = ui.global::<Icons>();
    let items = vec![
        overlay::Item::new("open", "Open").icon(icons.get_file()).kbd("Enter"),
        overlay::Item::new("download", "Download to this device").icon(icons.get_download()),
        overlay::Item::new("terminal", "Open in terminal here").icon(icons.get_terminal()),
        overlay::Item::separator(),
        overlay::Item::new("rename", "Rename").icon(icons.get_rename()).kbd("F2"),
        overlay::Item::new("copy", "Copy path").icon(icons.get_copy()).kbd("Ctrl+Shift+C"),
        overlay::Item::new("perms", "Permissions…").icon(icons.get_lock()).kbd("644"),
        overlay::Item::new("delete", "Delete…").icon(icons.get_trash()).kbd("Del").danger(),
    ];
    overlay::show_context_menu(ui, 1120.0, 340.0, items, |_| {});
    let ov = ui.global::<Ov>();
    ov.set_pop_kb(true);
    ov.set_pop_cur(1);
}

fn show(ui: &App, ctx: &Rc<AppCtx>) {
    match page().as_str() {
        "hosts" | "" => {
            vault_page(ui, Page::Hosts);
            ui.global::<HostsBridge>().invoke_select_host(HOST_OVH.into());
        }
        "keychain" => {
            vault_page(ui, Page::Keychain);
            // Keys are listed by label: laptop-2026 is the second, the one the hosts use.
            ui.global::<KeysBridge>().invoke_select(1);
        }
        "forwards" => {
            vault_page(ui, Page::Forwards);
            ui.global::<ForwardsBridge>().invoke_select(FORWARD_POSTGRES.into());
        }
        "known-hosts" => {
            vault_page(ui, Page::KnownHosts);
            // The page clears the banner when it first shows; the import result is put up after that.
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(300), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<KnownHostsBridge>().set_banner("Imported 14 entries · 6 hashed by OpenSSH, so their host names stay hidden · 2 already known, skipped".into());
                }
            });
        }
        "settings" => {
            ui.invoke_show_vault();
            ui.set_settings_shown(true);
        }
        "terminal" => more_tabs(ctx),
        // The sidebar slides away a second after launch (the log shows one terminal resize for it), a group folded on
        // the Hosts page, and the host drawer floating over a page too narrow to sit beside it.
        "sidebar-hidden" => {
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(1000), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_sidebar_visible(false);
                }
            });
        }
        "hosts-list" => vault_page(ui, Page::Hosts),
        "sidebar-group" => sidebar_group(ui, ctx),
        "sidebar-custom" => {
            sidebar_custom(ui, ctx);
        }
        "sidebar-drag" => {
            if let Some([_, _, pi, _]) = sidebar_custom(ui, ctx) {
                drag_over_empty_group(ui, ctx, pi);
            }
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
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(500), move || {
                if let Some(ui) = weak.upgrade() {
                    vault_page(&ui, Page::Hosts);
                    ui.global::<HostsBridge>().invoke_select_host(HOST_OVH.into());
                }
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
            let ov = ui.global::<Ov>();
            ov.invoke_context_menu("host".into(), HOST_OVH.into(), 560.0, 230.0);
            // "Move to group" is the sixth row of a host's menu; its child menu opens as the Right key would open it,
            // once the rows exist so the child menu can line up with its row.
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(150), move || {
                let Some(ui) = weak.upgrade() else { return };
                let ov = ui.global::<Ov>();
                ov.set_pop_kb(true);
                ov.set_pop_cur(5);
                ov.set_sub_parent(5);
                ov.invoke_submenu_open(5);
                ov.set_sub_cur(0);
            });
        }
        "menu-tab" => {
            // "Move to group" is the fifth row of a terminal's menu in Custom mode; its child menu opens as the Right
            // key would open it, once the rows exist.
            let Some([ovh, ..]) = sidebar_custom(ui, ctx) else { return };
            ui.global::<Ov>().invoke_context_menu("tab".into(), ovh.to_string().into(), 150.0, 330.0);
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(150), move || {
                let Some(ui) = weak.upgrade() else { return };
                let ov = ui.global::<Ov>();
                ov.set_pop_kb(true);
                ov.set_pop_cur(4);
                ov.set_sub_parent(4);
                ov.invoke_submenu_open(4);
                ov.set_sub_cur(0);
            });
        }
        "confirm" => {
            vault_page(ui, Page::Hosts);
            let body = "ovh-relay and its saved settings are removed from this vault. Open sessions stay connected.";
            overlay::show_confirm(ui, "Delete ovh-relay?", body, "Delete host", "Cancel", true, || {});
        }
        "files" => files_page(ui, ctx),
        "files-menu" => {
            files_page(ui, ctx);
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(300), move || {
                if let Some(ui) = weak.upgrade() {
                    files_menu(&ui);
                }
            });
        }
        "select" => {
            ui.invoke_show_vault();
            ui.set_settings_shown(true);
            ui.global::<Prefs>().invoke_font_open();
            let ov = ui.global::<Ov>();
            // Where the Font trigger sits on the 1440 x 900 Settings page, read off a capture of it.
            ov.set_sel_x(SELECT_AT.0);
            ov.set_sel_y(SELECT_AT.1);
            ov.set_sel_w(240.0);
            ov.set_sel_h(34.0);
            ov.set_sel_id("font".into());
            ov.set_sel_query("".into());
            ov.set_sel_open(true);
            ov.set_sel_kc(1);
        }
        _ => {}
    }
}

//! The Keychain page: private keys. Import by paste, file picker or drop, generate, copy the public key, and delete
//! a key no host uses.

use std::cell::RefCell;
use std::io::Read;
use std::path::Path;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use altor_shell_core::keys::{self, GenKind, KeyParse, MAX_KEY_FILE_BYTES};
use altor_shell_core::ssh::HostId;
use altor_shell_core::vault::{Item, ItemData, Key, UnlockedVault};
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::overlay::{Anchor, Item as MenuItem};
use crate::{Icons, KeyHostChip, KeyRow, KeysBridge, Nav, Ov, Page, hosts, overlay};

pub type KeyId = String;

/// How often a running key generation or decryption is checked for its result.
const POLL: Duration = Duration::from_millis(50);

/// A key as the page shows it, read from the vault.
struct KeyEntry {
    id: KeyId,
    label: String,
    kind: String,
    public: String,
    fingerprint: String,
    encrypted: bool,
    used_by: Vec<(HostId, String, String)>,
}

/// A key waiting in the import dialog for the label and, when needed, the passphrase.
struct Pending {
    text: Zeroizing<String>,
}

/// A key being generated on a worker thread.
struct Generating {
    rx: Receiver<Result<keys::Generated, String>>,
    label: String,
    /// The passphrase to keep in the vault with the key; empty when it is not saved.
    saved_passphrase: Zeroizing<String>,
}

/// A passphrase-protected key being opened on a worker thread.
struct Decrypting {
    rx: Receiver<KeyParse>,
    label: String,
    /// The passphrase to keep in the vault with the key; empty when it is not saved.
    saved_passphrase: Zeroizing<String>,
}

/// How long a deleted key's card plays its exit (fade and shrink) before the list drops it: `Theme.d-overlay`.
const CARD_LEAVE: Duration = Duration::from_millis(200);

/// Order of the list, picked from the sort menu; not kept across launches. The page opens with the keys most hosts
/// use first.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
enum Sort {
    Name,
    /// Keys that most hosts sign in with first.
    #[default]
    MostUsed,
    /// By key type, then name.
    Type,
}

impl Sort {
    fn label(self) -> &'static str {
        match self {
            Sort::Name => "Name",
            Sort::MostUsed => "Most used",
            Sort::Type => "Type",
        }
    }
}

#[derive(Default)]
struct State {
    entries: Vec<KeyEntry>,
    /// The list header's filter text.
    query: String,
    sort: Sort,
    selected: Option<KeyId>,
    pending: Option<Pending>,
    generating: Option<Generating>,
    decrypting: Option<Decrypting>,
    /// Polls the running generation or decryption for its result.
    poll: Timer,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

pub fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    b.set_paste_hint(if cfg!(target_os = "macos") { "⌘V" } else { "Ctrl+V" }.into());
    b.set_ready(true);

    b.on_select({
        let ctx = ctx.clone();
        move |i| {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.selected = usize::try_from(i).ok().and_then(|i| s.entries.get(i)).map(|e| e.id.clone());
            });
            show_detail(&ctx);
        }
    });
    b.on_close_panel({
        let ctx = ctx.clone();
        move || {
            STATE.with(|s| s.borrow_mut().selected = None);
            show_detail(&ctx);
        }
    });
    b.on_rename({
        let ctx = ctx.clone();
        move |text| rename_selected(&ctx, text.trim())
    });
    b.on_copy_public(|| {
        let public = STATE.with(|s| {
            let s = s.borrow();
            s.entries.iter().find(|e| Some(&e.id) == s.selected.as_ref()).map(|e| e.public.clone())
        });
        let Some(public) = public else { return };
        overlay::copy_text(&public, "Public key copied");
    });
    b.on_delete_key({
        let ctx = ctx.clone();
        move || {
            if let Some(id) = STATE.with(|s| s.borrow().selected.clone()) {
                ask_delete(&ctx, &id);
            }
        }
    });
    b.on_filter_edited({
        let ctx = ctx.clone();
        move |text| {
            STATE.with(|s| s.borrow_mut().query = text.to_string());
            show_list(&ctx);
        }
    });
    b.on_sort_menu({
        let ctx = ctx.clone();
        move |x, y| sort_menu(&ctx, x, y)
    });
    overlay::on_context_menu("key", {
        let ctx = ctx.clone();
        move |index, x, y| key_menu(&ctx, index, x, y)
    });
    b.on_open_host({
        let ctx = ctx.clone();
        move |i| {
            let host = STATE.with(|s| {
                let s = s.borrow();
                let entry = s.entries.iter().find(|e| Some(&e.id) == s.selected.as_ref())?;
                entry.used_by.get(usize::try_from(i).ok()?).map(|(id, _, _)| id.clone())
            });
            if let Some(host) = host {
                ctx.set_page(Page::Hosts);
                hosts::select_host(&ctx, host);
            }
        }
    });
    b.on_import_file({
        let ctx = ctx.clone();
        move || {
            // The native dialog runs its own loop: nothing is borrowed while it is open.
            let Some(path) = rfd::FileDialog::new().set_title("Import a private key").pick_file() else { return };
            import_path(&ctx, &path);
        }
    });
    b.on_generate({
        let ctx = ctx.clone();
        move || open_generate(&ctx)
    });
    b.on_import_submit({
        let ctx = ctx.clone();
        move || submit_import(&ctx)
    });
    b.on_generate_submit({
        let ctx = ctx.clone();
        move || submit_generate(&ctx)
    });
    b.on_dialog_cancel({
        let ctx = ctx.clone();
        move || close_dialog(&ctx)
    });
}

/// Vault items changed; `ids` lists them (empty: any). The list, the detail panel and the sidebar count are rebuilt
/// from the vault.
pub fn refresh(ctx: &Rc<AppCtx>, _ids: &[String]) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let entries = match ctx.vault.try_borrow() {
        Ok(vault) => match vault.as_ref() {
            Some(vault) => entries_of(vault),
            // Locked: nothing of an import or generation in progress may outlive the vault.
            None => {
                discard_work();
                // The drawer keeps showing the last key while it closes; a locked vault leaves nothing of it behind.
                let b = ui.global::<KeysBridge>();
                b.set_sel_title("".into());
                b.set_sel_label("".into());
                b.set_sel_public("".into());
                b.set_sel_fingerprint("".into());
                b.set_sel_used(ModelRc::new(VecModel::from(Vec::<KeyHostChip>::new())));
                Vec::new()
            }
        },
        Err(_) => return,
    };
    let count = entries.len();
    let b = ui.global::<KeysBridge>();
    b.set_count_text(format!("{count} {}", if count == 1 { "key" } else { "keys" }).into());
    ui.global::<Nav>().set_keychain_count(count.to_string().into());
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if s.selected.as_ref().is_some_and(|id| !entries.iter().any(|e| &e.id == id)) {
            s.selected = None;
        }
        s.entries = entries;
    });
    show_list(ctx);
    show_detail(ctx);
}

/// The keys the filter keeps, as places in `entries` (which is ordered by name), in the order `sort` asks for.
fn shown_of(entries: &[KeyEntry], query: &str, sort: Sort) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut shown: Vec<usize> = (0..entries.len())
        .filter(|&i| {
            let e = &entries[i];
            q.is_empty() || [&e.label, &e.kind, &e.fingerprint].iter().any(|field| field.to_lowercase().contains(&q))
        })
        .collect();
    // Stable sorts: keys that tie stay in name order.
    match sort {
        Sort::Name => {}
        Sort::MostUsed => shown.sort_by_key(|&i| std::cmp::Reverse(entries[i].used_by.len())),
        Sort::Type => shown.sort_by_cached_key(|&i| entries[i].kind.to_lowercase()),
    }
    shown
}

/// Typing in the title-bar search field while Keychain is shown: filters the list, and the list's own filter field
/// shows the same text.
pub fn on_search(ctx: &Rc<AppCtx>, text: &str) {
    STATE.with(|s| s.borrow_mut().query = text.to_string());
    if let Some(ui) = ctx.app.upgrade() {
        let b = ui.global::<KeysBridge>();
        if b.get_query() != text {
            b.set_query(text.into());
        }
    }
    show_list(ctx);
}

/// Puts the filtered, sorted keys in the list.
fn show_list(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    let (rows, empty, sort) = STATE.with(|s| {
        let s = s.borrow();
        let shown = shown_of(&s.entries, &s.query, s.sort);
        let rows: Vec<KeyRow> = shown
            .iter()
            .map(|&i| {
                let e = &s.entries[i];
                KeyRow {
                    label: e.label.as_str().into(),
                    sub: sub_line(e).into(),
                    fingerprint: short_fingerprint(&e.fingerprint).into(),
                    index: i as i32,
                    used: !e.used_by.is_empty(),
                }
            })
            .collect();
        let empty = if !rows.is_empty() {
            String::new()
        } else if s.entries.is_empty() {
            "No keys yet. Generate one, import a key file, or drop one on the window.".to_owned()
        } else {
            format!("No key matches \"{}\".", s.query.trim())
        };
        (rows, empty, s.sort)
    });
    b.set_keys(ModelRc::new(VecModel::from(rows)));
    b.set_empty_text(empty.into());
    b.set_sort_label(sort.label().into());
}

/// Row ids of the sort button's menu.
const SORT_NAME: &str = "name";
const SORT_MOST_USED: &str = "most-used";
const SORT_TYPE: &str = "type";

fn sort_menu(ctx: &Rc<AppCtx>, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let current = STATE.with(|s| s.borrow().sort);
    let items = vec![
        MenuItem::new(SORT_NAME, Sort::Name.label()).check(current == Sort::Name),
        MenuItem::new(SORT_MOST_USED, Sort::MostUsed.label()).check(current == Sort::MostUsed),
        MenuItem::new(SORT_TYPE, Sort::Type.label()).check(current == Sort::Type),
    ];
    overlay::show_item_menu(&ui, Anchor { x, y, right: true }, items, {
        let ctx = ctx.clone();
        move |id| {
            let sort = match id.as_str() {
                SORT_MOST_USED => Sort::MostUsed,
                SORT_TYPE => Sort::Type,
                _ => Sort::Name,
            };
            STATE.with(|s| s.borrow_mut().sort = sort);
            show_list(&ctx);
        }
    });
}

/// Ctrl/Cmd+V on the Keychain page with no dialog open. True when the clipboard text was taken as a key; false lets
/// the paste go on to whatever has focus.
pub fn on_paste(ctx: &Rc<AppCtx>, text: &str) -> bool {
    if !keys::looks_like_private_key(text) {
        return false;
    }
    if text.len() as u64 > MAX_KEY_FILE_BYTES {
        overlay::toast_error("That text is too large to be a private key");
        return true;
    }
    begin_import(ctx, Zeroizing::new(text.to_owned()), "Clipboard");
    true
}

/// A file was dropped on the window while the Keychain page is shown. True when it was taken.
pub fn on_dropped_file(ctx: &Rc<AppCtx>, path: &Path) -> bool {
    import_path(ctx, path);
    true
}

/// A file from the system is held over the Keychain page (`Some`), or the drag left the window or ended (`None`): the
/// page's drop zone takes or loses its drop-target look.
pub fn os_hover(ctx: &Rc<AppCtx>, path: Option<&Path>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    ui.global::<KeysBridge>().set_drop_over(path.is_some());
}

/// The keys for the host editor's picker: id and "label · TYPE", ordered by label.
pub fn key_options(ctx: &Rc<AppCtx>) -> Vec<(KeyId, String)> {
    let Ok(vault) = ctx.vault.try_borrow() else { return Vec::new() };
    vault.as_ref().map(options_of).unwrap_or_default()
}

fn options_of(vault: &UnlockedVault) -> Vec<(KeyId, String)> {
    entries_of(vault).into_iter().map(|e| (e.id, format!("{} · {}", e.label, e.kind))).collect()
}

fn entries_of(vault: &UnlockedVault) -> Vec<KeyEntry> {
    let mut entries: Vec<KeyEntry> = vault
        .items()
        .filter_map(|item| match &item.data {
            ItemData::Key(k) => Some(KeyEntry {
                id: item.id.clone(),
                label: k.label.clone(),
                kind: if k.kind.is_empty() { keys::kind_of_line(&k.public).unwrap_or_default() } else { k.kind.clone() },
                public: k.public.clone(),
                fingerprint: keys::fingerprint_of_line(&k.public).unwrap_or_default(),
                encrypted: !k.passphrase.is_empty() || keys::needs_passphrase(&k.private),
                used_by: hosts_referencing(vault, &item.id),
            }),
            _ => None,
        })
        .collect();
    entries.sort_by_cached_key(|e| (e.label.to_lowercase(), e.id.clone()));
    entries
}

/// The hosts that sign in with this key, as (id, label, os), ordered by label.
fn hosts_referencing(vault: &UnlockedVault, key_id: &str) -> Vec<(HostId, String, String)> {
    let mut hosts: Vec<(HostId, String, String)> = vault
        .items()
        .filter_map(|item| match &item.data {
            ItemData::Host(h) if h.key_id.as_deref() == Some(key_id) => Some((item.id.clone(), h.label.clone(), h.os.clone())),
            _ => None,
        })
        .collect();
    hosts.sort_by_cached_key(|(id, label, _)| (label.to_lowercase(), id.clone()));
    hosts
}

#[derive(Debug, PartialEq, Eq)]
enum DeleteOutcome {
    Deleted,
    /// Hosts that still use the key; nothing was deleted.
    InUse(Vec<String>),
    Failed(String),
}

/// Deletes the key unless a host uses it.
fn delete_key(vault: &mut UnlockedVault, id: &str) -> DeleteOutcome {
    let used: Vec<String> = hosts_referencing(vault, id).into_iter().map(|(_, label, _)| label).collect();
    if !used.is_empty() {
        return DeleteOutcome::InUse(used);
    }
    match vault.delete(id) {
        Ok(()) => DeleteOutcome::Deleted,
        Err(e) => DeleteOutcome::Failed(e.to_string()),
    }
}

fn sub_line(e: &KeyEntry) -> String {
    let n = e.used_by.len();
    let hosts = format!("{n} host{}", if n == 1 { "" } else { "s" });
    match (e.encrypted, n) {
        (false, 0) => format!("{} · not used", e.kind),
        (false, _) => format!("{} · used by {hosts}", e.kind),
        (true, 0) => format!("{} · passphrase · not used", e.kind),
        (true, _) => format!("{} · passphrase · {hosts}", e.kind),
    }
}

/// `SHA256:4fQb…Zp8k`: the prefix, four characters from each end.
fn short_fingerprint(fp: &str) -> String {
    let Some((head, hash)) = fp.split_once(':') else { return fp.to_owned() };
    let chars: Vec<char> = hash.chars().collect();
    if chars.len() <= 10 {
        return fp.to_owned();
    }
    let start: String = chars[..4].iter().collect();
    let end: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}:{start}…{end}")
}

/// Puts the selected key's details in the panel.
fn show_detail(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    STATE.with(|s| {
        let s = s.borrow();
        let found = s.selected.as_ref().and_then(|id| s.entries.iter().position(|e| &e.id == id).map(|i| (i, &s.entries[i])));
        match found {
            Some((i, e)) => {
                b.set_selected(i as i32);
                b.set_sel_title(e.label.as_str().into());
                b.set_sel_sub(e.kind.as_str().into());
                b.set_sel_label(e.label.as_str().into());
                b.set_sel_public(e.public.as_str().into());
                b.set_sel_fingerprint(short_fingerprint(&e.fingerprint).into());
                let used: Vec<KeyHostChip> = e
                    .used_by
                    .iter()
                    .map(|(_, label, os)| {
                        let (monogram, tint) = hosts::avatar(os, label);
                        KeyHostChip { name: label.as_str().into(), monogram: monogram.into(), tint }
                    })
                    .collect();
                b.set_sel_used(ModelRc::new(VecModel::from(used)));
            }
            // Closing only clears the selection: the drawer slides out still showing the key's details, which the
            // next key opened replaces.
            None => b.set_selected(-1),
        }
    });
}

fn rename_selected(ctx: &Rc<AppCtx>, label: &str) {
    let Some((id, current)) = STATE.with(|s| {
        let s = s.borrow();
        let e = s.entries.iter().find(|e| Some(&e.id) == s.selected.as_ref())?;
        Some((e.id.clone(), e.label.clone()))
    }) else {
        return;
    };
    if label.is_empty() || label == current {
        return;
    }
    let result = update_key(ctx, &id, |k| k.label = label.to_owned());
    match result {
        Ok(()) => ctx.notify_items_changed(&[id]),
        Err(e) => overlay::toast_error(&format!("Could not rename the key: {e}")),
    }
}

fn update_key(ctx: &Rc<AppCtx>, id: &str, edit: impl FnOnce(&mut Key)) -> Result<(), String> {
    let mut guard = ctx.vault.try_borrow_mut().map_err(|_| "the vault is busy".to_owned())?;
    let vault = guard.as_mut().ok_or("the vault is locked")?;
    let mut item = match vault.get(id).map_err(|e| e.to_string())? {
        Some(item) => item.clone(),
        None => return Err("the key no longer exists".into()),
    };
    let ItemData::Key(key) = &mut item.data else { return Err("not a key".into()) };
    edit(key);
    vault.put(item).map_err(|e| e.to_string())
}

fn ask_delete(ctx: &Rc<AppCtx>, id: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Some((id, label, used)) = STATE.with(|s| {
        let s = s.borrow();
        let e = s.entries.iter().find(|e| e.id == id)?;
        Some((e.id.clone(), e.label.clone(), e.used_by.len()))
    }) else {
        return;
    };
    if used > 0 {
        overlay::toast_error("Blocked while hosts still use this key");
        return;
    }
    let ctx = ctx.clone();
    overlay::show_confirm(
        &ui,
        "Delete key?",
        &format!("\"{label}\" is removed from your vault and, after the next sync, from your other devices. This cannot be undone."),
        "Delete",
        "Cancel",
        true,
        move || {
            let outcome = match ctx.vault.try_borrow_mut() {
                Ok(mut guard) => match guard.as_mut() {
                    Some(vault) => delete_key(vault, &id),
                    None => DeleteOutcome::Failed("the vault is locked".into()),
                },
                Err(_) => DeleteOutcome::Failed("the vault is busy".into()),
            };
            match outcome {
                DeleteOutcome::Deleted => {
                    let index = STATE.with(|s| {
                        let mut s = s.borrow_mut();
                        if s.selected.as_ref() == Some(&id) {
                            s.selected = None;
                        }
                        s.entries.iter().position(|e| e.id == id)
                    });
                    show_detail(&ctx);
                    overlay::toast("Key deleted", None);
                    // The card fades and shrinks away first; then every page reads the vault without the key.
                    if let (Some(ui), Some(index)) = (ctx.app.upgrade(), index) {
                        ui.global::<KeysBridge>().set_leaving(index as i32);
                    }
                    let (ctx, id) = (ctx.clone(), id.clone());
                    Timer::single_shot(CARD_LEAVE, move || {
                        if let Some(ui) = ctx.app.upgrade() {
                            ui.global::<KeysBridge>().set_leaving(-1);
                        }
                        ctx.notify_items_changed(&[id]);
                    });
                }
                DeleteOutcome::InUse(hosts) => overlay::toast_error(&format!("Still used by {}", hosts.join(", "))),
                DeleteOutcome::Failed(e) => overlay::toast_error(&format!("Could not delete the key: {e}")),
            }
        },
    );
}

/// Why a key cannot be deleted from its menu: the hosts that still sign in with it. `None` when none do.
fn delete_blocker(used_by: usize) -> Option<String> {
    match used_by {
        0 => None,
        1 => Some("used by 1 host".into()),
        n => Some(format!("used by {n} hosts")),
    }
}

/// Row ids of a key's context menu; a "Show hosts using it" child row is `KEY_HOST` + the host's id.
const KEY_COPY_PUBLIC: &str = "copy-public";
const KEY_COPY_FINGERPRINT: &str = "copy-fingerprint";
const KEY_SAVE_PUBLIC: &str = "save-public";
const KEY_RENAME: &str = "rename";
const KEY_HOSTS: &str = "hosts";
const KEY_HOST: &str = "host:";
const KEY_DELETE: &str = "delete";

/// A key's context menu, on its card; `index` is the card's place in the list.
fn key_menu(ctx: &Rc<AppCtx>, index: &str, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Some((id, label, public, fingerprint, used_by)) = STATE.with(|s| {
        let s = s.borrow();
        let e = s.entries.get(index.parse::<usize>().ok()?)?;
        Some((e.id.clone(), e.label.clone(), e.public.clone(), e.fingerprint.clone(), e.used_by.clone()))
    }) else {
        return;
    };
    let icons = ui.global::<Icons>();
    let hosts_row = MenuItem::new(KEY_HOSTS, "Show hosts using it").icon(icons.get_server());
    let hosts_row = if used_by.is_empty() {
        hosts_row.disabled("not used")
    } else {
        hosts_row.submenu(used_by.iter().map(|(host, name, _)| MenuItem::new(&format!("{KEY_HOST}{host}"), name)).collect())
    };
    let delete_row = MenuItem::new(KEY_DELETE, "Delete key").icon(icons.get_trash()).danger();
    let items = vec![
        MenuItem::new(KEY_COPY_PUBLIC, "Copy public key").icon(icons.get_copy()),
        MenuItem::new(KEY_COPY_FINGERPRINT, "Copy fingerprint").icon(icons.get_fingerprint()),
        MenuItem::new(KEY_SAVE_PUBLIC, "Save public key as…").icon(icons.get_export()),
        MenuItem::separator(),
        MenuItem::new(KEY_RENAME, "Rename").icon(icons.get_edit()),
        hosts_row,
        MenuItem::separator(),
        match delete_blocker(used_by.len()) {
            Some(why) => delete_row.disabled(&why),
            None => delete_row,
        },
    ];
    let ctx = ctx.clone();
    overlay::show_context_menu(&ui, x, y, items, move |pick| match pick.as_str() {
        KEY_COPY_PUBLIC => overlay::copy_text(&public, "Public key copied"),
        KEY_COPY_FINGERPRINT => overlay::copy_text(&fingerprint, "Fingerprint copied"),
        KEY_SAVE_PUBLIC => save_public(&label, &public),
        KEY_RENAME => {
            let Some(ui) = ctx.app.upgrade() else { return };
            let b = ui.global::<KeysBridge>();
            b.set_focus_label(true);
            STATE.with(|s| s.borrow_mut().selected = Some(id.clone()));
            show_detail(&ctx);
        }
        KEY_DELETE => ask_delete(&ctx, &id),
        other => {
            if let Some(host) = other.strip_prefix(KEY_HOST) {
                ctx.set_page(Page::Hosts);
                hosts::select_host(&ctx, host.to_string());
            }
        }
    });
}

/// Writes the public key line to a file the user picks, `<label>.pub` by default.
fn save_public(label: &str, public: &str) {
    // The native dialog runs its own loop: nothing is borrowed while it is open.
    let Some(path) = rfd::FileDialog::new().set_title("Save public key").set_file_name(format!("{label}.pub")).save_file() else { return };
    match std::fs::write(&path, format!("{}\n", public.trim_end())) {
        Ok(()) => overlay::toast("Public key saved", None),
        Err(e) => overlay::toast_error(&format!("Could not save the public key: {e}")),
    }
}

/// Reads a key file (never more than the size limit) and starts the import.
fn import_path(ctx: &Rc<AppCtx>, path: &Path) {
    let source = path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match read_key_file(path) {
        Ok(text) if keys::looks_like_private_key(&text) => begin_import(ctx, text, &source),
        Ok(_) => overlay::toast_error("That file is not a private key"),
        Err(e) => overlay::toast_error(&e),
    }
}

fn read_key_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("Could not open the file: {e}"))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes).map_err(|e| format!("Could not read the file: {e}"))?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err("That file is larger than 64 KiB, so it is not a private key".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "That file is not a private key".to_owned())?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Parses what was given and opens the import dialog for what is missing: the label, and the passphrase when the key
/// has one.
fn begin_import(ctx: &Rc<AppCtx>, text: Zeroizing<String>, source: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    if ctx.vault.try_borrow().map_or(true, |v| v.is_none()) {
        overlay::toast_error("Unlock the vault to import a key");
        return;
    }
    let (summary, needs_pass, label) = match keys::parse_private_key(&text, None) {
        KeyParse::Ok(info) => {
            let comment = info.public.splitn(3, ' ').nth(2).unwrap_or("").trim().to_owned();
            let label = if source != "Clipboard" { source.to_owned() } else { comment };
            (format!("{source} · {} · {}", info.kind, info.fingerprint), false, label)
        }
        KeyParse::NeedsPassphrase | KeyParse::WrongPassphrase => {
            let label = if source != "Clipboard" { source.to_owned() } else { String::new() };
            (format!("{source} is protected by a passphrase. Enter it to import the key."), true, label)
        }
        KeyParse::Unsupported(msg) => {
            overlay::toast_error(&msg);
            return;
        }
    };
    let label = if label.is_empty() { "imported-key".to_owned() } else { label };
    // A decryption still running for an earlier import must not land on this key.
    discard_work();
    STATE.with(|s| s.borrow_mut().pending = Some(Pending { text }));
    let b = ui.global::<KeysBridge>();
    b.set_busy(false);
    b.set_dialog("import".into());
    b.set_import_summary(summary.into());
    b.set_import_needs_pass(needs_pass);
    b.set_import_error("".into());
    b.set_import_label(label.into());
    b.set_import_pass("".into());
    b.set_import_save(true);
    overlay::show_modal(&ui, "keys");
}

/// Imports the pending key. A key with a passphrase is opened on a worker thread (its key derivation takes seconds),
/// then polled for, so the window stays responsive.
fn submit_import(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    if b.get_busy() {
        return;
    }
    let label = b.get_import_label().trim().to_owned();
    let needs_pass = b.get_import_needs_pass();
    let passphrase = Zeroizing::new(b.get_import_pass().to_string());
    let save = b.get_import_save();
    if label.is_empty() {
        b.set_import_error("Give the key a label.".into());
        return;
    }
    let Some(text) = STATE.with(|s| s.borrow().pending.as_ref().map(|p| p.text.clone())) else { return };
    if !needs_pass {
        let parsed = keys::parse_private_key(&text, None);
        finish_import(ctx, &b, label, text, parsed, Zeroizing::new(String::new()));
        return;
    }
    let saved_passphrase = if save { passphrase.clone() } else { Zeroizing::new(String::new()) };
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("key-decryption".into()).spawn(move || {
        let _ = tx.send(keys::parse_private_key(&text, Some(passphrase.as_str())));
    });
    if let Err(e) = spawned {
        b.set_import_error(format!("Could not open the key: {e}").into());
        return;
    }
    b.set_import_error("".into());
    b.set_busy(true);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.decrypting = Some(Decrypting { rx, label, saved_passphrase });
        let ctx = ctx.clone();
        s.poll.start(TimerMode::Repeated, POLL, move || poll_decryption(&ctx));
    });
}

fn poll_decryption(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    // The dialog was dismissed (Esc, click outside): the result is no longer wanted.
    if ui.global::<Ov>().get_modal() != "keys" || b.get_dialog() != "import" {
        discard_work();
        b.set_busy(false);
        return;
    }
    let received = STATE.with(|s| s.borrow().decrypting.as_ref().map(|d| d.rx.try_recv()));
    let parsed = match received {
        None | Some(Err(TryRecvError::Empty)) => return,
        Some(Err(TryRecvError::Disconnected)) => KeyParse::Unsupported("Opening the key stopped unexpectedly.".to_owned()),
        Some(Ok(parsed)) => parsed,
    };
    let job = STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.poll.stop();
        let text = s.pending.as_ref().map(|p| p.text.clone());
        s.decrypting.take().zip(text)
    });
    b.set_busy(false);
    let Some((job, text)) = job else { return };
    finish_import(ctx, &b, job.label, text, parsed, job.saved_passphrase);
}

/// Stores the key `parsed` from `text`, or shows in the import dialog why it cannot be.
fn finish_import(
    ctx: &Rc<AppCtx>,
    b: &KeysBridge<'_>,
    label: String,
    text: Zeroizing<String>,
    parsed: KeyParse,
    saved_passphrase: Zeroizing<String>,
) {
    let info = match parsed {
        KeyParse::Ok(info) => info,
        KeyParse::NeedsPassphrase => {
            b.set_import_error("Enter the passphrase.".into());
            return;
        }
        KeyParse::WrongPassphrase => {
            b.set_import_error("Wrong passphrase.".into());
            return;
        }
        KeyParse::Unsupported(msg) => {
            b.set_import_error(msg.into());
            return;
        }
    };
    let key = Key {
        label,
        kind: info.kind,
        private: text,
        public: info.public,
        passphrase: saved_passphrase,
    };
    match store_key(ctx, key) {
        Ok(()) => {
            close_dialog(ctx);
            overlay::toast("Key imported", None);
        }
        Err(e) => b.set_import_error(format!("Could not save the key: {e}").into()),
    }
}

/// Adds the key to the vault, selects it and lets every page re-read the vault.
fn store_key(ctx: &Rc<AppCtx>, key: Key) -> Result<(), String> {
    let item = Item::new(ItemData::Key(key));
    let id = item.id.clone();
    {
        let mut guard = ctx.vault.try_borrow_mut().map_err(|_| "the vault is busy".to_owned())?;
        let vault = guard.as_mut().ok_or("the vault is locked")?;
        vault.put(item).map_err(|e| e.to_string())?;
    }
    STATE.with(|s| s.borrow_mut().selected = Some(id.clone()));
    ctx.notify_items_changed(&[id]);
    Ok(())
}

fn open_generate(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    if ctx.vault.try_borrow().map_or(true, |v| v.is_none()) {
        overlay::toast_error("Unlock the vault to generate a key");
        return;
    }
    let b = ui.global::<KeysBridge>();
    b.set_dialog("generate".into());
    b.set_gen_label("".into());
    b.set_gen_kind(0);
    b.set_gen_pass("".into());
    b.set_gen_save(true);
    b.set_gen_error("".into());
    b.set_busy(false);
    overlay::show_modal(&ui, "keys");
}

/// Starts generating on a worker thread so the window stays responsive (RSA 4096 takes seconds), then polls for the
/// result.
fn submit_generate(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    if b.get_busy() {
        return;
    }
    let label = b.get_gen_label().trim().to_owned();
    if label.is_empty() {
        b.set_gen_error("Give the key a label.".into());
        return;
    }
    let kind = if b.get_gen_kind() == 1 { GenKind::Rsa4096 } else { GenKind::Ed25519 };
    let passphrase = Zeroizing::new(b.get_gen_pass().to_string());
    let saved_passphrase = if b.get_gen_save() { passphrase.clone() } else { Zeroizing::new(String::new()) };
    let (tx, rx) = mpsc::channel();
    let comment = label.clone();
    let spawned = std::thread::Builder::new().name("key-generation".into()).spawn(move || {
        let made = keys::generate_key(kind, &comment, Some(passphrase.as_str()));
        let _ = tx.send(made);
    });
    if let Err(e) = spawned {
        b.set_gen_error(format!("Could not start key generation: {e}").into());
        return;
    }
    b.set_gen_error("".into());
    b.set_busy(true);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.generating = Some(Generating { rx, label, saved_passphrase });
        let ctx = ctx.clone();
        s.poll.start(TimerMode::Repeated, POLL, move || poll_generation(&ctx));
    });
}

fn poll_generation(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    // The dialog was dismissed (Esc, click outside): the result is no longer wanted.
    if ui.global::<Ov>().get_modal() != "keys" || b.get_dialog() != "generate" {
        discard_work();
        b.set_busy(false);
        return;
    }
    let received = STATE.with(|s| s.borrow().generating.as_ref().map(|g| g.rx.try_recv()));
    let result = match received {
        None => return,
        Some(Err(TryRecvError::Empty)) => return,
        Some(Err(TryRecvError::Disconnected)) => Err("Key generation stopped unexpectedly.".to_owned()),
        Some(Ok(result)) => result,
    };
    let Some(job) = STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.poll.stop();
        s.generating.take()
    }) else {
        return;
    };
    b.set_busy(false);
    let made = match result {
        Ok(made) => made,
        Err(e) => {
            b.set_gen_error(e.into());
            return;
        }
    };
    let key = Key {
        label: job.label,
        kind: made.info.kind,
        private: made.private,
        public: made.info.public,
        passphrase: job.saved_passphrase,
    };
    match store_key(ctx, key) {
        Ok(()) => {
            close_dialog(ctx);
            overlay::toast("Key generated", None);
        }
        Err(e) => b.set_gen_error(format!("Could not save the key: {e}").into()),
    }
}

/// Closes the Keychain dialog and forgets the key and passphrases it held.
fn close_dialog(ctx: &Rc<AppCtx>) {
    discard_work();
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<KeysBridge>();
    b.set_import_pass("".into());
    b.set_gen_pass("".into());
    b.set_busy(false);
    overlay::close_modal(&ui);
}

/// Drops a pending import and any running generation's or decryption's result.
fn discard_work() {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.pending = None;
        s.generating = None;
        s.decrypting = None;
        s.poll.stop();
    });
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use altor_shell_core::store::Store;
    use altor_shell_core::vault::{AuthMethod, Host, KdfParams, Vault};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let dir = std::env::temp_dir().join(format!("altor-keychain-{}-{nanos}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn vault(dir: &TempDir) -> UnlockedVault {
        let store = Store::open(&dir.0.join("vault.db")).unwrap();
        // Cheap Argon2id parameters keep the test fast.
        Vault::create(store, "pw", KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }).unwrap()
    }

    fn add_key(v: &mut UnlockedVault, label: &str) -> KeyId {
        let made = keys::generate_key(GenKind::Ed25519, label, None).unwrap();
        let item = Item::new(ItemData::Key(Key {
            label: label.into(),
            kind: made.info.kind,
            private: made.private,
            public: made.info.public,
            passphrase: Zeroizing::new(String::new()),
        }));
        let id = item.id.clone();
        v.put(item).unwrap();
        id
    }

    fn add_host(v: &mut UnlockedVault, label: &str, key_id: &str) {
        v.put(Item::new(ItemData::Host(Host {
            label: label.into(),
            auth: AuthMethod::Key,
            key_id: Some(key_id.into()),
            ..Host::default()
        })))
        .unwrap();
    }

    #[test]
    fn key_used_by_a_host_cannot_be_deleted_and_names_the_host() {
        let dir = TempDir::new();
        let mut v = vault(&dir);
        let key = add_key(&mut v, "laptop");
        add_host(&mut v, "ovh-relay", &key);
        assert_eq!(delete_key(&mut v, &key), DeleteOutcome::InUse(vec!["ovh-relay".to_owned()]));
        assert!(matches!(v.get(&key), Ok(Some(_))));
    }

    #[test]
    fn a_key_in_use_cannot_be_deleted_from_its_menu_which_says_by_how_many_hosts() {
        let dir = TempDir::new();
        let mut v = vault(&dir);
        let used = add_key(&mut v, "laptop");
        add_host(&mut v, "ovh-relay", &used);
        add_host(&mut v, "raspberry", &used);
        add_key(&mut v, "spare");
        let blockers: Vec<(String, Option<String>)> = entries_of(&v).into_iter().map(|e| (e.label, delete_blocker(e.used_by.len()))).collect();
        assert_eq!(blockers, [("laptop".to_owned(), Some("used by 2 hosts".to_owned())), ("spare".to_owned(), None)]);
    }

    #[test]
    fn unused_key_is_deleted_and_leaves_the_list() {
        let dir = TempDir::new();
        let mut v = vault(&dir);
        let used = add_key(&mut v, "laptop");
        let spare = add_key(&mut v, "ci-deploy");
        add_host(&mut v, "db-primary", &used);
        assert_eq!(delete_key(&mut v, &spare), DeleteOutcome::Deleted);
        assert!(matches!(v.get(&spare), Ok(None)));
        let left: Vec<KeyId> = entries_of(&v).into_iter().map(|e| e.id).collect();
        assert_eq!(left, vec![used]);
    }

    #[test]
    fn list_describes_usage_and_the_picker_reads_label_and_type() {
        let dir = TempDir::new();
        let mut v = vault(&dir);
        let a = add_key(&mut v, "Alpha");
        add_key(&mut v, "beta");
        add_host(&mut v, "one", &a);
        add_host(&mut v, "two", &a);
        let entries = entries_of(&v);
        assert_eq!(sub_line(&entries[0]), "ED25519 · used by 2 hosts");
        assert_eq!(sub_line(&entries[1]), "ED25519 · not used");
        assert!(entries[0].fingerprint.starts_with("SHA256:"));
        let options = options_of(&v);
        assert_eq!(options[0], (a, "Alpha · ED25519".to_owned()));
        assert_eq!(options[1].1, "beta · ED25519");
    }

    fn entry(label: &str, kind: &str, fingerprint: &str, hosts: usize) -> KeyEntry {
        KeyEntry {
            id: label.to_lowercase(),
            label: label.into(),
            kind: kind.into(),
            public: String::new(),
            fingerprint: fingerprint.into(),
            encrypted: false,
            used_by: (0..hosts).map(|n| (format!("h{n}"), format!("host {n}"), String::new())).collect(),
        }
    }

    /// Labels of the listed keys, in list order, for `entries` (ordered by name as `entries_of` gives them).
    fn listed(entries: &[KeyEntry], query: &str, sort: Sort) -> Vec<String> {
        shown_of(entries, query, sort).into_iter().map(|i| entries[i].label.clone()).collect()
    }

    fn sample() -> Vec<KeyEntry> {
        vec![
            entry("backup", "RSA", "SHA256:9Zk0backupAAAA", 0),
            entry("ci-deploy", "ED25519", "SHA256:Qw12cideployBB", 1),
            entry("Laptop", "ED25519", "SHA256:Lp77laptopCCCC", 3),
        ]
    }

    #[test]
    fn filter_finds_a_key_by_label_type_or_fingerprint_ignoring_case() {
        let keys = sample();
        assert_eq!(listed(&keys, "LAP", Sort::Name), ["Laptop"], "label");
        assert_eq!(listed(&keys, "rsa", Sort::Name), ["backup"], "type");
        assert_eq!(listed(&keys, "sha256:qw12", Sort::Name), ["ci-deploy"], "fingerprint");
        assert_eq!(listed(&keys, "  ed25519 ", Sort::Name), ["ci-deploy", "Laptop"], "surrounding spaces are ignored");
        assert_eq!(listed(&keys, "", Sort::Name), ["backup", "ci-deploy", "Laptop"], "no filter lists every key");
        assert!(listed(&keys, "nothing like this", Sort::Name).is_empty());
    }

    #[test]
    fn sort_puts_the_most_used_keys_first_or_groups_by_type_and_ties_stay_in_name_order() {
        let keys = sample();
        assert_eq!(listed(&keys, "", Sort::MostUsed), ["Laptop", "ci-deploy", "backup"]);
        assert_eq!(listed(&keys, "", Sort::Type), ["ci-deploy", "Laptop", "backup"], "ED25519 before RSA, each by name");
    }

    #[test]
    fn the_listed_position_still_points_at_the_key_in_the_name_ordered_entries() {
        let keys = sample();
        let shown = shown_of(&keys, "ed25519", Sort::MostUsed);
        assert_eq!(shown, [2, 1], "indexes are places in `entries`, whatever the filter and sort");
    }

    #[test]
    fn long_fingerprints_show_the_ends_only() {
        assert_eq!(short_fingerprint("SHA256:4fQbAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAZp8k"), "SHA256:4fQb…Zp8k");
    }
}

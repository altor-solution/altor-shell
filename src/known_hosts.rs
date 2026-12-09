//! The Known Hosts page and the store host-key checks are answered from.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use altor_shell_core::known_hosts::{
    HostKeyStore, ImportReport, VaultHostKeyStore, import_into, known_host_items, matches_query, migrate_json, unix_ms,
};
use altor_shell_core::settings as core_settings;
use altor_shell_core::vault::{KnownHost, KnownHostSource};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::app_ctx::AppCtx;
use crate::overlay::Item as MenuItem;
use crate::vault_ui::VaultCell;
use crate::{Icons, KnownHostsBridge, KnownRow, Nav, overlay};

thread_local! {
    /// The title-bar search text while the Known Hosts page is the shown page.
    static QUERY: RefCell<String> = const { RefCell::new(String::new()) };
}

pub fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let bridge = ui.global::<KnownHostsBridge>();
    bridge.set_ready(true);
    bridge.on_page_shown({
        let ctx = ctx.clone();
        move || {
            // A new visit starts without the previous import's result; entries trusted since are picked up.
            if let Some(ui) = ctx.app.upgrade() {
                ui.global::<KnownHostsBridge>().set_banner("".into());
            }
            reload(&ctx);
        }
    });
    bridge.on_import_clicked({
        let ctx = ctx.clone();
        move || import_from_ssh_dir(&ctx)
    });
    bridge.on_filter_edited({
        let ctx = ctx.clone();
        move |text| on_search(&ctx, text.as_str())
    });
    bridge.on_delete_clicked({
        let ctx = ctx.clone();
        move |id| confirm_delete(&ctx, id.as_str())
    });
    overlay::on_context_menu("known-host", {
        let ctx = ctx.clone();
        move |id, x, y| entry_menu(&ctx, id, x, y)
    });
}

/// Row ids of an entry's context menu.
const ENTRY_COPY_FINGERPRINT: &str = "copy-fingerprint";
const ENTRY_DETAILS: &str = "details";
const ENTRY_NEW_HOST: &str = "new-host";
const ENTRY_FORGET: &str = "forget";

/// Host and port of a stored name: `host` (port 22) or `[host]:port`, as the store writes them.
fn address_of(host_port: &str) -> (String, u16) {
    host_port
        .strip_prefix('[')
        .and_then(|rest| rest.rsplit_once("]:"))
        .and_then(|(host, port)| Some((host.to_owned(), port.parse().ok()?)))
        .unwrap_or_else(|| (host_port.to_owned(), 22))
}

/// An entry's context menu, on its table row.
fn entry_menu(ctx: &Rc<AppCtx>, id: &str, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let record = {
        let guard = ctx.vault.borrow();
        let Some(vault) = guard.as_ref() else { return };
        let Some((_, k)) = known_host_items(vault).find(|(i, _)| *i == id) else { return };
        k.clone()
    };
    let icons = ui.global::<Icons>();
    let new_host = MenuItem::new(ENTRY_NEW_HOST, "Create host from entry").icon(icons.get_plus());
    let items = vec![
        MenuItem::new(ENTRY_COPY_FINGERPRINT, "Copy fingerprint").icon(icons.get_fingerprint()),
        MenuItem::new(ENTRY_DETAILS, "Show key details").icon(icons.get_info()),
        // A hashed entry keeps no host name to connect to.
        if record.hashed { new_host.disabled("name is hashed") } else { new_host },
        MenuItem::separator(),
        MenuItem::new(ENTRY_FORGET, "Forget key…").icon(icons.get_trash()).danger().note("asks again next time"),
    ];
    let (ctx, id) = (ctx.clone(), id.to_owned());
    overlay::show_context_menu(&ui, x, y, items, move |pick| match pick.as_str() {
        ENTRY_COPY_FINGERPRINT => overlay::copy_text(&record.fingerprint, "Fingerprint copied"),
        ENTRY_DETAILS => show_details(&ctx, &record),
        ENTRY_NEW_HOST => {
            let (host, port) = address_of(&record.host_port);
            crate::hosts::new_host_at(&ctx, &host, port);
        }
        ENTRY_FORGET => confirm_delete(&ctx, &id),
        _ => {}
    });
}

/// The entry's key in full, in a dialog that can copy the fingerprint.
fn show_details(ctx: &Rc<AppCtx>, k: &KnownHost) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let algorithm = if k.algorithm.is_empty() { &k.key_type } else { &k.algorithm };
    let source = match k.source {
        KnownHostSource::Imported => "Imported from known_hosts".to_owned(),
        KnownHostSource::Tofu => format!("Trusted on first connect, {}", format_date(k.added_at)),
    };
    let body = format!("{} ({algorithm})\n{}\n{source}", key_label(algorithm), k.fingerprint);
    let fingerprint = k.fingerprint.clone();
    overlay::show_confirm(&ui, &display_host(k), &body, "Copy fingerprint", "Close", false, move || {
        overlay::copy_text(&fingerprint, "Fingerprint copied");
    });
}

/// Vault items changed; the list and the sidebar count are read again.
pub fn refresh(ctx: &Rc<AppCtx>, _ids: &[String]) {
    reload(ctx);
}

/// The vault was opened (also at launch with the remembered key): entries of the interim `known_hosts.json` move
/// into the vault.
pub fn on_unlocked(ctx: &Rc<AppCtx>) {
    let legacy = core_settings::default_path().map(|p| p.with_file_name("known_hosts.json"));
    if let Some(path) = legacy {
        let migrated = ctx.vault.borrow_mut().as_mut().map(|vault| migrate_json(vault, &path));
        if let Some(Err(e)) = migrated {
            overlay::toast_error(&format!("Known hosts: the earlier trusted hosts could not be moved into the vault ({e})"));
        }
    }
    reload(ctx);
}

/// The title-bar search text, or the list's filter field, changed.
pub fn on_search(ctx: &Rc<AppCtx>, text: &str) {
    QUERY.with(|q| *q.borrow_mut() = text.to_owned());
    // The list's own filter field shows the same text.
    if let Some(ui) = ctx.app.upgrade() {
        let b = ui.global::<KnownHostsBridge>();
        if b.get_query() != text {
            b.set_query(text.into());
        }
    }
    reload(ctx);
}

/// The store the SSH session checks host keys against: the live vault, so a host trusted, deleted or replaced applies
/// to the very next connection.
pub fn initial_store(vault: VaultCell) -> Result<Box<dyn HostKeyStore>, String> {
    Ok(Box::new(VaultHostKeyStore::new(vault)))
}

fn reload(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let query = QUERY.with(|q| q.borrow().clone());
    let (total, rows) = {
        let guard = ctx.vault.borrow();
        match guard.as_ref() {
            None => (None, Vec::new()),
            Some(vault) => {
                let mut records: Vec<(&str, &KnownHost)> = known_host_items(vault).collect();
                let total = records.len();
                records.retain(|(_, k)| matches_query(k, &query));
                records.sort_by(|a, b| b.1.added_at.cmp(&a.1.added_at).then_with(|| a.1.host_port.cmp(&b.1.host_port)));
                (Some(total), records.into_iter().map(|(id, k)| row_of(id, k)).collect::<Vec<_>>())
            }
        }
    };
    let bridge = ui.global::<KnownHostsBridge>();
    bridge.set_filtered(!query.trim().is_empty());
    bridge.set_count_text(match total {
        Some(1) => "1 entry".into(),
        Some(n) => format!("{n} entries").into(),
        None => "".into(),
    });
    bridge.set_rows(ModelRc::new(VecModel::from(rows)));
    ui.global::<Nav>().set_known_hosts_count(total.map(|n| n.to_string()).unwrap_or_default().into());
}

fn row_of(id: &str, k: &KnownHost) -> KnownRow {
    KnownRow {
        id: id.into(),
        host: display_host(k).into(),
        hashed: k.hashed,
        key_type: key_label(if k.algorithm.is_empty() { &k.key_type } else { &k.algorithm }).into(),
        fingerprint: short_fingerprint(&k.fingerprint).into(),
        added: match k.source {
            KnownHostSource::Imported => "Imported".into(),
            KnownHostSource::Tofu => format_date(k.added_at).into(),
        },
    }
}

/// The host as written, or for a hashed entry `|1|Zx9…=`: its name is not recoverable and is never displayed.
fn display_host(k: &KnownHost) -> String {
    if !k.hashed {
        return k.host_port.clone();
    }
    let salt = k.host_port.strip_prefix("|1|").and_then(|r| r.split('|').next()).unwrap_or("");
    format!("|1|{}…=", salt.chars().take(3).collect::<String>())
}

fn key_label(algorithm: &str) -> String {
    let a = algorithm.to_ascii_lowercase();
    let label = if a.contains("ed25519") {
        "ED25519"
    } else if a.contains("ecdsa") {
        "ECDSA"
    } else if a.contains("rsa") {
        "RSA"
    } else if a.contains("dss") {
        "DSA"
    } else {
        return algorithm.to_owned();
    };
    label.to_owned()
}

/// `SHA256:` plus the first 16 and last 4 characters of the digest.
fn short_fingerprint(fp: &str) -> String {
    let (prefix, digest) = fp.split_once(':').map_or(("", fp), |(p, d)| (p, d));
    let chars: Vec<char> = digest.chars().collect();
    if chars.len() <= 21 {
        return fp.to_owned();
    }
    let head: String = chars[..16].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}:{head}…{tail}")
}

/// `Dec 5, 2026` (UTC) from Unix milliseconds; a dash when the time is unknown.
fn format_date(ms: i64) -> String {
    if ms <= 0 {
        return "—".to_owned();
    }
    // Days since 1970-01-01 to a civil date (proleptic Gregorian).
    let z = ms / 86_400_000 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{} {day}, {year}", MONTHS[(month - 1) as usize])
}

fn import_from_ssh_dir(ctx: &Rc<AppCtx>) {
    let Some(path) = ssh_known_hosts_path() else {
        overlay::toast_error("Known hosts: no home directory to find ~/.ssh/known_hosts in");
        return;
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            overlay::toast_error(&format!("No known_hosts file at {}", path.display()));
            return;
        }
        Err(e) => {
            overlay::toast_error(&format!("Known hosts: {} could not be read ({e})", path.display()));
            return;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let result = ctx.vault.borrow_mut().as_mut().map(|vault| import_into(vault, &text, unix_ms()));
    match result {
        Some(Ok(report)) => {
            if let Some(ui) = ctx.app.upgrade() {
                ui.global::<KnownHostsBridge>().set_banner(banner_text(&report).into());
            }
            ctx.notify_items_changed(&[]);
        }
        Some(Err(e)) => overlay::toast_error(&format!("Known hosts: the import failed ({e})")),
        None => overlay::toast_error("Known hosts: unlock the vault first"),
    }
}

/// `~/.ssh/known_hosts`; read-only, never written back.
fn ssh_known_hosts_path() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".ssh").join("known_hosts"))
}

fn banner_text(r: &ImportReport) -> String {
    let mut text = if r.imported == 1 { "Imported 1 entry".to_owned() } else { format!("Imported {} entries", r.imported) };
    if r.hashed > 0 {
        text.push_str(&format!(" · {} hashed by OpenSSH, so their host names stay hidden", r.hashed));
    }
    if r.duplicates > 0 {
        text.push_str(&format!(" · {} already known, skipped", r.duplicates));
    }
    if r.skipped > 0 {
        text.push_str(&format!(" · {} lines skipped (markers, wildcards or unreadable)", r.skipped));
    }
    text
}

fn confirm_delete(ctx: &Rc<AppCtx>, id: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let host = {
        let guard = ctx.vault.borrow();
        let Some(vault) = guard.as_ref() else { return };
        let Some((_, k)) = known_host_items(vault).find(|(i, _)| *i == id) else { return };
        display_host(k)
    };
    let (ctx, id) = (ctx.clone(), id.to_owned());
    overlay::show_confirm(
        &ui,
        "Delete known host?",
        &format!("{host} will ask you to trust its key again the next time you connect."),
        "Delete",
        "Cancel",
        true,
        move || {
            let result = ctx.vault.borrow_mut().as_mut().map(|vault| vault.delete(&id));
            match result {
                Some(Ok(())) => ctx.notify_items_changed(std::slice::from_ref(&id)),
                Some(Err(e)) => overlay::toast_error(&format!("Known hosts: the entry could not be deleted ({e})")),
                None => overlay::toast_error("Known hosts: unlock the vault first"),
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_created_from_an_entry_gets_the_address_and_port_the_entry_was_trusted_for() {
        assert_eq!(address_of("example.com"), ("example.com".to_owned(), 22));
        assert_eq!(address_of("[10.0.0.5]:2222"), ("10.0.0.5".to_owned(), 2222));
        assert_eq!(address_of("[2001:db8::1]:2200"), ("2001:db8::1".to_owned(), 2200));
        assert_eq!(address_of("2001:db8::1"), ("2001:db8::1".to_owned(), 22), "a bare IPv6 address is on the default port");
    }
}

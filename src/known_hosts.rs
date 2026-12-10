//! The Known Hosts page and the store host-key checks are answered from.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::known_hosts::{
    HostKeyStore, ImportReport, VaultHostKeyStore, import_into, known_host_items, matches_query, migrate_json, unix_ms,
};
use altor_shell_core::settings as core_settings;
use altor_shell_core::vault::{ItemData, KnownHost, KnownHostSource, UnlockedVault};
use slint::{ComponentHandle, ModelRc, Timer, VecModel};

use crate::app_ctx::AppCtx;
use crate::overlay::Item as MenuItem;
use crate::vault_ui::VaultCell;
use crate::{Icons, KnownHostsBridge, KnownRow, Nav, overlay};

/// How long a forgotten entry's row folds away before the list drops it: `Theme.d-row-out`.
const ROW_LEAVE: Duration = Duration::from_millis(260);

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

/// The entry's key in a dialog: host, key type, fingerprint and when it was added, as the table words them.
fn show_details(ctx: &Rc<AppCtx>, k: &KnownHost) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let row = row_of("", k, String::new(), unix_ms());
    let b = ui.global::<KnownHostsBridge>();
    b.set_det_host(row.host);
    b.set_det_type(row.key_type);
    b.set_det_fingerprint(row.fingerprint);
    b.set_det_added(row.added);
    overlay::show_modal(&ui, "known-hosts");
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
                records.sort_by_key(|(_, k)| list_order(k));
                let now = unix_ms();
                let rows = records.into_iter().map(|(id, k)| row_of(id, k, alias_of(vault, k), now)).collect::<Vec<_>>();
                (Some(total), rows)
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

/// The table's order: the entries trusted first at the top, those with no known date (imported) last.
fn list_order(k: &KnownHost) -> (i64, String) {
    (if k.added_at > 0 { k.added_at } else { i64::MAX }, k.host_port.clone())
}

/// The saved host that connects to the entry's address and port; empty when none does (or the name is hashed).
fn alias_of(vault: &UnlockedVault, k: &KnownHost) -> String {
    if k.hashed {
        return String::new();
    }
    let (address, port) = address_of(&k.host_port);
    vault
        .items()
        .filter_map(|item| match &item.data {
            ItemData::Host(h) if h.address.eq_ignore_ascii_case(&address) && (if h.port == 0 { 22 } else { h.port }) == port => Some(h.label.clone()),
            _ => None,
        })
        .min_by_key(|label| label.to_lowercase())
        .unwrap_or_default()
}

fn row_of(id: &str, k: &KnownHost, alias: String, now_ms: i64) -> KnownRow {
    KnownRow {
        id: id.into(),
        host: display_host(k).into(),
        hashed: k.hashed,
        key_type: key_label(if k.algorithm.is_empty() { &k.key_type } else { &k.algorithm }).into(),
        fingerprint: short_fingerprint(&k.fingerprint).into(),
        added: match k.source {
            KnownHostSource::Imported => "Imported".into(),
            KnownHostSource::Tofu => format_date(k.added_at, now_ms).into(),
        },
        alias: alias.into(),
    }
}

/// The host as written, or for a hashed entry `|1|kXq3vT9…=`: its name is not recoverable and is never displayed.
fn display_host(k: &KnownHost) -> String {
    if !k.hashed {
        return k.host_port.clone();
    }
    let salt = k.host_port.strip_prefix("|1|").and_then(|r| r.split('|').next()).unwrap_or("");
    format!("|1|{}…=", salt.chars().take(7).collect::<String>())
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

/// `SHA256:` plus the first 4 and last 4 characters of the digest.
fn short_fingerprint(fp: &str) -> String {
    let (prefix, digest) = fp.split_once(':').map_or(("", fp), |(p, d)| (p, d));
    let chars: Vec<char> = digest.chars().collect();
    if chars.len() <= 9 {
        return fp.to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}:{head}…{tail}")
}

/// `Dec 5` (UTC) from Unix milliseconds, `Dec 5, 2025` when it is not this year (`now_ms`); a dash when the time
/// is unknown.
fn format_date(ms: i64, now_ms: i64) -> String {
    if ms <= 0 {
        return "—".to_owned();
    }
    let (year, month, day) = civil_date(ms);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS[(month - 1) as usize];
    if year == civil_date(now_ms).0 { format!("{month} {day}") } else { format!("{month} {day}, {year}") }
}

/// Year, month (1-12) and day of Unix milliseconds (UTC).
fn civil_date(ms: i64) -> (i64, i64, i64) {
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
    (year, month, day)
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
                // The row folds away first; then every page reads the vault without the entry.
                Some(Ok(())) => {
                    if let Some(ui) = ctx.app.upgrade() {
                        ui.global::<KnownHostsBridge>().set_leaving(id.as_str().into());
                    }
                    let (ctx, id) = (ctx.clone(), id.clone());
                    Timer::single_shot(ROW_LEAVE, move || {
                        if let Some(ui) = ctx.app.upgrade() {
                            ui.global::<KnownHostsBridge>().set_leaving("".into());
                        }
                        ctx.notify_items_changed(std::slice::from_ref(&id));
                    });
                }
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
    /// Unix milliseconds of a UTC day.
    fn day(year: i64, month: i64, d: i64) -> i64 {
        // Days from 1970-01-01 (proleptic Gregorian), the inverse of `civil_date`.
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        (era * 146_097 + doe - 719_468) * 86_400_000
    }

    #[test]
    fn an_entry_trusted_this_year_shows_month_and_day_and_an_older_one_also_its_year() {
        let now = day(2026, 12, 10);
        assert_eq!(format_date(day(2026, 11, 28), now), "Nov 28");
        assert_eq!(format_date(day(2025, 12, 2), now), "Dec 2, 2025");
        assert_eq!(format_date(0, now), "—", "no date known");
    }

    #[test]
    fn entries_are_listed_oldest_trusted_first_and_those_without_a_date_last() {
        let entry = |host: &str, added_at: i64| KnownHost { host_port: host.into(), added_at, ..KnownHost::default() };
        let mut list = vec![entry("c", day(2026, 12, 6)), entry("imported", 0), entry("a", day(2026, 11, 28)), entry("b", day(2026, 12, 2))];
        list.sort_by_key(list_order);
        let hosts: Vec<&str> = list.iter().map(|k| k.host_port.as_str()).collect();
        assert_eq!(hosts, ["a", "b", "c", "imported"]);
    }

    #[test]
    fn a_hashed_entry_shows_only_the_start_of_its_salt_never_the_host() {
        let k = KnownHost { host_port: "|1|kXq3vT9mPa1bC2dE3fG4hI5jK6o=|aB1cD2eF3gH4iJ5kL6mN7oP8qR9=".into(), hashed: true, ..KnownHost::default() };
        assert_eq!(display_host(&k), "|1|kXq3vT9…=");
    }
}

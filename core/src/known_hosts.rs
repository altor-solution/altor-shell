//! Known host keys: trust-on-first-use records, host key matching, and the vault-backed store.
//!
//! The decision (`match_known_host`) is pure. Stores are used only on the thread that answers host-key checks, so
//! nothing here needs to be `Send`.

use std::cell::RefCell;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use russh::keys::ssh_key::{HashAlg, PublicKey};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

use crate::vault::{Item, ItemData, KnownHost, KnownHostSource, UnlockedVault, VaultError};

/// One trusted host key. A host is identified by name and port together: a key trusted for `host:22` says nothing
/// about `host:2222`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostEntry {
    pub host: String,
    pub port: u16,
    /// Key algorithm name, e.g. `ssh-ed25519`.
    pub algorithm: String,
    /// The public key in OpenSSH one-line form.
    pub key_openssh: String,
    /// `SHA256:` fingerprint of the key.
    pub fingerprint: String,
    /// Seconds since the Unix epoch.
    pub added_at: u64,
}

impl KnownHostEntry {
    /// An entry trusting `key` for `host:port`, stamped with the current time.
    pub fn new(host: &str, port: u16, key: &PublicKey) -> KnownHostEntry {
        let added_at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        KnownHostEntry {
            host: host.to_owned(),
            port,
            algorithm: key.algorithm().as_str().to_owned(),
            // Encoding a key that was just decoded from the wire does not fail; an empty string never matches.
            key_openssh: key.to_openssh().unwrap_or_default(),
            fingerprint: fingerprint(key),
            added_at,
        }
    }

    fn is_for(&self, host: &str, port: u16) -> bool {
        self.port == port && self.host.eq_ignore_ascii_case(host)
    }

    fn holds(&self, key: &PublicKey) -> bool {
        PublicKey::from_openssh(&self.key_openssh).is_ok_and(|stored| stored.key_data() == key.key_data())
    }
}

/// The `SHA256:` fingerprint shown to users.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// What the stored keys of a host say about the key it presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyMatch {
    /// The presented key is one of the stored keys.
    Trusted,
    /// Nothing is stored for this host and port.
    Unknown,
    /// Keys are stored for this host and port, and the presented key is none of them — including a key of another
    /// algorithm. Never trusted.
    Mismatch(HostKeyMismatch),
}

/// The stored keys `(algorithm, fingerprint)` and the fingerprint of the key the host presented instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyMismatch {
    pub stored: Vec<(String, String)>,
    pub new_fp: String,
}

/// Decides whether `key` presented by `host:port` is trusted, unknown or a mismatch against `entries`.
pub fn match_known_host(entries: &[KnownHostEntry], host: &str, port: u16, key: &PublicKey) -> HostKeyMatch {
    let stored: Vec<&KnownHostEntry> = entries.iter().filter(|e| e.is_for(host, port)).collect();
    if stored.is_empty() {
        return HostKeyMatch::Unknown;
    }
    if stored.iter().any(|e| e.holds(key)) {
        return HostKeyMatch::Trusted;
    }
    HostKeyMatch::Mismatch(HostKeyMismatch {
        stored: stored.iter().map(|e| (e.algorithm.clone(), e.fingerprint.clone())).collect(),
        new_fp: fingerprint(key),
    })
}

/// Where trusted host keys are kept.
pub trait HostKeyStore {
    /// The entries stored for `host:port`.
    fn entries_for(&self, host: &str, port: u16) -> Vec<KnownHostEntry>;
    /// Adds a trusted key (no-op when the same key is already stored for that host and port).
    fn trust(&mut self, entry: KnownHostEntry) -> io::Result<()>;
    /// Replaces every key stored for `host:port` with `entry`.
    fn replace(&mut self, host: &str, port: u16, entry: KnownHostEntry) -> io::Result<()>;
}


/// Host keys in a JSON file. Remains only for the legacy JSON file migration and tests; removed once the ssh tests move to another store.
#[derive(Debug)]
pub struct JsonHostKeyStore {
    path: PathBuf,
    entries: Vec<KnownHostEntry>,
}

impl JsonHostKeyStore {
    /// Loads the store at `path`; a missing file is an empty store, an unreadable one an error.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<JsonHostKeyStore> {
        let path = path.into();
        let entries = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(JsonHostKeyStore { path, entries })
    }

    /// Writes `entries` to disk, then adopts them; on failure the store and the file are unchanged.
    fn commit(&mut self, entries: Vec<KnownHostEntry>) -> io::Result<()> {
        write_atomic(&self.path, &serde_json::to_vec_pretty(&entries).map_err(io::Error::other)?)?;
        self.entries = entries;
        Ok(())
    }
}

impl HostKeyStore for JsonHostKeyStore {
    fn entries_for(&self, host: &str, port: u16) -> Vec<KnownHostEntry> {
        self.entries.iter().filter(|e| e.is_for(host, port)).cloned().collect()
    }

    fn trust(&mut self, entry: KnownHostEntry) -> io::Result<()> {
        let duplicate = self
            .entries
            .iter()
            .any(|e| e.is_for(&entry.host, entry.port) && e.key_openssh == entry.key_openssh);
        if duplicate {
            return Ok(());
        }
        let mut entries = self.entries.clone();
        entries.push(entry);
        self.commit(entries)
    }

    fn replace(&mut self, host: &str, port: u16, entry: KnownHostEntry) -> io::Result<()> {
        let mut entries: Vec<KnownHostEntry> = self.entries.iter().filter(|e| !e.is_for(host, port)).cloned().collect();
        entries.push(entry);
        self.commit(entries)
    }
}

/// Writes to a sibling temporary file and renames it over `path`, so a crash never leaves a half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let result = (|| {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The name a known_hosts line gives a host: `host`, or `[host]:port` for any port but 22.
pub fn host_port(host: &str, port: u16) -> String {
    if port == 22 { host.to_owned() } else { format!("[{host}]:{port}") }
}

type HmacSha1 = Hmac<Sha1>;

/// Whether `hashed` (OpenSSH `|1|salt|hash`) is the HMAC-SHA1 of `host_port` under that salt.
fn hashed_name_matches(hashed: &str, host_port: &str) -> bool {
    let mut parts = hashed.strip_prefix("|1|").unwrap_or("").split('|');
    let (Some(salt), Some(hash), None) = (parts.next(), parts.next(), parts.next()) else { return false };
    let (Some(salt), Some(hash)) = (base64_decode(salt), base64_decode(hash)) else { return false };
    let Ok(mut mac) = HmacSha1::new_from_slice(&salt) else { return false };
    mac.update(host_port.to_ascii_lowercase().as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// Whether `name` is a well-formed `|1|salt|hash` (a 20-byte SHA-1 hash).
fn is_hashed_name(name: &str) -> bool {
    let mut parts = name.strip_prefix("|1|").unwrap_or("").split('|');
    let (Some(salt), Some(hash), None) = (parts.next(), parts.next(), parts.next()) else { return false };
    base64_decode(salt).is_some_and(|s| !s.is_empty()) && base64_decode(hash).is_some_and(|h| h.len() == 20)
}

/// Standard base64, padding optional; `None` for any other character.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The current time in Unix milliseconds, the unit vault records use.
pub fn unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Whether two OpenSSH public-key lines hold the same key (comments are ignored).
fn same_key(a: &str, b: &str) -> bool {
    match (PublicKey::from_openssh(a), PublicKey::from_openssh(b)) {
        (Ok(a), Ok(b)) => a.key_data() == b.key_data(),
        _ => a == b,
    }
}

/// Whether two vault records name the same host (hashed names are case-sensitive base64).
fn same_name(a: &KnownHost, b: &KnownHost) -> bool {
    if a.hashed || b.hashed { a.hashed == b.hashed && a.host_port == b.host_port } else { a.host_port.eq_ignore_ascii_case(&b.host_port) }
}

/// Whether the vault record applies to `host_port`.
pub fn names_host(record: &KnownHost, host_port: &str) -> bool {
    if record.hashed { hashed_name_matches(&record.host_port, host_port) } else { record.host_port.eq_ignore_ascii_case(host_port) }
}

/// Whether a record answers a search: plain names by case-insensitive substring, hashed names only when `query` is
/// exactly the host (`host`, `host:port` or `[host]:port`), found by hashing it under the record's salt.
pub fn matches_query(record: &KnownHost, query: &str) -> bool {
    let query = query.trim();
    if query.is_empty() {
        return true;
    }
    if !record.hashed {
        return record.host_port.to_ascii_lowercase().contains(&query.to_ascii_lowercase());
    }
    if hashed_name_matches(&record.host_port, query) {
        return true;
    }
    match query.rsplit_once(':') {
        Some((host, port)) if !host.contains([':', '[']) => {
            port.parse::<u16>().is_ok_and(|port| hashed_name_matches(&record.host_port, &host_port(host, port)))
        }
        _ => false,
    }
}

/// The known-host records in the vault with their item ids.
pub fn known_host_items(vault: &UnlockedVault) -> impl Iterator<Item = (&str, &KnownHost)> {
    vault.items().filter_map(|item| match &item.data {
        ItemData::KnownHost(k) => Some((item.id.as_str(), k)),
        _ => None,
    })
}

fn record_of(entry: &KnownHostEntry) -> KnownHost {
    KnownHost {
        host_port: host_port(&entry.host, entry.port),
        key_type: entry.algorithm.clone(),
        fingerprint: entry.fingerprint.clone(),
        public_key: entry.key_openssh.clone(),
        hashed: false,
        source: KnownHostSource::Tofu,
        algorithm: entry.algorithm.clone(),
        added_at: i64::try_from(entry.added_at).unwrap_or(0).saturating_mul(1000),
    }
}

fn entry_of(record: &KnownHost, host: &str, port: u16) -> KnownHostEntry {
    let algorithm = if record.algorithm.is_empty() { &record.key_type } else { &record.algorithm };
    KnownHostEntry {
        host: host.to_owned(),
        port,
        algorithm: algorithm.clone(),
        key_openssh: record.public_key.clone(),
        fingerprint: record.fingerprint.clone(),
        added_at: u64::try_from(record.added_at / 1000).unwrap_or(0),
    }
}

fn store_error(e: VaultError) -> io::Error {
    io::Error::other(e.to_string())
}

/// Host keys kept as `known_host` items in the open vault. Every call reads the live vault, so a key trusted, deleted,
/// replaced or pulled by sync applies to the very next check.
pub struct VaultHostKeyStore {
    vault: Rc<RefCell<Option<UnlockedVault>>>,
}

impl VaultHostKeyStore {
    pub fn new(vault: Rc<RefCell<Option<UnlockedVault>>>) -> VaultHostKeyStore {
        VaultHostKeyStore { vault }
    }
}

impl HostKeyStore for VaultHostKeyStore {
    fn entries_for(&self, host: &str, port: u16) -> Vec<KnownHostEntry> {
        let guard = self.vault.borrow();
        let Some(vault) = guard.as_ref() else { return Vec::new() };
        let name = host_port(host, port);
        known_host_items(vault).filter(|(_, k)| names_host(k, &name)).map(|(_, k)| entry_of(k, host, port)).collect()
    }

    fn trust(&mut self, entry: KnownHostEntry) -> io::Result<()> {
        let mut guard = self.vault.borrow_mut();
        let vault = guard.as_mut().ok_or_else(|| io::Error::other("the vault is locked"))?;
        let name = host_port(&entry.host, entry.port);
        if known_host_items(vault).any(|(_, k)| names_host(k, &name) && same_key(&k.public_key, &entry.key_openssh)) {
            return Ok(());
        }
        vault.put(Item::new(ItemData::KnownHost(record_of(&entry)))).map_err(store_error)
    }

    fn replace(&mut self, host: &str, port: u16, entry: KnownHostEntry) -> io::Result<()> {
        let mut guard = self.vault.borrow_mut();
        let vault = guard.as_mut().ok_or_else(|| io::Error::other("the vault is locked"))?;
        let name = host_port(host, port);
        let old: Vec<String> =
            known_host_items(vault).filter(|(_, k)| names_host(k, &name)).map(|(id, _)| id.to_owned()).collect();
        // The new key is stored first: a failure part-way leaves the host asking again rather than trusting nothing.
        vault.put(Item::new(ItemData::KnownHost(record_of(&entry)))).map_err(store_error)?;
        for id in old {
            vault.delete(&id).map_err(store_error)?;
        }
        Ok(())
    }
}

/// What an import did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImportReport {
    /// Records added to the vault.
    pub imported: usize,
    /// Of those, the ones whose host name OpenSSH hashed.
    pub hashed: usize,
    /// Records already in the vault (same host and key), left alone.
    pub duplicates: usize,
    /// Lines that gave nothing to import: markers, wildcards, malformed lines.
    pub skipped: usize,
}

/// Reads OpenSSH `known_hosts` text: the records it holds, and how many lines gave none. Hashed names are kept as
/// they are. `@cert-authority` / `@revoked` lines, wildcard or negated patterns and malformed lines are skipped.
pub fn import_known_hosts(text: &str, now_ms: i64) -> (Vec<KnownHost>, usize) {
    let mut records = Vec::new();
    let mut skipped = 0;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let parsed = parse_line(line, now_ms);
        if parsed.is_empty() {
            skipped += 1;
        } else {
            records.extend(parsed);
        }
    }
    (records, skipped)
}

fn parse_line(line: &str, now_ms: i64) -> Vec<KnownHost> {
    let mut fields = line.split_whitespace();
    let (Some(names), Some(algorithm), Some(blob)) = (fields.next(), fields.next(), fields.next()) else {
        return Vec::new();
    };
    if names.starts_with('@') {
        return Vec::new();
    }
    let Ok(key) = PublicKey::from_openssh(&format!("{algorithm} {blob}")) else { return Vec::new() };
    // The comment is not part of the key.
    let key = PublicKey::from(key.key_data().clone());
    let Ok(public_key) = key.to_openssh() else { return Vec::new() };
    let hashed = names.starts_with('|');
    let names: Vec<String> = if hashed {
        if is_hashed_name(names) { vec![names.to_owned()] } else { Vec::new() }
    } else {
        names.split(',').filter_map(plain_name).collect()
    };
    names
        .into_iter()
        .map(|host_port| KnownHost {
            host_port,
            key_type: key.algorithm().as_str().to_owned(),
            fingerprint: fingerprint(&key),
            public_key: public_key.clone(),
            hashed,
            source: KnownHostSource::Imported,
            algorithm: key.algorithm().as_str().to_owned(),
            added_at: now_ms,
        })
        .collect()
}

/// A concrete host pattern in `host` or `[host]:port` form, normalised; `None` for wildcards, negations and junk.
fn plain_name(pattern: &str) -> Option<String> {
    if pattern.is_empty() || pattern.contains(['*', '?', '!']) {
        return None;
    }
    if let Some(rest) = pattern.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        return (!host.is_empty()).then(|| host_port(&host.to_ascii_lowercase(), port));
    }
    Some(pattern.to_ascii_lowercase())
}

/// Adds the records of OpenSSH `known_hosts` text to the vault, leaving those already there (same host and key).
pub fn import_into(vault: &mut UnlockedVault, text: &str, now_ms: i64) -> Result<ImportReport, VaultError> {
    let (records, skipped) = import_known_hosts(text, now_ms);
    let mut report = ImportReport { skipped, ..ImportReport::default() };
    for record in records {
        if known_host_items(vault).any(|(_, k)| same_name(k, &record) && same_key(&k.public_key, &record.public_key)) {
            report.duplicates += 1;
            continue;
        }
        report.imported += 1;
        report.hashed += usize::from(record.hashed);
        vault.put(Item::new(ItemData::KnownHost(record)))?;
    }
    Ok(report)
}

/// Moves the entries of a legacy `known_hosts.json` into the vault as trusted-on-first-use records, then deletes the
/// file. The file is deleted only once every entry is stored; on any failure it stays and the next run retries
/// (entries already stored are not duplicated). Returns how many entries were added.
pub fn migrate_json(vault: &mut UnlockedVault, path: &Path) -> io::Result<usize> {
    migrate_with(path, |entry| {
        let record = record_of(entry);
        if known_host_items(vault).any(|(_, k)| same_name(k, &record) && same_key(&k.public_key, &record.public_key)) {
            return Ok(false);
        }
        vault.put(Item::new(ItemData::KnownHost(record))).map_err(store_error)?;
        Ok(true)
    })
}

/// Feeds every entry of the legacy file to `store` (which says whether it added one), then removes the file.
fn migrate_with(path: &Path, mut store: impl FnMut(&KnownHostEntry) -> io::Result<bool>) -> io::Result<usize> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let entries: Vec<KnownHostEntry> =
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut added = 0;
    for entry in &entries {
        added += usize::from(store(entry)?);
    }
    fs::remove_file(path)?;
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    fn key(seed: u8) -> PublicKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32])).public_key().clone()
    }

    /// A valid ECDSA P-256 public key, to stand in for a stored key of another algorithm.
    const ECDSA_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDTRmBgJsgKhAkXQd3v4JDWEmW9QVaKDE6PXKlTkOPs19ta9rM9bng+7Upc6NmK2Pqu+7DkRQBnEJe1RWcG4D6o=";

    #[test]
    fn known_host_with_matching_key_is_trusted() {
        let entries = vec![KnownHostEntry::new("srv", 22, &key(1))];
        assert_eq!(match_known_host(&entries, "srv", 22, &key(1)), HostKeyMatch::Trusted);
    }

    #[test]
    fn host_name_match_ignores_case() {
        let entries = vec![KnownHostEntry::new("Srv.Example", 22, &key(1))];
        assert_eq!(match_known_host(&entries, "srv.example", 22, &key(1)), HostKeyMatch::Trusted);
    }

    #[test]
    fn host_without_stored_keys_is_unknown() {
        let entries = vec![KnownHostEntry::new("other", 22, &key(1))];
        assert_eq!(match_known_host(&entries, "srv", 22, &key(1)), HostKeyMatch::Unknown);
    }

    #[test]
    fn different_key_of_same_algorithm_is_mismatch() {
        let entries = vec![KnownHostEntry::new("srv", 22, &key(1))];
        let HostKeyMatch::Mismatch(m) = match_known_host(&entries, "srv", 22, &key(2)) else {
            panic!("a changed key must be a mismatch");
        };
        assert_eq!(m.stored, vec![("ssh-ed25519".to_owned(), fingerprint(&key(1)))]);
        assert_eq!(m.new_fp, fingerprint(&key(2)));
    }

    #[test]
    fn key_of_different_algorithm_is_mismatch_not_unknown() {
        let ecdsa = PublicKey::from_openssh(ECDSA_KEY).expect("valid test key");
        let entries = vec![KnownHostEntry::new("srv", 22, &ecdsa)];
        let HostKeyMatch::Mismatch(m) = match_known_host(&entries, "srv", 22, &key(1)) else {
            panic!("a key of another algorithm must be a mismatch");
        };
        assert_eq!(m.stored[0].0, "ecdsa-sha2-nistp256");
    }

    #[test]
    fn port_is_part_of_host_identity() {
        let entries = vec![KnownHostEntry::new("srv", 22, &key(1))];
        assert_eq!(match_known_host(&entries, "srv", 2222, &key(1)), HostKeyMatch::Unknown);
    }

    #[test]
    fn corrupt_stored_key_never_trusts() {
        let mut entry = KnownHostEntry::new("srv", 22, &key(1));
        entry.key_openssh = "garbage".into();
        assert!(matches!(match_known_host(&[entry], "srv", 22, &key(1)), HostKeyMatch::Mismatch(_)));
    }

    use crate::store::Store;
    use crate::vault::{KdfParams, Vault};

    fn open_vault(dir: &tempfile::TempDir) -> Rc<RefCell<Option<UnlockedVault>>> {
        let store = Store::open(&dir.path().join("vault.db")).unwrap();
        let params = KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() };
        Rc::new(RefCell::new(Some(Vault::create(store, "pw", params).unwrap())))
    }

    fn count(cell: &Rc<RefCell<Option<UnlockedVault>>>) -> usize {
        known_host_items(cell.borrow().as_ref().unwrap()).count()
    }

    fn b64(bytes: &[u8]) -> String {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ABC[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// The `|1|salt|hash` name OpenSSH writes for `host_port`.
    fn hashed_name(host_port: &str, salt: &[u8; 20]) -> String {
        let mut mac = HmacSha1::new_from_slice(salt).unwrap();
        mac.update(host_port.as_bytes());
        format!("|1|{}|{}", b64(salt), b64(&mac.finalize().into_bytes()))
    }

    fn line(names: &str, key: &PublicKey) -> String {
        format!("{names} {}", key.to_openssh().unwrap())
    }

    /// A syntactically valid RSA public key (2048-bit modulus), standing in for an RSA host key.
    fn rsa_key() -> PublicKey {
        fn string(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend((bytes.len() as u32).to_be_bytes());
            out.extend(bytes);
        }
        let mut modulus = vec![0u8];
        modulus.extend([0xC3; 256]);
        let mut blob = Vec::new();
        string(&mut blob, b"ssh-rsa");
        string(&mut blob, &[1, 0, 1]);
        string(&mut blob, &modulus);
        PublicKey::from_openssh(&format!("ssh-rsa {}", b64(&blob))).expect("valid test key")
    }

    #[test]
    fn hashed_entry_matches_its_host_and_port_only() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let salt = [7u8; 20];
        let text = format!(
            "{}\n{}\n",
            line(&hashed_name("example.com", &salt), &key(1)),
            line(&hashed_name("[example.com]:2222", &salt), &key(2)),
        );
        let report = import_into(cell.borrow_mut().as_mut().unwrap(), &text, 1).unwrap();
        assert_eq!((report.imported, report.hashed), (2, 2));

        let store = VaultHostKeyStore::new(cell.clone());
        let on_22 = store.entries_for("example.com", 22);
        assert_eq!(match_known_host(&on_22, "example.com", 22, &key(1)), HostKeyMatch::Trusted);
        assert_eq!(on_22.len(), 1);
        let on_2222 = store.entries_for("example.com", 2222);
        assert_eq!(match_known_host(&on_2222, "example.com", 2222, &key(2)), HostKeyMatch::Trusted);
        assert_eq!(on_2222.len(), 1);
        assert!(store.entries_for("other.com", 22).is_empty());
        assert_eq!(store.entries_for("EXAMPLE.com", 22).len(), 1, "host names compare without case");
    }

    #[test]
    fn markers_and_wildcards_are_skipped_and_counted_and_tabs_import() {
        let k1 = key(1).to_openssh().unwrap();
        let text = format!(
            "@cert-authority *.example.com {k1}\n@revoked host.example {k1}\n*.wild.example {k1}\n!neg.example {k1}\nq?.example {k1}\n# note\n\ntab.example\t{k1}\n"
        );
        let (records, skipped) = import_known_hosts(&text, 5);
        assert_eq!(skipped, 5);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host_port, "tab.example");
        assert_eq!(records[0].source, KnownHostSource::Imported);
        assert_eq!(records[0].added_at, 5);
    }

    #[test]
    fn comma_lists_expand_and_bracketed_hosts_keep_their_port() {
        let k1 = key(1).to_openssh().unwrap();
        let (records, skipped) = import_known_hosts(&format!("a.example,[b.example]:2222,[c.example]:22,10.0.0.1 {k1} some comment\n"), 0);
        let names: Vec<_> = records.iter().map(|r| r.host_port.as_str()).collect();
        assert_eq!(names, ["a.example", "[b.example]:2222", "c.example", "10.0.0.1"]);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn malformed_lines_are_skipped_and_the_rest_still_imports() {
        let k1 = key(1).to_openssh().unwrap();
        let text = format!(
            "just-a-host\nbad.example ssh-ed25519 !!!notbase64!!!\nbad2.example ssh-ed25519 AAAA\n|1|zzz|yyy {k1}\ngood.example {k1}\n"
        );
        let (records, skipped) = import_known_hosts(&text, 0);
        assert_eq!(skipped, 4);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host_port, "good.example");
    }

    #[test]
    fn importing_the_same_text_twice_adds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let text = format!("{}\n{}\n", line("a.example", &key(1)), line(&hashed_name("b.example", &[3; 20]), &key(2)));
        let first = import_into(cell.borrow_mut().as_mut().unwrap(), &text, 1).unwrap();
        let second = import_into(cell.borrow_mut().as_mut().unwrap(), &text, 2).unwrap();
        assert_eq!((first.imported, first.duplicates), (2, 0));
        assert_eq!((second.imported, second.duplicates), (0, 2));
        assert_eq!(count(&cell), 2);
    }

    #[test]
    fn json_entries_become_vault_items_and_the_file_goes_away() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let path = dir.path().join("known_hosts.json");
        let legacy = vec![KnownHostEntry::new("srv", 22, &key(1)), KnownHostEntry::new("srv", 2222, &key(2))];
        fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let added = migrate_json(cell.borrow_mut().as_mut().unwrap(), &path).unwrap();
        assert_eq!(added, 2);
        assert!(!path.exists());

        // Still trusted after the move: no new prompt.
        let store = VaultHostKeyStore::new(cell.clone());
        assert_eq!(match_known_host(&store.entries_for("srv", 22), "srv", 22, &key(1)), HostKeyMatch::Trusted);
        assert_eq!(match_known_host(&store.entries_for("srv", 2222), "srv", 2222, &key(2)), HostKeyMatch::Trusted);
        let items: Vec<_> = known_host_items(cell.borrow().as_ref().unwrap()).map(|(_, k)| k.source).collect();
        assert_eq!(items, [KnownHostSource::Tofu, KnownHostSource::Tofu]);
    }

    #[test]
    fn a_failed_migration_keeps_the_file_and_a_retry_does_not_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let path = dir.path().join("known_hosts.json");
        let legacy = vec![KnownHostEntry::new("a", 22, &key(1)), KnownHostEntry::new("b", 22, &key(2))];
        fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let mut calls = 0;
        let failed = migrate_with(&path, |_| {
            calls += 1;
            if calls == 2 { Err(io::Error::other("disk full")) } else { Ok(true) }
        });
        assert!(failed.is_err());
        assert!(path.exists(), "the file stays when an entry could not be stored");

        // A first entry may already be stored; the retry completes without doubling it.
        let mut store = VaultHostKeyStore::new(cell.clone());
        store.trust(legacy[0].clone()).unwrap();
        migrate_json(cell.borrow_mut().as_mut().unwrap(), &path).unwrap();
        assert!(!path.exists());
        assert_eq!(count(&cell), 2);
    }

    #[test]
    fn unreadable_legacy_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let path = dir.path().join("known_hosts.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(migrate_json(cell.borrow_mut().as_mut().unwrap(), &path).is_err());
        assert!(path.exists());
        assert_eq!(migrate_json(cell.borrow_mut().as_mut().unwrap(), &dir.path().join("none.json")).unwrap(), 0);
    }

    #[test]
    fn deleting_a_known_host_makes_the_next_check_unknown_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let mut store = VaultHostKeyStore::new(cell.clone());
        store.trust(KnownHostEntry::new("srv", 22, &key(1))).unwrap();
        store.trust(KnownHostEntry::new("srv", 22, &key(1))).unwrap();
        assert_eq!(count(&cell), 1, "trusting the same key twice stores it once");
        assert_eq!(match_known_host(&store.entries_for("srv", 22), "srv", 22, &key(1)), HostKeyMatch::Trusted);
        assert!(store.entries_for("srv", 2222).is_empty());

        let id = known_host_items(cell.borrow().as_ref().unwrap()).next().unwrap().0.to_owned();
        cell.borrow_mut().as_mut().unwrap().delete(&id).unwrap();
        assert_eq!(match_known_host(&store.entries_for("srv", 22), "srv", 22, &key(1)), HostKeyMatch::Unknown);
    }

    #[test]
    fn replacing_a_key_drops_the_old_ones_of_that_host_only() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        let mut store = VaultHostKeyStore::new(cell.clone());
        store.trust(KnownHostEntry::new("srv", 22, &key(1))).unwrap();
        store.trust(KnownHostEntry::new("srv", 2222, &key(1))).unwrap();
        store.replace("srv", 22, KnownHostEntry::new("srv", 22, &key(2))).unwrap();

        assert_eq!(match_known_host(&store.entries_for("srv", 22), "srv", 22, &key(2)), HostKeyMatch::Trusted);
        assert!(matches!(match_known_host(&store.entries_for("srv", 22), "srv", 22, &key(1)), HostKeyMatch::Mismatch(_)));
        assert_eq!(match_known_host(&store.entries_for("srv", 2222), "srv", 2222, &key(1)), HostKeyMatch::Trusted);
    }

    #[test]
    fn imported_ed25519_entry_against_a_presented_rsa_key_is_a_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let cell = open_vault(&dir);
        import_into(cell.borrow_mut().as_mut().unwrap(), &line("srv.example", &key(1)), 1).unwrap();
        let store = VaultHostKeyStore::new(cell.clone());
        let HostKeyMatch::Mismatch(m) = match_known_host(&store.entries_for("srv.example", 22), "srv.example", 22, &rsa_key())
        else {
            panic!("a key of another algorithm must be a mismatch, not a first-use prompt");
        };
        assert_eq!(m.stored[0].0, "ssh-ed25519");
    }

    #[test]
    fn search_finds_hashed_entries_only_by_exact_host() {
        let salt = [9u8; 20];
        let k = key(1).to_openssh().unwrap();
        let text = format!("{} {k}
{} {k}
plain.example {k}
", hashed_name("example.com", &salt), hashed_name("[example.com]:2222", &salt));
        let (records, _) = import_known_hosts(&text, 0);
        let (on_22, on_2222, plain) = (&records[0], &records[1], &records[2]);
        assert!(matches_query(on_22, "example.com") && matches_query(on_22, "example.com:22"));
        assert!(!matches_query(on_22, "example"), "a part of the name never finds a hashed entry");
        assert!(matches_query(on_2222, "example.com:2222") && matches_query(on_2222, "[example.com]:2222"));
        assert!(!matches_query(on_2222, "example.com"));
        assert!(matches_query(plain, "PLAIN") && matches_query(plain, ""));
    }


    #[test]
    fn json_store_persists_trusted_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("known_hosts.json");
        let mut store = JsonHostKeyStore::open(&path).unwrap();
        assert!(store.entries_for("srv", 22).is_empty());
        store.trust(KnownHostEntry::new("srv", 22, &key(1))).unwrap();
        store.trust(KnownHostEntry::new("srv", 22, &key(1))).unwrap();

        let reopened = JsonHostKeyStore::open(&path).unwrap();
        let entries = reopened.entries_for("srv", 22);
        assert_eq!(entries.len(), 1, "trusting the same key twice stores it once");
        assert_eq!(match_known_host(&entries, "srv", 22, &key(1)), HostKeyMatch::Trusted);
        assert!(reopened.entries_for("srv", 2222).is_empty());
    }

    #[test]
    fn json_store_replace_drops_old_keys_of_that_host_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        let mut store = JsonHostKeyStore::open(&path).unwrap();
        store.trust(KnownHostEntry::new("srv", 22, &key(1))).unwrap();
        store.trust(KnownHostEntry::new("srv", 2222, &key(1))).unwrap();
        store.replace("srv", 22, KnownHostEntry::new("srv", 22, &key(2))).unwrap();

        let reopened = JsonHostKeyStore::open(&path).unwrap();
        assert_eq!(match_known_host(&reopened.entries_for("srv", 22), "srv", 22, &key(2)), HostKeyMatch::Trusted);
        assert!(matches!(
            match_known_host(&reopened.entries_for("srv", 22), "srv", 22, &key(1)),
            HostKeyMatch::Mismatch(_)
        ));
        assert_eq!(match_known_host(&reopened.entries_for("srv", 2222), "srv", 2222, &key(1)), HostKeyMatch::Trusted);
    }

    #[test]
    fn unreadable_store_is_an_error_not_an_empty_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(JsonHostKeyStore::open(&path).is_err());
    }

    #[test]
    fn a_locked_vault_refuses_to_trust() {
        let mut store = VaultHostKeyStore::new(Rc::new(RefCell::new(None)));
        assert!(store.trust(KnownHostEntry::new("srv", 22, &key(1))).is_err());
    }
}

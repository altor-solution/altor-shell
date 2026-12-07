//! Known host keys: trust-on-first-use records and host key matching.
//!
//! The decision (`match_known_host`) is pure. Stores are used only on the thread that answers host-key checks, so
//! nothing here needs to be `Send`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::{HashAlg, PublicKey};
use serde::{Deserialize, Serialize};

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

/// Host keys in a JSON file, rewritten atomically on every change.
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
}

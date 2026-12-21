//! What this device keeps for an account, in the OS keychain: its Secret Key and its session token. Entries are named
//! by account, not by vault, so a new device can be asked for them before it holds any vault.

use altor_shell_core::secret_key::SecretKey;
use altor_shell_core::sync;
use zeroize::Zeroizing;

/// Keychain service names; the account under each is [`account_label`].
const SECRET_KEY_SERVICE: &str = "altor-shell.secret-key";
const SESSION_SERVICE: &str = "altor-shell.session";
/// Most Secret Keys kept for one account: Windows Credential Manager holds 2,560 bytes an entry.
const MAX_SECRET_KEYS: usize = 8;

/// `<login>@<server origin>`: names an account on this device. The login is lower-cased, as servers store it; `None`
/// when `server` is not an address the app would connect to.
pub fn account_label(login: &str, server: &str) -> Option<String> {
    let origin = sync::validate_url(server.trim()).ok()?.origin().ascii_serialization();
    Some(format!("{}@{origin}", login.trim().to_lowercase()))
}

/// The login and server origin of an account label. The login may contain `@` itself; an origin never does.
pub fn split_account_label(label: &str) -> Option<(&str, &str)> {
    label.rsplit_once('@').filter(|(login, origin)| !login.is_empty() && !origin.is_empty())
}

/// Where an account's secrets are kept on this device, by account label. An implementation only stores text under a
/// service and an account; what the text means is the same for all of them. Errors never carry a secret.
pub trait DeviceSecrets: Send + Sync {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>, String>;
    /// Replaces what was there.
    fn write(&self, service: &str, account: &str, value: &str) -> Result<(), String>;
    /// Removing an entry that is not there succeeds.
    fn remove(&self, service: &str, account: &str) -> Result<(), String>;

    /// The Secret Keys kept for `account`, the latest first; one that no longer reads as a Secret Key counts as absent.
    fn secret_keys(&self, account: &str) -> Result<Vec<SecretKey>, String> {
        let stored = self.read(SECRET_KEY_SERVICE, account)?;
        Ok(stored.map(|text| text.lines().filter_map(|line| SecretKey::parse(line).ok()).collect()).unwrap_or_default())
    }

    /// Keeps `key` for `account` next to the ones kept before: until a change of the key is confirmed, the vault may
    /// still need the old one, and so may an old copy of the vault.
    fn add_secret_key(&self, account: &str, key: &SecretKey) -> Result<(), String> {
        let mut kept = self.secret_keys(account)?;
        kept.retain(|k| k.id() != key.id());
        kept.insert(0, key.clone());
        kept.truncate(MAX_SECRET_KEYS);
        // One entry with a key on each line: it is replaced as a whole, so no key is ever lost half way. Exact
        // capacity: a string that grows leaves its old buffer behind unwiped.
        let lines: Vec<Zeroizing<String>> = kept.iter().map(SecretKey::display).collect();
        let mut text = Zeroizing::new(String::with_capacity(lines.iter().map(|l| l.len() + 1).sum()));
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                text.push('\n');
            }
            text.push_str(line);
        }
        self.write(SECRET_KEY_SERVICE, account, &text)
    }

    /// Keeps `key` for `account` in place of every one kept before; the app itself never drops an earlier key.
    #[cfg(test)]
    fn set_secret_key(&self, account: &str, key: &SecretKey) -> Result<(), String> {
        self.write(SECRET_KEY_SERVICE, account, &key.display())
    }

    #[allow(dead_code, reason = "called once a device can forget its account in Settings")]
    fn delete_secret_key(&self, account: &str) -> Result<(), String> {
        self.remove(SECRET_KEY_SERVICE, account)
    }

    /// The session token `account` is signed in with on this device.
    fn session(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        self.read(SESSION_SERVICE, account)
    }

    fn set_session(&self, account: &str, token: &str) -> Result<(), String> {
        self.write(SESSION_SERVICE, account, token)
    }

    /// Signs `account` out on this device; its Secret Key stays, so signing in again needs only the password.
    fn delete_session(&self, account: &str) -> Result<(), String> {
        self.remove(SESSION_SERVICE, account)
    }
}

/// Windows Credential Manager, macOS Keychain, the Secret Service on Linux.
pub struct OsDeviceSecrets;

impl DeviceSecrets for OsDeviceSecrets {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        let entry = keyring::Entry::new(service, account).map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn write(&self, service: &str, account: &str, value: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(service, account).map_err(|e| e.to_string())?;
        entry.set_password(value).map_err(|e| e.to_string())
    }

    fn remove(&self, service: &str, account: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(service, account).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;

    thread_local! {
        /// What `vault_ui::device_secrets` hands out on a test's thread.
        pub(crate) static ON_THIS_THREAD: RefCell<Option<Arc<dyn DeviceSecrets>>> = const { RefCell::new(None) };
    }

    /// Keeps the entries in memory, so tests never reach the OS keychain.
    #[derive(Default)]
    pub(crate) struct MemDeviceSecrets(Mutex<HashMap<(String, String), String>>);

    impl DeviceSecrets for MemDeviceSecrets {
        fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>, String> {
            Ok(self.0.lock().unwrap().get(&(service.to_owned(), account.to_owned())).cloned().map(Zeroizing::new))
        }
        fn write(&self, service: &str, account: &str, value: &str) -> Result<(), String> {
            self.0.lock().unwrap().insert((service.to_owned(), account.to_owned()), value.to_owned());
            Ok(())
        }
        fn remove(&self, service: &str, account: &str) -> Result<(), String> {
            self.0.lock().unwrap().remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    fn label(login: &str, server: &str) -> String {
        account_label(login, server).unwrap()
    }

    fn ids(secrets: &dyn DeviceSecrets, account: &str) -> Vec<String> {
        secrets.secret_keys(account).unwrap().iter().map(|k| k.id().to_owned()).collect()
    }

    #[test]
    fn signing_out_ends_only_this_accounts_session_and_keeps_its_secret_key() {
        let secrets = MemDeviceSecrets::default();
        let (alice, bob) = (label("alice", "https://a.example"), label("bob", "https://a.example"));
        let (alice_key, bob_key) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
        for (account, key, token) in [(&alice, &alice_key, "token-alice"), (&bob, &bob_key, "token-bob")] {
            secrets.set_secret_key(account, key).unwrap();
            secrets.set_session(account, token).unwrap();
        }

        secrets.delete_session(&alice).unwrap();

        assert!(secrets.session(&alice).unwrap().is_none());
        assert_eq!(ids(&secrets, &alice), [alice_key.id()]);
        assert_eq!(secrets.session(&bob).unwrap().unwrap().as_str(), "token-bob");
        assert_eq!(ids(&secrets, &bob), [bob_key.id()]);
    }

    #[test]
    fn a_secret_key_is_offered_only_for_the_account_it_was_saved_for() {
        let secrets = MemDeviceSecrets::default();
        let key = SecretKey::generate().unwrap();
        secrets.set_secret_key(&label("alice", "https://a.example"), &key).unwrap();

        assert!(ids(&secrets, &label("alice", "https://b.example")).is_empty());
        assert!(ids(&secrets, &label("bob", "https://a.example")).is_empty());
        // The same account, however its login and address were typed.
        assert_eq!(ids(&secrets, &label(" Alice ", "https://A.example/")), [key.id()]);
    }

    #[test]
    fn a_new_secret_key_is_kept_next_to_the_earlier_one_until_the_account_is_forgotten() {
        let secrets = MemDeviceSecrets::default();
        let account = label("alice", "https://a.example");
        let (old, new) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
        for key in [&old, &new, &new] {
            secrets.add_secret_key(&account, key).unwrap();
        }
        assert_eq!(ids(&secrets, &account), [new.id(), old.id()]);
        secrets.delete_secret_key(&account).unwrap();
        assert!(ids(&secrets, &account).is_empty());
    }

    #[test]
    fn a_login_that_contains_an_at_sign_reads_back_whole() {
        let account = label("alice@corp.example", "https://a.example:8443");
        assert_eq!(split_account_label(&account), Some(("alice@corp.example", "https://a.example:8443")));
    }

    #[test]
    fn a_saved_secret_key_that_no_longer_reads_is_asked_for_again() {
        let secrets = MemDeviceSecrets::default();
        let account = label("alice", "https://a.example");
        secrets.write(SECRET_KEY_SERVICE, &account, "A1-not-a-key").unwrap();
        assert!(ids(&secrets, &account).is_empty());
    }
}

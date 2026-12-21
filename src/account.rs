//! Decisions about account vaults, kept apart from the screens and the keychain that act on them.

use altor_shell_core::secret_key::SecretKey;
use altor_shell_core::vault::KDF_WITH_SECRET_KEY;

/// The account server of Altor Cloud.
pub const ALTOR_CLOUD_URL: &str = "https://api-shell.altor.dev";
/// Longest login a server takes.
const LOGIN_MAX: usize = 254;
/// Why a login is refused before it is sent.
pub const LOGIN_RULE: &str = "A login can only use a–z, 0–9 and . _ @ + -, up to 254 characters.";

/// The Secret Key to unlock with: the stored one the vault row names, else the one the row queued by sync names (the
/// key was changed on another device). `None`: every stored key is stale, so the user is asked. Ids are compared as
/// text, so no key derivation runs for a key that cannot fit.
pub fn pick_secret_key<'a>(stored: &'a [SecretKey], row_sk_id: Option<&str>, pending_sk_id: Option<&str>) -> Option<&'a SecretKey> {
    [row_sk_id, pending_sk_id].into_iter().flatten().find_map(|id| stored.iter().find(|key| key.id() == id))
}

/// How the open vault syncs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    /// Through its account, with the session on this device.
    Account,
    /// Through the token server its settings name.
    Token,
    /// Belongs to an account this device has no session for.
    SignedOut,
    Off,
}

/// A vault that belongs to an account, or whose account setup has not finished (it holds the account's secret), never
/// syncs through a token server, whatever its settings name: that server would be handed the account's Secret Key.
pub fn engine_kind(row_kdf_version: u32, has_account_secret: bool, settings_sync_set: bool, has_session: bool) -> EngineKind {
    if row_kdf_version >= KDF_WITH_SECRET_KEY || has_account_secret {
        if has_session { EngineKind::Account } else { EngineKind::SignedOut }
    } else if settings_sync_set {
        EngineKind::Token
    } else {
        EngineKind::Off
    }
}

/// `server` is Altor Cloud, where a login is always an email.
pub fn is_altor_cloud(server: &str) -> bool {
    server.trim().trim_end_matches('/').eq_ignore_ascii_case(ALTOR_CLOUD_URL)
}

/// `login`, lower-cased, is one a self-hosted server can hold.
pub fn is_valid_login(login: &str) -> bool {
    (1..=LOGIN_MAX).contains(&login.len()) && login.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._@+-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_secret_key_is_never_offered() {
        let (stale, current, next) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
        let picked = |stored: &[SecretKey], row, pending| pick_secret_key(stored, row, pending).map(|k| k.id().to_owned());
        let (row, pending) = (Some(current.id()), Some(next.id()));

        assert_eq!(picked(&[stale.clone()], row, None), None);
        assert_eq!(picked(&[stale.clone()], row, pending), None);
        assert_eq!(picked(&[], row, pending), None);
        assert_eq!(picked(&[stale.clone(), current.clone()], row, None).as_deref(), row);
        // Changed on another device: only the new key is stored here, and only the queued row names it.
        assert_eq!(picked(&[stale.clone(), next.clone()], row, pending).as_deref(), pending);
        // Both fit: the vault as it is now decides.
        assert_eq!(picked(&[next.clone(), current.clone()], row, pending).as_deref(), row);
    }

    #[test]
    fn an_account_vault_never_syncs_through_a_token_server() {
        for (kdf_version, has_account_secret) in [(2, false), (2, true), (1, true)] {
            assert_eq!(engine_kind(kdf_version, has_account_secret, true, true), EngineKind::Account);
            assert_eq!(engine_kind(kdf_version, has_account_secret, true, false), EngineKind::SignedOut);
        }
    }

    #[test]
    fn a_plain_vault_syncs_through_the_token_server_it_names() {
        assert_eq!(engine_kind(1, false, true, false), EngineKind::Token);
        assert_eq!(engine_kind(1, false, false, false), EngineKind::Off);
    }
}

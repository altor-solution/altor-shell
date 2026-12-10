//! Private SSH keys: import, parse and use for authentication.
//!
//! Everything goes through the `russh::keys` re-exports, so the key crate version always matches the one the
//! connection code signs with. Private key text and passphrases travel in `Zeroizing` buffers and are never logged.

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::rand_core::{TryCryptoRng, TryRng, UnwrapErr};
use russh::keys::ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
use russh::keys::{Error as KeyError, decode_secret_key};
use zeroize::Zeroizing;

/// Largest key file the app reads; real keys are a few KiB.
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// What the vault and the Keychain page show about a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// "ED25519", "RSA 4096", ...
    pub kind: String,
    /// The OpenSSH `authorized_keys` line, without trailing newline.
    pub public: String,
    /// `SHA256:<base64>`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyParse {
    Ok(KeyInfo),
    /// The key is encrypted and no passphrase was given.
    NeedsPassphrase,
    /// The key is encrypted and the passphrase did not open it.
    WrongPassphrase,
    /// Not a key, or a format this build cannot read; the text says what to do.
    Unsupported(String),
}

/// What to generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenKind {
    Ed25519,
    Rsa4096,
}

pub struct Generated {
    /// OpenSSH PEM, encrypted when a passphrase was given.
    pub private: Zeroizing<String>,
    pub info: KeyInfo,
}

/// The operating system's random source as the key crate's RNG.
struct OsRandom;

impl TryRng for OsRandom {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst)
    }
}

impl TryCryptoRng for OsRandom {}

/// True when the text is, or claims to be, a private key; used to tell a pasted key from ordinary text.
pub fn looks_like_private_key(text: &str) -> bool {
    text.contains("PRIVATE KEY-----") || text.trim_start().starts_with("PuTTY-User-Key-File-")
}

/// The key is protected by a passphrase, judged from its text alone (no passphrase is tried).
pub fn needs_passphrase(text: &str) -> bool {
    if text_says_encrypted(text) {
        return true;
    }
    text.contains("BEGIN OPENSSH PRIVATE KEY") && PrivateKey::from_openssh(text).is_ok_and(|k| k.is_encrypted())
}

fn text_says_encrypted(text: &str) -> bool {
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return true;
    }
    text.trim_start().starts_with("PuTTY-User-Key-File-")
        && text.lines().any(|l| l.strip_prefix("Encryption:").is_some_and(|v| v.trim() != "none"))
}

/// Traditional PEM encryption other than AES-128-CBC (3DES, AES-256-CBC): the reader behind russh only does AES-128.
fn legacy_encrypted_pem(text: &str) -> bool {
    text.contains("Proc-Type: 4,ENCRYPTED")
        && !text.lines().any(|l| l.starts_with("DEK-Info: AES-128-CBC,"))
}

const LEGACY_HINT: &str =
    "This key uses old PEM encryption that Altor Shell cannot read. Convert it first with: ssh-keygen -p -o -f <key file>";

/// Reads a private key in OpenSSH, PKCS#1, PKCS#8 (plain or encrypted), SEC1 or PuTTY .ppk form.
pub fn parse_private_key(text: &str, passphrase: Option<&str>) -> KeyParse {
    let passphrase = passphrase.filter(|p| !p.is_empty());
    if legacy_encrypted_pem(text) {
        return KeyParse::Unsupported(LEGACY_HINT.to_owned());
    }
    match decode_secret_key(text, None) {
        Ok(key) => KeyParse::Ok(info_of(&key)),
        Err(e) => {
            if !matches!(e, KeyError::KeyIsEncrypted) && !text_says_encrypted(text) {
                return KeyParse::Unsupported(format!("This is not a private key Altor Shell can read ({e})."));
            }
            let Some(passphrase) = passphrase else { return KeyParse::NeedsPassphrase };
            match decode_secret_key(text, Some(passphrase)) {
                Ok(key) => KeyParse::Ok(info_of(&key)),
                Err(_) => KeyParse::WrongPassphrase,
            }
        }
    }
}

fn info_of(key: &PrivateKey) -> KeyInfo {
    KeyInfo {
        kind: key_type_label(key.public_key()),
        public: public_openssh(key),
        fingerprint: fingerprint(key.public_key()),
    }
}

/// `ssh-ed25519 AAAA… comment`, ready for `authorized_keys`.
pub fn public_openssh(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap_or_default()
}

/// `SHA256:<base64 without padding>`.
pub fn fingerprint(public: &PublicKey) -> String {
    public.fingerprint(HashAlg::Sha256).to_string()
}

/// Fingerprint of a stored `authorized_keys` line; `None` when the line is not a public key.
pub fn fingerprint_of_line(line: &str) -> Option<String> {
    PublicKey::from_openssh(line).ok().map(|p| fingerprint(&p))
}

/// Type of a stored `authorized_keys` line, as the list shows it.
pub fn kind_of_line(line: &str) -> Option<String> {
    PublicKey::from_openssh(line).ok().map(|p| key_type_label(&p))
}

fn key_type_label(public: &PublicKey) -> String {
    match public.algorithm() {
        Algorithm::Ed25519 => "ED25519".to_owned(),
        Algorithm::Rsa { .. } => match public.key_data().rsa() {
            Some(rsa) => format!("RSA {}", rsa.key_size()),
            None => "RSA".to_owned(),
        },
        other => other.as_str().to_uppercase(),
    }
}

/// Generates a key pair. RSA-4096 takes seconds to minutes: call from a worker thread. The comment goes into the
/// public line; a passphrase encrypts the private key (aes256-ctr, bcrypt-pbkdf).
pub fn generate_key(kind: GenKind, comment: &str, passphrase: Option<&str>) -> Result<Generated, String> {
    let algorithm = match kind {
        GenKind::Ed25519 => Algorithm::Ed25519,
        GenKind::Rsa4096 => Algorithm::Rsa { hash: None },
    };
    let mut key = PrivateKey::random(&mut UnwrapErr(OsRandom), algorithm).map_err(|e| format!("Could not generate the key: {e}"))?;
    key.set_comment(comment);
    let info = info_of(&key);
    let key = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => key.encrypt(&mut OsRandom, p).map_err(|e| format!("Could not encrypt the key: {e}"))?,
        None => key,
    };
    let private = key.to_openssh(LineEnding::LF).map_err(|e| format!("Could not write the key: {e}"))?;
    Ok(Generated { private, info })
}

/// The Ed25519 key pair of a fixed 32-byte `seed`, with `comment` in its public line: the same seed always gives the
/// same key, so made-up key material (a demo vault) reads the same on every launch. Anyone who knows the seed holds
/// the private key: never use it for a real one.
pub fn generate_ed25519_from_seed(seed: &[u8; 32], comment: &str) -> Result<Generated, String> {
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(seed));
    key.set_comment(comment);
    let info = info_of(&key);
    let private = key.to_openssh(LineEnding::LF).map_err(|e| format!("Could not write the key: {e}"))?;
    Ok(Generated { private, info })
}

#[cfg(test)]
mod tests {
    use russh::keys::ssh_key::private::{Ed25519Keypair, RsaKeypair};

    use super::*;

    const PASS: &str = "correct horse";

    fn ed25519(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    fn openssh(key: &PrivateKey) -> String {
        key.to_openssh(LineEnding::LF).unwrap().to_string()
    }

    fn encrypted(key: &PrivateKey) -> String {
        openssh(&key.encrypt(&mut OsRandom, PASS).unwrap())
    }

    fn info(parsed: KeyParse) -> KeyInfo {
        match parsed {
            KeyParse::Ok(info) => info,
            other => panic!("expected a parsed key, got {other:?}"),
        }
    }

    #[test]
    fn plain_openssh_key_is_read_with_its_public_line_and_sha256_fingerprint() {
        let key = ed25519(1);
        let got = info(parse_private_key(&openssh(&key), None));
        assert_eq!(got.kind, "ED25519");
        assert!(got.public.starts_with("ssh-ed25519 "));
        assert!(got.fingerprint.starts_with("SHA256:"));
        assert!(!got.fingerprint.ends_with('='));
        assert_eq!(got.fingerprint, key.public_key().fingerprint(HashAlg::Sha256).to_string());
    }

    #[test]
    fn pkcs8_pem_key_is_read() {
        let key = ed25519(2);
        let mut pem = Vec::new();
        russh::keys::encode_pkcs8_pem(&key, &mut pem).unwrap();
        let got = info(parse_private_key(std::str::from_utf8(&pem).unwrap(), None));
        assert_eq!(got.fingerprint, fingerprint(key.public_key()));
    }

    #[test]
    fn encrypted_openssh_key_without_passphrase_needs_one() {
        let text = encrypted(&ed25519(3));
        assert!(needs_passphrase(&text));
        assert_eq!(parse_private_key(&text, None), KeyParse::NeedsPassphrase);
        assert_eq!(parse_private_key(&text, Some("")), KeyParse::NeedsPassphrase);
    }

    #[test]
    fn wrong_passphrase_is_rejected_and_the_right_one_matches_the_fingerprint() {
        let key = ed25519(4);
        let text = encrypted(&key);
        assert_eq!(parse_private_key(&text, Some("wrong")), KeyParse::WrongPassphrase);
        let got = info(parse_private_key(&text, Some(PASS)));
        assert_eq!(got.fingerprint, fingerprint(key.public_key()));
    }

    #[test]
    fn encrypted_pkcs8_key_asks_for_and_checks_the_passphrase() {
        let key = ed25519(5);
        let mut pem = Vec::new();
        russh::keys::encode_pkcs8_pem_encrypted(&key, PASS.as_bytes(), 8, &mut pem).unwrap();
        let text = std::str::from_utf8(&pem).unwrap();
        assert_eq!(parse_private_key(text, None), KeyParse::NeedsPassphrase);
        assert_eq!(parse_private_key(text, Some("wrong")), KeyParse::WrongPassphrase);
        assert_eq!(info(parse_private_key(text, Some(PASS))).fingerprint, fingerprint(key.public_key()));
    }

    #[test]
    fn legacy_3des_pem_is_unsupported_with_a_conversion_hint() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        match parse_private_key(text, Some(PASS)) {
            KeyParse::Unsupported(msg) => assert!(msg.contains("ssh-keygen -p"), "{msg}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn text_that_is_not_a_key_is_unsupported_and_not_mistaken_for_a_key() {
        assert!(!looks_like_private_key("ls -la /var/log"));
        assert!(!looks_like_private_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI user@host"));
        assert!(matches!(parse_private_key("hello world", None), KeyParse::Unsupported(_)));
        assert!(looks_like_private_key(&openssh(&ed25519(6))));
    }

    #[test]
    fn generated_ed25519_key_reparses_to_the_same_public_key() {
        let made = generate_key(GenKind::Ed25519, "laptop", None).unwrap();
        assert!(made.private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(made.info.public.ends_with(" laptop"));
        let again = info(parse_private_key(&made.private, None));
        assert_eq!(again, made.info);
        assert_eq!(fingerprint_of_line(&made.info.public).as_deref(), Some(made.info.fingerprint.as_str()));
    }

    #[test]
    fn generated_key_with_passphrase_is_stored_encrypted() {
        let made = generate_key(GenKind::Ed25519, "ci", Some(PASS)).unwrap();
        assert_eq!(parse_private_key(&made.private, None), KeyParse::NeedsPassphrase);
        assert_eq!(parse_private_key(&made.private, Some("nope")), KeyParse::WrongPassphrase);
        assert_eq!(info(parse_private_key(&made.private, Some(PASS))), made.info);
    }

    #[test]
    fn a_seeded_key_is_the_same_on_every_call_and_differs_from_another_seed() {
        let made = generate_ed25519_from_seed(&[7; 32], "laptop-2026").unwrap();
        let again = generate_ed25519_from_seed(&[7; 32], "laptop-2026").unwrap();
        assert_eq!(made.info, again.info);
        assert_eq!(made.info.kind, "ED25519");
        assert!(made.info.public.ends_with(" laptop-2026"));
        assert_eq!(info(parse_private_key(&made.private, None)), made.info);
        assert_ne!(generate_ed25519_from_seed(&[8; 32], "laptop-2026").unwrap().info.fingerprint, made.info.fingerprint);
    }

    #[test]
    fn rsa_key_reports_its_size() {
        let key = PrivateKey::from(RsaKeypair::random(&mut UnwrapErr(OsRandom), 2048).unwrap());
        let got = info(parse_private_key(&openssh(&key), None));
        assert_eq!(got.kind, "RSA 2048");
        assert_eq!(kind_of_line(&got.public).as_deref(), Some("RSA 2048"));
    }
}

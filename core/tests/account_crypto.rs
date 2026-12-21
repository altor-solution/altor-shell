//! Account vault rules: the Secret Key text form, the two-secret key derivation, unlocking, credential changes,
//! and vaults made before accounts existed.

use std::time::{Duration, Instant};

use altor_shell_core::secret_key::{SecretKey, SecretKeyError};
use altor_shell_core::store::{RawRow, Store, VaultRow, db_path};
use altor_shell_core::vault::{
    ACCOUNT_SECRET_ID, AccountSecret, CredentialChange, Host, Item, ItemData, KdfParams, UnlockedVault, Vault,
    VaultError, auth_key, derive_kek_v2, open_vault_row_v2, verify_vault_row,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PW: &str = "correct horse battery staple";

struct Db {
    dir: TempDir,
}

impl Db {
    fn new() -> Db {
        Db { dir: TempDir::new().unwrap() }
    }

    fn store(&self) -> Store {
        Store::open(&db_path(self.dir.path())).unwrap()
    }

    fn row(&self) -> VaultRow {
        self.store().vault_row().unwrap().unwrap()
    }

    fn items(&self) -> Vec<RawRow> {
        self.store().rows().unwrap()
    }

    fn unlock(&self, password: &str, sk: &SecretKey) -> Result<UnlockedVault, VaultError> {
        Vault::unlock_with_secret_key(self.store(), password, sk)
    }

    /// Another device holding the same vault and items.
    fn second_device(&self) -> Db {
        let other = Db::new();
        other.store().put_vault_row(&self.row()).unwrap();
        for row in self.items() {
            other.store().put_row(&row).unwrap();
        }
        other
    }

    /// Sync delivers a credential change made on another device.
    fn receive(&self, change: &CredentialChange) {
        assert!(self.store().set_pending_vault(&change.row, self.row().updated_at).unwrap());
    }
}

/// The account vault row a build that can replace vault keys would leave: key version 2, opened by [`PW`] and
/// [`KNOWN_SK`].
const SECOND_KEY_ROW: &str = r#"{"vault_id":"d9346fbd-12d8-416f-bd96-8fce05ce3c69","salt":[123,131,0,162,176,224,25,155,94,206,170,105,200,62,37,231],"kdf_params":"{\"alg\":\"argon2id\",\"m\":64,\"t\":1,\"p\":1,\"v\":19,\"kdf_version\":2,\"sk_id\":\"7K3QZ9\",\"key_version\":2}","wrapped_key":[237,244,193,84,214,234,111,0,34,50,69,149,147,170,155,199,190,27,97,162,42,247,254,105,12,194,153,91,112,186,195,149,170,4,250,88,73,178,16,37,210,115,73,178,97,190,143,220,184,187,95,81,137,150,131,82,118,70,22,195,29,139,254,121,230,220,148,6,224,53,155,167],"key_check":[230,223,214,140,82,206,229,107,102,201,160,20,121,168,142,162,166,105,210,202,241,107,24,144,205,37,231,164,99,23,68,162,252,103,46,160,185,123,87,31,42,40,63,115,251,229,142,134,34,72,103,156,63,1,161,123,172],"updated_at":1797817407870,"mac":[74,251,4,211,78,14,224,192,178,82,63,59,17,60,0,226,93,175,9,85,37,203,175,138,72,233,159,254,166,233,53,59,133,141,48,73,217,139,52,43],"dirty":false}"#;
const KNOWN_SK: &str = "A1-7K3QZ9-1044H-26915-4RKJG-A9A5C-P2TBHF-8";

/// Cheap Argon2id params so tests stay fast.
fn cheap() -> KdfParams {
    KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
}

fn new_sk() -> SecretKey {
    SecretKey::generate().unwrap()
}

/// A password-only vault with two hosts in it.
fn local_vault(db: &Db, password: &str) -> UnlockedVault {
    let mut v = Vault::create(db.store(), password, cheap()).unwrap();
    for label in ["web", "db"] {
        v.put(Item::new(ItemData::Host(Host { label: label.into(), ..Host::default() }))).unwrap();
    }
    v
}

/// An account vault with two hosts in it.
fn account_vault(db: &Db, password: &str, sk: &SecretKey) -> UnlockedVault {
    let mut v = local_vault(db, password);
    let change = v.prepare_credentials(password, None, password, sk, cheap()).unwrap();
    v.commit_credentials(&change).unwrap();
    v
}

const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn typed(sk: &SecretKey) -> Vec<char> {
    sk.display().chars().filter(|c| *c != '-').collect()
}

fn parse(chars: &[char]) -> Result<SecretKey, SecretKeyError> {
    SecretKey::parse(&chars.iter().collect::<String>())
}

/// A valid Secret Key that differs from `sk` only in the character at `at` (and the check character).
fn sibling(sk: &SecretKey, at: usize) -> SecretKey {
    let original = typed(sk);
    for c in ALPHABET.chars().filter(|c| *c != original[at]) {
        for check in ALPHABET.chars() {
            let mut chars = original.clone();
            chars[at] = c;
            *chars.last_mut().unwrap() = check;
            if let Ok(found) = parse(&chars) {
                return found;
            }
        }
    }
    unreachable!("some other character is always possible");
}

const FIRST_ID_CHAR: usize = 2;
const LAST_VALUE_CHAR: usize = 33;

// ---------------------------------------------------------------------------------------------
// Secret Key text

#[test]
fn a_secret_key_reads_back_however_it_was_typed() {
    for _ in 0..10_000 {
        let sk = new_sk();
        let shown = sk.display();
        let groups: Vec<usize> = shown.split('-').map(str::len).collect();
        assert_eq!(groups, [2, 6, 5, 5, 5, 5, 6, 1]);
        // The sign-in field keeps letters and digits only.
        let kept: String = shown.chars().filter(char::is_ascii_alphanumeric).collect();
        assert_eq!(kept.len(), 35);
        for text in [shown.as_str(), &kept] {
            let read = SecretKey::parse(text).unwrap();
            assert_eq!(read.id(), sk.id());
            assert_eq!(*read.display(), *shown);
        }
    }

    let look_alikes = [
        "a1-7k3qz9-1044h-26915-4rkjg-a9a5c-p2tbhf-8",
        "  A1 7K3QZ9 1044H 26915 4RKJG A9A5C P2TBHF 8 \n",
        "AI-7K3QZ9-lO44H-269I5-4RKJG-A9A5C-P2TBHF-8",
    ];
    for text in look_alikes {
        assert_eq!(*SecretKey::parse(text).unwrap().display(), KNOWN_SK, "{text}");
    }
}

#[test]
fn a_mistyped_secret_key_is_never_taken_for_another_one() {
    for _ in 0..20 {
        let right = typed(&new_sk());
        for at in 0..right.len() {
            for c in ALPHABET.chars().filter(|c| *c != right[at]) {
                let mut wrong = right.clone();
                wrong[at] = c;
                let err = parse(&wrong).unwrap_err();
                assert!(at < FIRST_ID_CHAR || err == SecretKeyError::Checksum, "{err:?} at {at}");
            }
        }
        for at in 0..right.len() - 1 {
            let mut wrong = right.clone();
            wrong.swap(at, at + 1);
            if wrong != right {
                let err = parse(&wrong).unwrap_err();
                assert!(at < FIRST_ID_CHAR || err == SecretKeyError::Checksum, "{err:?} at {at}");
            }
        }
    }
    let key = typed(&new_sk());
    assert_eq!(parse(&key[..34]).unwrap_err(), SecretKeyError::Format);
    let mut newer = key.clone();
    newer[1] = '2';
    assert_eq!(parse(&newer).unwrap_err(), SecretKeyError::UnsupportedVersion);
}

#[test]
fn a_secret_key_holding_more_than_128_bits_is_refused() {
    let mut chars = typed(&new_sk());
    // The value's first character has room for three bits; larger ones overflow, whatever the check character.
    let mut well_checked = 0;
    for c in ALPHABET.chars().skip(8) {
        chars[8] = c;
        for check in ALPHABET.chars() {
            chars[34] = check;
            if parse(&chars).unwrap_err() == SecretKeyError::Format {
                well_checked += 1;
            }
        }
    }
    assert!(well_checked > 0);
}

#[test]
fn printing_a_secret_key_for_debugging_does_not_reveal_it() {
    let sk = new_sk();
    let secret = account_secret(&sk);
    let value: String = typed(&sk)[8..].iter().collect();
    for text in [format!("{sk:?}"), format!("{secret:?}")] {
        let text = text.replace('-', "");
        assert!(!text.contains(&value) && !text.contains(&value[..5]), "{text}");
    }
}

// ---------------------------------------------------------------------------------------------
// Vaults without an account

/// A password-only vault row written by the last build that knew no accounts, and its vault key.
const LOCAL_ROW: &str = r#"{"vault_id":"f6ad4c11-e779-4a01-a14a-f0c0512d12ba","salt":[83,185,161,12,254,87,41,97,244,139,60,139,1,83,136,19],"kdf_params":"{\"alg\":\"argon2id\",\"m\":64,\"t\":1,\"p\":1,\"v\":19}","wrapped_key":[118,76,204,1,117,234,12,173,149,130,164,123,10,31,170,130,231,169,114,49,105,155,169,190,102,177,216,52,135,51,180,191,229,251,198,174,202,123,10,91,181,106,155,158,44,142,255,243,49,197,250,24,173,72,77,187,57,176,195,57,32,229,245,191,90,9,0,173,164,34,27,5],"key_check":[94,215,189,137,47,233,151,179,47,137,39,41,36,70,52,116,40,142,58,88,167,187,226,54,60,134,143,140,177,54,254,27,83,150,95,214,44,60,241,54,255,129,68,20,145,95,96,230,91,4,30,46,111,26,50,102,195],"updated_at":1797815464519,"mac":[129,202,224,151,147,134,34,59,87,249,152,170,69,88,176,137,173,175,167,51,200,187,70,246,35,38,64,179,180,92,35,193,217,150,168,37,21,130,229,171],"dirty":true}"#;
const LOCAL_KEY: [u8; 32] = [
    106, 54, 119, 53, 142, 249, 188, 241, 145, 98, 103, 204, 182, 158, 119, 228, 253, 112, 139, 72, 204, 175, 67, 234,
    108, 165, 41, 222, 204, 246, 113, 63,
];

#[test]
fn a_local_vault_made_before_accounts_still_opens_and_stays_in_its_old_format() {
    let db = Db::new();
    let row: VaultRow = serde_json::from_str(LOCAL_ROW).unwrap();
    db.store().put_vault_row(&row).unwrap();
    verify_vault_row(&LOCAL_KEY, &row).unwrap();

    let mut v = Vault::unlock(db.store(), PW).unwrap();
    assert_eq!(*v.export_key(), LOCAL_KEY);
    v.change_password(PW, "new password").unwrap();

    let saved = db.row();
    assert_eq!(saved.kdf_params, row.kdf_params);
    verify_vault_row(&LOCAL_KEY, &saved).unwrap();
    Vault::unlock(db.store(), "new password").unwrap();
}

// ---------------------------------------------------------------------------------------------
// Unlocking an account vault

#[test]
fn an_account_vault_opens_only_with_both_its_password_and_its_secret_key() {
    let (db, sk) = (Db::new(), new_sk());
    account_vault(&db, PW, &sk);
    let before = (db.row(), db.items());

    assert_eq!(db.unlock(PW, &sk).unwrap().items().count(), 2);
    let same_id = sibling(&sk, LAST_VALUE_CHAR);
    assert_eq!(same_id.id(), sk.id());
    for err in [db.unlock(PW, &same_id).unwrap_err(), db.unlock("not the password", &sk).unwrap_err()] {
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
    }
    assert_eq!((db.row(), db.items()), before);
}

#[test]
fn a_secret_key_of_another_account_is_refused_at_once() {
    let (db, sk) = (Db::new(), new_sk());
    account_vault(&db, PW, &sk);
    let mut row = db.row();
    let mut params: KdfParams = serde_json::from_str(&row.kdf_params).unwrap();
    // The dearest hash accepted: it would take seconds.
    (params.m, params.t) = (1_048_576, 10);
    row.kdf_params = serde_json::to_string(&params).unwrap();
    db.store().put_vault_row(&row).unwrap();

    let started = Instant::now();
    let err = db.unlock(PW, &new_sk()).unwrap_err();
    assert!(matches!(err, VaultError::WrongSecretKey), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
}

#[test]
fn the_password_alone_asks_for_the_secret_key() {
    let db = Db::new();
    account_vault(&db, PW, &new_sk());
    let before = (db.row(), db.items());
    let err = Vault::unlock(db.store(), PW).unwrap_err();
    assert!(matches!(err, VaultError::SecretKeyRequired), "{err:?}");
    assert_eq!((db.row(), db.items()), before);
}

#[test]
fn an_account_password_does_not_depend_on_how_the_keyboard_composes_accents() {
    let composed = "m\u{1ead}t kh\u{1ea9}u";
    let decomposed = "ma\u{323}\u{302}t kha\u{302}\u{309}u ";
    let (db, sk) = (Db::new(), new_sk());
    account_vault(&db, composed, &sk);
    db.unlock(composed, &sk).unwrap();
    db.unlock(decomposed, &sk).unwrap();

    // Without an account the password stays exactly what was typed.
    let local = Db::new();
    local_vault(&local, composed);
    let err = Vault::unlock(local.store(), &format!("{composed} ")).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
}

#[test]
fn a_vault_cannot_be_created_half_way_into_an_account() {
    let db = Db::new();
    let params = KdfParams { kdf_version: 2, sk_id: Some(new_sk().id().to_owned()), ..cheap() };
    assert!(Vault::create(db.store(), PW, params).is_err());
    assert!(db.store().vault_row().unwrap().is_none());
}

#[test]
fn malformed_account_parameters_are_refused() {
    let salt = [0u8; 16];
    let json = |extra: &str| format!(r#"{{"alg":"argon2id","m":64,"t":1,"p":1,"v":19{extra}}}"#);
    KdfParams::parse_checked(&json(r#","kdf_version":2,"sk_id":"7K3QZ9","key_version":1"#), &salt).unwrap();
    for extra in [
        r#","kdf_version":2"#,
        r#","kdf_version":2,"sk_id":"7K3QZ""#,
        r#","kdf_version":2,"sk_id":"7K3QZU""#,
        r#","kdf_version":2,"sk_id":"7k3qz9""#,
        r#","kdf_version":3,"sk_id":"7K3QZ9""#,
        r#","sk_id":"7K3QZ9""#,
    ] {
        let err = KdfParams::parse_checked(&json(extra), &salt).unwrap_err();
        assert!(matches!(err, VaultError::BadKdfParams), "{extra}: {err:?}");
    }
}

#[test]
fn a_server_cannot_ask_for_a_cheaper_password_hash() {
    KdfParams::default().check_floor().unwrap();
    let d = KdfParams::default;
    for weak in [KdfParams { m: 65_535, ..d() }, KdfParams { t: 2, ..d() }, KdfParams { p: 3, ..d() }] {
        assert!(matches!(weak.check_floor(), Err(VaultError::BadKdfParams)), "{weak:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Changing credentials

#[test]
fn changing_the_password_keeps_the_secret_key_and_every_item() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = account_vault(&db, PW, &sk);
    let items = db.items();
    let change = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).unwrap();
    v.commit_credentials(&change).unwrap();

    assert_eq!(db.unlock("new password", &sk).unwrap().items().count(), 2);
    let err = db.unlock(PW, &sk).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
    assert_eq!(db.items(), items);
}

#[test]
fn changing_the_secret_key_retires_the_old_one_and_keeps_every_item() {
    let (db, old, new) = (Db::new(), new_sk(), new_sk());
    let mut v = account_vault(&db, PW, &old);
    let items = db.items();
    let change = v.prepare_credentials(PW, Some(&old), PW, &new, cheap()).unwrap();
    v.commit_credentials(&change).unwrap();

    assert_eq!(db.unlock(PW, &new).unwrap().items().count(), 2);
    let err = db.unlock(PW, &old).unwrap_err();
    assert!(matches!(err, VaultError::WrongSecretKey), "{err:?}");
    assert_eq!(db.items(), items);
}

#[test]
fn joining_an_account_keeps_the_vault_key_and_every_item() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = local_vault(&db, PW);
    let (remembered, items) = (v.export_key(), db.items());
    let change = v.prepare_credentials(PW, None, PW, &sk, cheap()).unwrap();
    assert!(change.old_auth_key.is_none());
    v.commit_credentials(&change).unwrap();

    assert!(matches!(Vault::unlock(db.store(), PW), Err(VaultError::SecretKeyRequired)));
    db.unlock(PW, &sk).unwrap();
    assert_eq!(Vault::unlock_with_key(db.store(), &remembered).unwrap().items().count(), 2);
    assert_eq!(db.items(), items);
}

#[test]
fn a_change_with_wrong_old_credentials_or_another_hash_cost_is_refused() {
    let (db, sk) = (Db::new(), new_sk());
    let v = account_vault(&db, PW, &sk);
    let before = db.row();
    let refused = |old_pw: &str, old_sk: Option<&SecretKey>, params: KdfParams| {
        v.prepare_credentials(old_pw, old_sk, "new password", &sk, params).err().expect("refused")
    };
    assert!(matches!(refused("wrong", Some(&sk), cheap()), VaultError::WrongPassword));
    assert!(matches!(refused(PW, Some(&new_sk()), cheap()), VaultError::WrongSecretKey));
    assert!(matches!(refused(PW, None, cheap()), VaultError::SecretKeyRequired));
    // Other devices would drop a row that costs more than theirs.
    assert!(matches!(refused(PW, Some(&sk), KdfParams { t: 2, ..cheap() }), VaultError::BadKdfParams));
    assert_eq!(db.row(), before);
}

#[test]
fn a_change_overtaken_by_another_one_does_not_overwrite_it() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = account_vault(&db, PW, &sk);
    let late = v.prepare_credentials(PW, Some(&sk), "late password", &sk, cheap()).unwrap();
    let from_elsewhere = v.prepare_credentials(PW, Some(&sk), "newer password", &sk, cheap()).unwrap();
    db.receive(&from_elsewhere);
    db.unlock("newer password", &sk).unwrap();

    let err = v.commit_credentials(&late).unwrap_err();
    assert!(matches!(err, VaultError::Stale), "{err:?}");
    assert_eq!(db.row(), from_elsewhere.row);
}

#[test]
fn a_change_that_is_already_in_place_commits_again() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = account_vault(&db, PW, &sk);
    let change = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).unwrap();
    v.commit_credentials(&change).unwrap();
    v.commit_credentials(&change).unwrap();
    assert_eq!(db.row(), change.row);

    // Sync brought the change back and an unlock adopted it before the commit.
    let next = v.prepare_credentials("new password", Some(&sk), "next password", &sk, cheap()).unwrap();
    db.receive(&next);
    db.unlock("next password", &sk).unwrap();
    v.commit_credentials(&next).unwrap();
    assert_eq!(db.row(), next.row);
}

#[test]
fn a_committed_change_leaves_no_way_back_to_the_retired_credentials() {
    let (db, old, new) = (Db::new(), new_sk(), new_sk());
    let mut v = account_vault(&db, PW, &old);
    let earlier = v.prepare_credentials(PW, Some(&old), "earlier password", &old, cheap()).unwrap();
    v.set_clock(|| 4_000_000_000_000);
    let change = v.prepare_credentials(PW, Some(&old), "new password", &new, cheap()).unwrap();
    for queued in [&earlier, &change] {
        let device = db.second_device();
        device.receive(queued);
        let mut open = device.unlock(PW, &old).unwrap();
        open.commit_credentials(&change).unwrap();
        assert!(device.store().pending_vault().unwrap().is_none());
        assert!(matches!(device.unlock("earlier password", &old), Err(VaultError::WrongSecretKey)));
        device.unlock("new password", &new).unwrap();
    }
}

#[test]
fn a_newer_change_from_another_device_survives_a_commit() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = account_vault(&db, PW, &sk);
    let change = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).unwrap();
    v.set_clock(|| 4_000_000_000_000);
    let newer = v.prepare_credentials(PW, Some(&sk), "newer password", &sk, cheap()).unwrap();
    db.receive(&newer);

    v.commit_credentials(&change).unwrap();
    assert_eq!(db.row(), change.row);
    db.unlock("newer password", &sk).unwrap();
    assert_eq!(db.row(), newer.row);
}

#[test]
fn a_blank_new_password_is_refused() {
    let (db, sk) = (Db::new(), new_sk());
    let v = local_vault(&db, PW);
    for blank in ["", "   ", "\u{a0}\t"] {
        let err = v.prepare_credentials(PW, None, blank, &sk, cheap()).err().expect("refused");
        assert!(matches!(err, VaultError::EmptyPassword), "{err:?}");
    }
}

#[test]
fn an_open_vault_does_not_rewrap_the_row_of_another_vault() {
    let (db, other, sk) = (Db::new(), Db::new(), new_sk());
    let v = account_vault(&db, PW, &sk);
    account_vault(&other, PW, &sk);
    db.store().put_vault_row(&other.row()).unwrap();
    let err = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).err().expect("refused");
    assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
}

#[test]
fn a_credential_change_keeps_the_version_of_the_vault_key() {
    let (db, sk) = (Db::new(), SecretKey::parse(KNOWN_SK).unwrap());
    db.store().put_vault_row(&serde_json::from_str(SECOND_KEY_ROW).unwrap()).unwrap();
    let mut v = db.unlock(PW, &sk).unwrap();
    let change = v.prepare_credentials(PW, Some(&sk), "new password", &new_sk(), cheap()).unwrap();
    v.commit_credentials(&change).unwrap();
    let params: KdfParams = serde_json::from_str(&db.row().kdf_params).unwrap();
    assert_eq!(params.key_version, 2);
}

#[test]
fn a_prepared_change_is_stored_exactly_as_the_server_received_it() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = account_vault(&db, PW, &sk);
    let before = db.row();
    let change = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).unwrap();
    assert_eq!(db.row(), before);
    verify_vault_row(&v.export_key(), &change.row).unwrap();
    assert!(change.row.updated_at > before.updated_at);

    v.commit_credentials(&change).unwrap();
    assert_eq!(db.row(), change.row);
    assert!(!db.row().dirty);
    db.unlock("new password", &sk).unwrap();
}

#[test]
fn the_password_of_an_account_vault_cannot_be_changed_behind_the_server() {
    let (db, sk) = (Db::new(), new_sk());
    let mut v = account_vault(&db, PW, &sk);
    let before = db.row();
    let err = v.change_password(PW, "new password").unwrap_err();
    assert!(matches!(err, VaultError::AccountVault), "{err:?}");
    assert_eq!(db.row(), before);
}

#[test]
fn the_sign_in_key_depends_on_the_secret_key_and_is_the_same_everywhere() {
    // Computed with another implementation of Argon2id, HKDF-SHA256 and the Secret Key text.
    let sk = SecretKey::parse(KNOWN_SK).unwrap();
    let salt: [u8; 16] = std::array::from_fn(|i| i as u8);
    let params = KdfParams { kdf_version: 2, sk_id: Some("7K3QZ9".into()), ..cheap() };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let kek = derive_kek_v2("mật khẩu", &salt, &params, &sk).unwrap();
    assert_eq!(hex(kek.as_slice()), "b668aa5ea535bdb743d075a89da7fe5c5810a4780b6451c3cf4d35783a216688");
    // A ligature and a circled digit count as the plain characters they stand for.
    let compatible = derive_kek_v2("\u{fb01}\u{2460}", &salt, &params, &sk).unwrap();
    assert_eq!(hex(compatible.as_slice()), "f8f31b96bd45619c7229802c9789e92c679c0447f892346a650919c5b26552ac");
    let sign_in = auth_key(&kek);
    assert_eq!(hex(sign_in.as_bytes()), "453c39f1e0a3e09891b523a81846596fbc4c3319bbb7318aeca369cb5b27933e");

    let other = sibling(&sk, LAST_VALUE_CHAR);
    let other_kek = derive_kek_v2("mật khẩu", &salt, &params, &other).unwrap();
    assert_ne!(auth_key(&other_kek).as_bytes(), sign_in.as_bytes());

    // A change proves the old credentials with the key the previous change registered.
    let db = Db::new();
    let mut v = local_vault(&db, PW);
    let first = v.prepare_credentials(PW, None, PW, &sk, cheap()).unwrap();
    v.commit_credentials(&first).unwrap();
    let second = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).unwrap();
    assert_eq!(second.old_auth_key.unwrap().as_bytes(), first.new_auth_key.as_bytes());
    assert_ne!(second.new_auth_key.as_bytes(), first.new_auth_key.as_bytes());
}

// ---------------------------------------------------------------------------------------------
// Changes made on another device

#[test]
fn a_password_changed_on_another_device_is_adopted_at_unlock() {
    let (a, sk) = (Db::new(), new_sk());
    let v = account_vault(&a, PW, &sk);
    let b = a.second_device();
    let change = v.prepare_credentials(PW, Some(&sk), "new password", &sk, cheap()).unwrap();
    b.receive(&change);

    assert_eq!(b.unlock("new password", &sk).unwrap().items().count(), 2);
    assert_eq!(b.row(), change.row);
    assert!(b.store().pending_vault().unwrap().is_none());
}

#[test]
fn a_secret_key_changed_on_another_device_waits_until_it_is_entered() {
    let (a, old, new) = (Db::new(), new_sk(), new_sk());
    let v = account_vault(&a, PW, &old);
    let b = a.second_device();
    let change = v.prepare_credentials(PW, Some(&old), "new password", &new, cheap()).unwrap();
    b.receive(&change);

    b.unlock(PW, &old).unwrap();
    assert!(matches!(b.unlock("new password", &old), Err(VaultError::WrongPassword)));
    assert!(matches!(b.unlock("mistyped", &new), Err(VaultError::WrongPassword)));
    assert!(matches!(b.unlock("new password", &new_sk()), Err(VaultError::WrongSecretKey)));
    assert_eq!(b.store().pending_vault().unwrap(), Some(change.row.clone()));

    assert_eq!(b.unlock("new password", &new).unwrap().items().count(), 2);
    assert_eq!(b.row(), change.row);
}

#[test]
fn a_device_still_without_the_account_keeps_the_change_until_the_secret_key_is_entered() {
    let (a, sk) = (Db::new(), new_sk());
    let v = local_vault(&a, PW);
    let b = a.second_device();
    let change = v.prepare_credentials(PW, None, "new password", &sk, cheap()).unwrap();
    b.receive(&change);

    assert!(matches!(Vault::unlock(b.store(), "new password"), Err(VaultError::WrongPassword)));
    assert_eq!(b.store().pending_vault().unwrap(), Some(change.row.clone()));
    b.unlock("new password", &sk).unwrap();
    assert_eq!(b.row(), change.row);
}

#[test]
fn a_server_cannot_alter_what_an_account_vault_says_about_its_keys() {
    let (db, sk) = (Db::new(), new_sk());
    let key = account_vault(&db, PW, &sk).export_key();
    let row = db.row();
    verify_vault_row(&key, &row).unwrap();
    open_vault_row_v2(&row, PW, &sk).unwrap();

    let altered = |edit: &dyn Fn(&mut KdfParams)| {
        let mut params: KdfParams = serde_json::from_str(&row.kdf_params).unwrap();
        edit(&mut params);
        VaultRow { kdf_params: serde_json::to_string(&params).unwrap(), ..row.clone() }
    };
    // Same secret under another id, so that only the altered id stands in the way.
    let renamed = sibling(&sk, FIRST_ID_CHAR);
    let other_id = altered(&|p| p.sk_id = Some(renamed.id().to_owned()));
    let other_key_version = altered(&|p| p.key_version = 2);
    let password_only = altered(&|p| (p.kdf_version, p.sk_id) = (1, None));
    for (row, sk) in [(&other_id, &renamed), (&other_key_version, &sk), (&password_only, &sk)] {
        assert!(matches!(verify_vault_row(&key, row), Err(VaultError::CorruptVaultRow)), "{}", row.kdf_params);
        assert!(matches!(open_vault_row_v2(row, PW, sk), Err(VaultError::CorruptVaultRow)), "{}", row.kdf_params);
    }

    // Only the version flipped, the Secret Key id left in place: no such parameters exist.
    let half = VaultRow { kdf_params: row.kdf_params.replace(r#""kdf_version":2"#, r#""kdf_version":1"#), ..row.clone() };
    assert_ne!(half.kdf_params, row.kdf_params);
    assert!(verify_vault_row(&key, &half).is_err());

    for bad in [&password_only, &half] {
        db.store().put_vault_row(bad).unwrap();
        let before = (db.row(), db.items());
        assert!(db.unlock(PW, &sk).is_err());
        assert!(Vault::unlock(db.store(), PW).is_err());
        assert!(Vault::unlock_with_key(db.store(), &key).is_err());
        assert_eq!((db.row(), db.items()), before);
    }
}

// ---------------------------------------------------------------------------------------------
// The account item

fn account_secret(sk: &SecretKey) -> AccountSecret {
    AccountSecret {
        server_url: "https://sync.example.net".into(),
        login: "lan".into(),
        secret_key: sk.display(),
        sk_id: sk.id().to_owned(),
        pending_secret_key: Some(new_sk().display()),
        kit_saved: true,
    }
}

#[test]
fn the_account_item_reads_back_with_its_secret_keys() {
    let (db, sk) = (Db::new(), new_sk());
    let secret = account_secret(&sk);
    let item = Item { id: ACCOUNT_SECRET_ID.into(), data: ItemData::AccountSecret(secret.clone()) };
    account_vault(&db, PW, &sk).put(item.clone()).unwrap();
    assert_eq!(db.unlock(PW, &sk).unwrap().get(ACCOUNT_SECRET_ID).unwrap(), Some(&item));

    let mut json = serde_json::to_value(&secret).unwrap();
    let fields = json.as_object_mut().unwrap();
    fields.remove("pending_secret_key").unwrap();
    fields.remove("kit_saved").unwrap();
    let read: AccountSecret = serde_json::from_value(json).unwrap();
    assert_eq!(read, AccountSecret { pending_secret_key: None::<Zeroizing<String>>, kit_saved: false, ..secret });
}

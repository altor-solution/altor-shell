//! The Secret Key: 128 random bits that, next to the password, are needed to open an account vault. The server never
//! sees it. Written down as `A1-IIIIII-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX-C`: a format version, a public id, the value and
//! a check character, all in Crockford's base 32 so that look-alike letters read back correctly.

use std::fmt;

use zeroize::Zeroizing;

use crate::vault::VaultError;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PREFIX: &[u8; 2] = b"A1";
const ID_LEN: usize = 6;
/// 26 characters hold 130 bits; the top two are always zero.
const VALUE_LEN: usize = 26;
const DATA_LEN: usize = ID_LEN + VALUE_LEN;
const TEXT_LEN: usize = PREFIX.len() + DATA_LEN + 1;
/// Characters per printed group, the check character last.
const GROUPS: [usize; 8] = [2, 6, 5, 5, 5, 5, 6, 1];

/// Why a typed Secret Key was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKeyError {
    /// Not the shape of a Secret Key: wrong length, or a character none contains.
    Format,
    /// The right shape, but mistyped.
    Checksum,
    /// Made by a newer client.
    UnsupportedVersion,
}

impl fmt::Display for SecretKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SecretKeyError::Format => "this is not a Secret Key",
            SecretKeyError::Checksum => "the Secret Key contains a typing mistake",
            SecretKeyError::UnsupportedVersion => "the Secret Key was made by a newer version",
        })
    }
}

impl std::error::Error for SecretKeyError {}

/// Built only by [`SecretKey::generate`] and [`SecretKey::parse`], so the id is always well formed.
#[derive(Clone)]
pub struct SecretKey {
    id: String,
    bytes: Zeroizing<[u8; 16]>,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey").field("id", &self.id).finish_non_exhaustive()
    }
}

impl SecretKey {
    pub fn generate() -> Result<SecretKey, VaultError> {
        loop {
            let mut id = [0u8; ID_LEN];
            let mut bytes = Zeroizing::new([0u8; 16]);
            getrandom::fill(&mut id).map_err(VaultError::Random)?;
            getrandom::fill(bytes.as_mut_slice()).map_err(VaultError::Random)?;
            let id = id.iter().map(|b| char::from(ALPHABET[usize::from(b & 31)])).collect();
            let key = SecretKey { id, bytes };
            // The five highest check values are written as symbols (and `U`), which the sign-in field cannot take.
            if usize::from(check_value(key.digits().as_slice())) < ALPHABET.len() {
                return Ok(key);
            }
        }
    }

    /// Public name of this key; tells apart the keys an account has had.
    pub fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// The form printed for the user, and the one [`SecretKey::parse`] reads.
    pub fn display(&self) -> Zeroizing<String> {
        let digits = self.digits();
        let check = check_value(digits.as_slice());
        let mut chars = PREFIX
            .iter()
            .copied()
            .chain(digits.iter().chain([&check]).map(|&d| ALPHABET[usize::from(d)]))
            .map(char::from);
        // Exact capacity: a string that grows leaves its old buffer behind unwiped.
        let mut out = Zeroizing::new(String::with_capacity(TEXT_LEN + GROUPS.len() - 1));
        for (i, len) in GROUPS.into_iter().enumerate() {
            if i > 0 {
                out.push('-');
            }
            for c in chars.by_ref().take(len) {
                out.push(c);
            }
        }
        out
    }

    /// Reads a key as typed: case, spaces and dashes do not matter, and `O`, `I` and `L` count as the digits they
    /// look like.
    pub fn parse(text: &str) -> Result<SecretKey, SecretKeyError> {
        let mut chars = Zeroizing::new([0u8; TEXT_LEN]);
        let mut len = 0;
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            *chars.get_mut(len).ok_or(SecretKeyError::Format)? = u8::try_from(c).map_err(|_| SecretKeyError::Format)?;
            len += 1;
        }
        if len != TEXT_LEN || chars[0] != PREFIX[0] {
            return Err(SecretKeyError::Format);
        }
        if chars[1] != PREFIX[1] {
            return Err(if chars[1].is_ascii_digit() {
                SecretKeyError::UnsupportedVersion
            } else {
                SecretKeyError::Format
            });
        }
        let mut digits = Zeroizing::new([0u8; DATA_LEN + 1]);
        for (digit, c) in digits.iter_mut().zip(&chars[PREFIX.len()..]) {
            *digit = digit_value(*c).ok_or(SecretKeyError::Format)?;
        }
        let (data, check) = digits.split_at(DATA_LEN);
        if check_value(data) != check[0] {
            return Err(SecretKeyError::Checksum);
        }
        let value = &data[ID_LEN..];
        if value[0] > 7 {
            // More than 128 bits.
            return Err(SecretKeyError::Format);
        }
        let mut bytes = Zeroizing::new([0u8; 16]);
        for &digit in value {
            shift_in(&mut bytes, digit);
        }
        let id = chars[PREFIX.len()..PREFIX.len() + ID_LEN].iter().copied().map(char::from).collect();
        Ok(SecretKey { id, bytes })
    }

    /// The id and the value as base-32 digits, most significant first.
    fn digits(&self) -> Zeroizing<[u8; DATA_LEN]> {
        let mut digits = Zeroizing::new([0u8; DATA_LEN]);
        for (digit, c) in digits.iter_mut().zip(self.id.bytes()) {
            *digit = digit_value(c).expect("the id is well formed");
        }
        for (i, digit) in digits[ID_LEN..].iter_mut().enumerate() {
            // Offset of this digit's lowest bit from the end of the value; a digit may straddle two bytes.
            let shift = 5 * (VALUE_LEN - 1 - i);
            let byte = 15 - shift / 8;
            let above = if byte == 0 { 0 } else { self.bytes[byte - 1] };
            *digit = (u16::from_be_bytes([above, self.bytes[byte]]) >> (shift % 8)) as u8 & 31;
        }
        digits
    }
}

/// Whether `id` could be the id of a Secret Key.
pub(crate) fn is_valid_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|c| digit_value(c).is_some())
}

fn digit_value(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|a| *a == c).map(|i| i as u8)
}

/// The digits as one number, modulo 37: a prime above the base, so every single wrong character and every swap of two
/// neighbours changes it.
fn check_value(digits: &[u8]) -> u8 {
    digits.iter().fold(0u16, |rem, d| (rem * 32 + u16::from(*d)) % 37) as u8
}

/// `value = value * 32 + digit`, big endian.
fn shift_in(value: &mut [u8; 16], digit: u8) {
    let mut carry = u16::from(digit);
    for byte in value.iter_mut().rev() {
        let v = (u16::from(*byte) << 5) | carry;
        *byte = v as u8;
        carry = v >> 8;
    }
}

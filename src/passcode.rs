//! PBKDF2-HMAC-SHA256 passcode storage shared with the ES-DE frontend.
//!
//! Storage format (locked by the epic and verified byte-for-byte by the C++
//! side):
//!
//! ```text
//! pbkdf2_sha256$100000$<base64_salt>$<base64_dk>
//! ```
//!
//! PBKDF2-HMAC-SHA256, 100 000 iterations, a 16-byte CSPRNG salt and a 32-byte
//! derived key. Verification is a constant-time comparison. The primitives use
//! maintained pure-Rust crates with default features disabled and only the
//! required features enabled: `sha2` and `pbkdf2` (MIT/Apache-2.0) for
//! PBKDF2-HMAC-SHA256, `base64` with only `alloc` (MIT/Apache-2.0) for the
//! canonical standard encoding, and `subtle` (BSD-3-Clause) for constant-time
//! equality. The same algorithm and golden vectors are implemented in
//! `deps/es-de`, so a crate update must never silently change the format.
//!
//! `tests/data/passcode-vectors.json` is the shared fixture. It is generated
//! from Python's `hashlib.pbkdf2_hmac`, which is an independent implementation
//! of the same standard, so a test that passes proves interoperability, not
//! merely self-consistency.

use crate::error::Refusal;
use crate::sys;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::io::Read;
use subtle::ConstantTimeEq;

pub const ALGORITHM: &str = "pbkdf2_sha256";
pub const ITERATIONS: u32 = 100_000;
pub const SALT_LEN: usize = 16;
pub const DK_LEN: usize = 32;
pub const MIN_DIGITS: usize = 6;
pub const MAX_DIGITS: usize = 64;

/// The default Guest passcode: the Konami code encoded through the ten-button
/// mapping (u u d d l r l r b a -> 1 1 2 2 3 4 3 4 6 5).
pub const DEFAULT_GUEST_PASSCODE: &str = "1122343465";

/// The factory salt used only for the built-in Guest passcode. Every user
/// passcode gets a fresh CSPRNG salt; this one is fixed so the factory seed is
/// deterministic and can be shared as a golden vector with the frontend.
pub const FACTORY_SALT: [u8; SALT_LEN] = *b"nitropie-guest!!";

// ----------------------------------------------------------------- base64

pub fn encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(text)
        .map_err(|err| format!("base64: {err}"))
}

// ------------------------------------------------------------------ pbkdf2

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    assert!(iterations >= 1, "PBKDF2 needs at least one iteration");
    assert!(dk_len >= 1, "PBKDF2 needs a positive key length");
    let mut out = vec![0u8; dk_len];
    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out);
    out
}

// ------------------------------------------------------------------ format

/// A parsed stored passcode hash. Only the locked parameter set is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub salt: Vec<u8>,
    pub derived_key: Vec<u8>,
}

pub fn is_valid_digits(passcode: &str) -> bool {
    (MIN_DIGITS..=MAX_DIGITS).contains(&passcode.len())
        && passcode.bytes().all(|byte| byte.is_ascii_digit())
}

fn random_salt() -> Result<[u8; SALT_LEN], Refusal> {
    let mut salt = [0u8; SALT_LEN];
    let mut source = std::fs::File::open("/dev/urandom")
        .map_err(|err| Refusal(format!("cannot open /dev/urandom: {err}")))?;
    source
        .read_exact(&mut salt)
        .map_err(|err| Refusal(format!("cannot read /dev/urandom: {err}")))?;
    Ok(salt)
}

pub fn hash_with_salt(passcode: &str, salt: &[u8]) -> Result<String, Refusal> {
    if !is_valid_digits(passcode) {
        return Err(Refusal("passcode must be 6..=64 ASCII digits".to_string()));
    }
    if salt.len() != SALT_LEN {
        return Err(Refusal(format!("passcode salt must be {SALT_LEN} bytes")));
    }
    let mut derived = pbkdf2_sha256(passcode.as_bytes(), salt, ITERATIONS, DK_LEN);
    let stored = format!(
        "{ALGORITHM}${ITERATIONS}${}${}",
        encode(salt),
        encode(&derived)
    );
    sys::zeroize_volatile(&mut derived);
    Ok(stored)
}

pub fn hash(passcode: &str) -> Result<String, Refusal> {
    let salt = random_salt()?;
    hash_with_salt(passcode, &salt)
}

/// The deterministic factory Guest hash. The fixed salt is the whole point: the
/// seeded value must be reproducible for the shared golden vector.
pub fn factory_guest_hash() -> String {
    hash_with_salt(DEFAULT_GUEST_PASSCODE, &FACTORY_SALT)
        .expect("the factory Guest passcode and salt are valid by construction")
}

pub fn parse(stored: &str) -> Result<Stored, String> {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 {
        return Err("passcode hash must have four $-separated fields".to_string());
    }
    if parts[0] != ALGORITHM {
        return Err(format!("unsupported passcode algorithm {:?}", parts[0]));
    }
    let iterations: u32 = parts[1]
        .parse()
        .map_err(|_| "passcode iteration count is not a number".to_string())?;
    if iterations != ITERATIONS {
        return Err(format!(
            "unsupported passcode iteration count {iterations}; expected {ITERATIONS}"
        ));
    }
    let salt = decode(parts[2]).map_err(|err| format!("passcode salt: {err}"))?;
    if salt.len() != SALT_LEN {
        return Err(format!(
            "passcode salt must be {SALT_LEN} bytes, got {}",
            salt.len()
        ));
    }
    let derived_key = decode(parts[3]).map_err(|err| format!("passcode key: {err}"))?;
    if derived_key.len() != DK_LEN {
        return Err(format!(
            "passcode key must be {DK_LEN} bytes, got {}",
            derived_key.len()
        ));
    }
    Ok(Stored { salt, derived_key })
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

pub fn verify(stored: &str, passcode: &str) -> bool {
    if !is_valid_digits(passcode) {
        return false;
    }
    let Ok(parsed) = parse(stored) else {
        return false;
    };
    let mut candidate = pbkdf2_sha256(
        passcode.as_bytes(),
        &parsed.salt,
        ITERATIONS,
        parsed.derived_key.len(),
    );
    let matches = candidate.as_slice().ct_eq(parsed.derived_key.as_slice());
    sys::zeroize_volatile(&mut candidate);
    bool::from(matches)
}

#[cfg(test)]
mod tests;

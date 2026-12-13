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
//! derived key. Verification is a constant-time comparison. The implementation
//! is dependency-free on purpose: the same algorithm and the same golden
//! vectors are implemented in `deps/es-de`, and a crate update must never
//! silently change the format.
//!
//! `tests/data/passcode-vectors.json` is the shared fixture. It is generated
//! from Python's `hashlib.pbkdf2_hmac`, which is an independent implementation
//! of the same standard, so a test that passes proves interoperability, not
//! merely self-consistency.
#![allow(dead_code)] // the login and kiosk gates consume verify in the lifecycle slice

use crate::error::Refusal;
use std::io::Read;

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

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ----------------------------------------------------------------- base64

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(BASE64_ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("base64 length is not a multiple of four".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    if padding > 2 {
        return Err("base64 has more than two padding characters".to_string());
    }
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let mut values = [0u32; 4];
        for (slot, byte) in chunk.iter().enumerate() {
            values[slot] = match *byte {
                b'A'..=b'Z' => (byte - b'A') as u32,
                b'a'..=b'z' => (byte - b'a') as u32 + 26,
                b'0'..=b'9' => (byte - b'0') as u32 + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if last && slot >= 4 - padding => 0,
                _ => {
                    return Err(format!(
                        "base64 has an invalid character {:?}",
                        *byte as char
                    ))
                }
            };
        }
        let triple = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        out.push((triple >> 16) as u8);
        if !(last && padding >= 2) {
            out.push((triple >> 8) as u8);
        }
        if !(last && padding >= 1) {
            out.push(triple as u8);
        }
    }
    Ok(out)
}

// ----------------------------------------------------------------- sha-256

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for (index, word) in block.chunks(4).enumerate() {
            w[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(SHA256_K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// -------------------------------------------------------------------- hmac

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(64 + 32);
    for byte in block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

// ------------------------------------------------------------------ pbkdf2

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    assert!(iterations >= 1, "PBKDF2 needs at least one iteration");
    assert!(dk_len >= 1, "PBKDF2 needs a positive key length");
    let mut out = Vec::with_capacity(dk_len);
    let mut block_index: u32 = 1;
    while out.len() < dk_len {
        let mut block = Vec::with_capacity(salt.len() + 4);
        block.extend_from_slice(salt);
        block.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &block);
        let mut accumulator = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for (slot, byte) in accumulator.iter_mut().zip(u.iter()) {
                *slot ^= byte;
            }
        }
        let take = (dk_len - out.len()).min(accumulator.len());
        out.extend_from_slice(&accumulator[..take]);
        block_index += 1;
    }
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
    let derived = pbkdf2_sha256(passcode.as_bytes(), salt, ITERATIONS, DK_LEN);
    Ok(format!(
        "{ALGORITHM}${ITERATIONS}${}${}",
        encode(salt),
        encode(&derived)
    ))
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

/// Constant-time byte comparison. The black box keeps the compiler from
/// turning the accumulator into an early-exit comparison.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference: u8 = 0;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    std::hint::black_box(difference) == 0
}

pub fn verify(stored: &str, passcode: &str) -> bool {
    if !is_valid_digits(passcode) {
        return false;
    }
    let Ok(parsed) = parse(stored) else {
        return false;
    };
    let candidate = pbkdf2_sha256(
        passcode.as_bytes(),
        &parsed.salt,
        ITERATIONS,
        parsed.derived_key.len(),
    );
    constant_time_eq(&candidate, &parsed.derived_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn sha256_matches_the_standard_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56 bytes forces the padding to spill into a second block.
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        // RFC 4231 test cases 1 and 2.
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn base64_roundtrips_and_rejects_bad_input() {
        for data in [
            b"".to_vec(),
            b"f".to_vec(),
            b"fo".to_vec(),
            b"foo".to_vec(),
            (0u8..=255).collect::<Vec<u8>>(),
        ] {
            assert_eq!(decode(&encode(&data)).expect("roundtrip"), data);
        }
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"f"), "Zg==");
        for bad in ["Z", "Zg=", "Zg===", "Z!==", "Zm9v$"] {
            assert!(decode(bad).is_err(), "{bad} must be rejected");
        }
    }

    /// The shared fixture: every vector is generated by Python's independent
    /// `hashlib.pbkdf2_hmac`, so passing proves interoperability.
    #[test]
    fn golden_vectors_match_an_independent_implementation() {
        let raw: Value = serde_json::from_str(include_str!("../tests/data/passcode-vectors.json"))
            .expect("the passcode vector fixture is valid JSON");
        let vectors = raw["vectors"].as_array().expect("vectors array");
        assert!(vectors.len() >= 5, "the shared fixture must stay broad");
        let mut saw_guest = false;
        for vector in vectors {
            let name = vector["name"].as_str().expect("name");
            let passcode = vector["passcode"].as_str().expect("passcode");
            let salt = decode(vector["saltB64"].as_str().expect("saltB64")).expect("salt");
            let iterations = vector["iterations"].as_u64().expect("iterations") as u32;
            let expected = decode(vector["derivedKeyB64"].as_str().expect("dk")).expect("dk");
            let got = pbkdf2_sha256(passcode.as_bytes(), &salt, iterations, expected.len());
            assert_eq!(hex(&got), hex(&expected), "{name}");
            if name == "guest-konami" {
                saw_guest = true;
                assert_eq!(
                    vector["stored"].as_str().expect("stored"),
                    factory_guest_hash()
                );
            }
        }
        assert!(saw_guest, "the Guest Konami vector is mandatory");
    }

    #[test]
    fn hash_and_verify_roundtrip_uses_the_locked_format() {
        let stored = hash("123456").expect("hash");
        let parts: Vec<&str> = stored.split('$').collect();
        assert_eq!(parts[0], "pbkdf2_sha256");
        assert_eq!(parts[1], "100000");
        assert_eq!(parts.len(), 4);
        assert_eq!(decode(parts[2]).expect("salt").len(), SALT_LEN);
        assert_eq!(decode(parts[3]).expect("dk").len(), DK_LEN);
        assert!(verify(&stored, "123456"));
        assert!(!verify(&stored, "123457"));
        assert!(!verify(&stored, "12345"));
        assert!(!verify(&stored, "12345a"));
        assert!(!verify(&stored, ""));
    }

    #[test]
    fn two_hashes_of_one_passcode_differ_by_the_salt() {
        let first = hash("000000").expect("hash");
        let second = hash("000000").expect("hash");
        assert_ne!(first, second, "each passcode must get a fresh salt");
        assert!(verify(&first, "000000") && verify(&second, "000000"));
    }

    #[test]
    fn parse_rejects_offsets_from_the_locked_parameter_set() {
        let salt = encode(&FACTORY_SALT);
        let key = encode(&[7u8; DK_LEN]);
        for bad in [
            format!("pbkdf2_sha1$100000${salt}${key}"),
            format!("pbkdf2_sha256$1000${salt}${key}"),
            format!("pbkdf2_sha256$100000${}${key}", encode(&[1u8; 8])),
            format!("pbkdf2_sha256$100000${salt}${}", encode(&[1u8; 8])),
            format!("pbkdf2_sha256$100000${salt}"),
            format!("pbkdf2_sha256$${salt}${key}"),
        ] {
            assert!(parse(&bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn the_factory_guest_hash_is_stable() {
        let stored = factory_guest_hash();
        assert!(verify(&stored, DEFAULT_GUEST_PASSCODE));
        assert!(!verify(&stored, "1122343466"));
        assert_eq!(stored, factory_guest_hash());
    }
}

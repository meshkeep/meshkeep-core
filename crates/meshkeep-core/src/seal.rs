//! Sealed files: organiser plan files (`MKPL`) and stored records (`MKSK`).
//!
//! Layouts are in the web console spec, "Plan files" and "Secrets". Plan file:
//! `MKPL`, format 1, iterations (u32 LE), 16-byte salt, 12-byte nonce, then
//! ChaCha20-Poly1305 ciphertext and tag; the associated data is the first 9
//! bytes. The key is PBKDF2-HMAC-SHA256 of the NFC-normalised UTF-8
//! passphrase. Stored record: `MKSK`, format 1, 12-byte nonce, ciphertext and
//! tag; the associated data is the first 5 bytes.
//!
//! `seal` draws the salt first, then the nonce, from the injected RNG.

use alloc::string::String;
use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::CryptoRngCore;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

/// Iterations used when writing a plan file.
pub const SEAL_ITERATIONS: u32 = 600_000;

const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 10_000_000;
const MIN_PASSPHRASE: usize = 8;
const MAX_PASSPHRASE: usize = 128;

const PLAN_MAGIC: &[u8; 4] = b"MKPL";
const KEY_MAGIC: &[u8; 4] = b"MKSK";
const FORMAT: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Bytes before the salt in a plan file: also its associated data.
const PLAN_AAD: usize = 9;
const PLAN_HEADER: usize = PLAN_AAD + SALT_LEN + NONCE_LEN;
const KEY_AAD: usize = 5;
const KEY_HEADER: usize = KEY_AAD + NONCE_LEN;

/// Why sealing or opening failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The passphrase is not 8 to 128 bytes after NFC normalisation.
    BadPassphraseLength,
    /// Iterations outside 100000 to 10000000.
    BadIterations,
    /// The magic or format byte is not one this core reads.
    NotASealedFile,
    /// Wrong passphrase or key, or a damaged file. Not told apart.
    Failed,
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadPassphraseLength => "Passphrase must be 8 to 128 bytes.",
            Self::BadIterations => "Iteration count out of range.",
            Self::NotASealedFile => "Not a Meshkeep sealed file.",
            Self::Failed => "Wrong passphrase or damaged file.",
        })
    }
}

fn check_iterations(iterations: u32) -> Result<(), SealError> {
    if (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        Ok(())
    } else {
        Err(SealError::BadIterations)
    }
}

/// PBKDF2-HMAC-SHA256 of the NFC form of the passphrase, 32 bytes.
fn derive(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], SealError> {
    // Reserve the worst case up front so growing never leaves a stray copy.
    let mut norm = String::with_capacity(3 * passphrase.len());
    norm.extend(passphrase.nfc());
    if !(MIN_PASSPHRASE..=MAX_PASSPHRASE).contains(&norm.len()) {
        norm.zeroize();
        return Err(SealError::BadPassphraseLength);
    }
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(norm.as_bytes(), salt, iterations, &mut key);
    norm.zeroize();
    Ok(key)
}

fn encrypt(key: &[u8; 32], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encryption of an in-memory buffer cannot fail")
}

fn decrypt(key: &[u8; 32], nonce: &[u8], aad: &[u8], body: &[u8]) -> Result<Vec<u8>, SealError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad })
        .map_err(|_| SealError::Failed)
}

/// Seals `plaintext` as a plan file. Salt, then nonce, are drawn from `rng`.
pub fn seal(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, SealError> {
    check_iterations(iterations)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    let mut key = derive(passphrase, &salt, iterations)?;
    let mut out = Vec::with_capacity(PLAN_HEADER + plaintext.len() + TAG_LEN);
    out.extend_from_slice(PLAN_MAGIC);
    out.push(FORMAT);
    out.extend_from_slice(&iterations.to_le_bytes());
    let body = encrypt(&key, &nonce, &out, plaintext);
    key.zeroize();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a plan file.
pub fn open(file: &[u8], passphrase: &str) -> Result<Vec<u8>, SealError> {
    if file.len() < PLAN_HEADER + TAG_LEN || &file[..4] != PLAN_MAGIC || file[4] != FORMAT {
        return Err(SealError::NotASealedFile);
    }
    let iterations = u32::from_le_bytes([file[5], file[6], file[7], file[8]]);
    check_iterations(iterations)?;
    let salt = &file[PLAN_AAD..PLAN_AAD + SALT_LEN];
    let nonce = &file[PLAN_AAD + SALT_LEN..PLAN_HEADER];
    let mut key = derive(passphrase, salt, iterations)?;
    let r = decrypt(&key, nonce, &file[..PLAN_AAD], &file[PLAN_HEADER..]);
    key.zeroize();
    r
}

/// Seals `plaintext` under a data key as a stored record. The nonce is drawn from `rng`.
pub fn seal_with_key(plaintext: &[u8], key: &[u8; 32], rng: &mut impl CryptoRngCore) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let mut out = Vec::with_capacity(KEY_HEADER + plaintext.len() + TAG_LEN);
    out.extend_from_slice(KEY_MAGIC);
    out.push(FORMAT);
    let body = encrypt(key, &nonce, &out, plaintext);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out
}

/// Opens a stored record.
pub fn open_with_key(sealed: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, SealError> {
    if sealed.len() < KEY_HEADER + TAG_LEN || &sealed[..4] != KEY_MAGIC || sealed[4] != FORMAT {
        return Err(SealError::NotASealedFile);
    }
    decrypt(
        key,
        &sealed[KEY_AAD..KEY_HEADER],
        &sealed[..KEY_AAD],
        &sealed[KEY_HEADER..],
    )
}

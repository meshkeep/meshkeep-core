#![cfg(feature = "seal")]

use meshkeep_core::seal::{SEAL_ITERATIONS, SealError, open, open_with_key, seal, seal_with_key};
use rand_core::{CryptoRng, Error, RngCore};

/// Hands out a fixed byte sequence, repeating it.
struct Bytes {
    data: Vec<u8>,
    at: usize,
}

impl Bytes {
    fn new(data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
            at: 0,
        }
    }
}

impl RngCore for Bytes {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest {
            *d = self.data[self.at % self.data.len()];
            self.at += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Bytes {}

const FAST: u32 = 100_000;
const PASS: &str = "correct horse";

fn rng() -> Bytes {
    Bytes::new(&(0u8..=255).collect::<Vec<_>>())
}

#[test]
fn round_trip() {
    let f = seal(b"{\"format\":1}", PASS, FAST, &mut rng()).unwrap();
    assert_eq!(&f[..4], b"MKPL");
    assert_eq!(f[4], 1);
    assert_eq!(u32::from_le_bytes(f[5..9].try_into().unwrap()), FAST);
    assert_eq!(f.len(), 9 + 16 + 12 + 12 + 16);
    assert_eq!(open(&f, PASS).unwrap(), b"{\"format\":1}");
}

#[test]
fn empty_plaintext_round_trips() {
    let f = seal(b"", PASS, FAST, &mut rng()).unwrap();
    assert_eq!(open(&f, PASS).unwrap(), b"");
}

#[test]
fn default_iterations_constant() {
    assert_eq!(SEAL_ITERATIONS, 600_000);
}

#[test]
fn nfd_passphrase_opens_nfc_file() {
    let nfc = "caf\u{e9} au lait";
    let nfd = "cafe\u{301} au lait";
    assert_ne!(nfc, nfd);
    let f = seal(b"x", nfc, FAST, &mut rng()).unwrap();
    assert_eq!(open(&f, nfd).unwrap(), b"x");
    let g = seal(b"x", nfd, FAST, &mut rng()).unwrap();
    assert_eq!(f, g);
}

#[test]
fn wrong_passphrase_fails() {
    let f = seal(b"x", PASS, FAST, &mut rng()).unwrap();
    assert_eq!(open(&f, "correct horsf"), Err(SealError::Failed));
}

#[test]
fn any_flipped_bit_is_refused() {
    let f = seal(b"secret plan", PASS, FAST, &mut rng()).unwrap();
    // Every byte, one bit each, the bit rotating with the position (a full 8x
    // sweep would run the key derivation hundreds of times in a debug build).
    for i in 0..f.len() {
        let bit = i % 8;
        {
            let mut g = f.clone();
            g[i] ^= 1 << bit;
            let r = open(&g, PASS);
            // A flip inside the iteration count can leave the readable range.
            let ok = matches!(
                r,
                Err(SealError::Failed | SealError::NotASealedFile | SealError::BadIterations)
            );
            assert!(ok, "byte {i} bit {bit}: {r:?}");
            if !(5..9).contains(&i) {
                assert_ne!(r, Err(SealError::BadIterations), "byte {i} bit {bit}");
            }
        }
    }
}

#[test]
fn truncation_is_refused() {
    let f = seal(b"abc", PASS, FAST, &mut rng()).unwrap();
    for n in 0..f.len() {
        let r = open(&f[..n], PASS);
        assert!(
            matches!(r, Err(SealError::NotASealedFile | SealError::Failed)),
            "len {n}: {r:?}"
        );
    }
}

#[test]
fn bad_magic_and_format() {
    let f = seal(b"abc", PASS, FAST, &mut rng()).unwrap();
    let mut g = f.clone();
    g[0] = b'X';
    assert_eq!(open(&g, PASS), Err(SealError::NotASealedFile));
    let mut g = f.clone();
    g[4] = 2;
    assert_eq!(open(&g, PASS), Err(SealError::NotASealedFile));
}

#[test]
fn iteration_bounds_on_seal() {
    for n in [0, FAST - 1, 10_000_001, u32::MAX] {
        assert_eq!(
            seal(b"x", PASS, n, &mut rng()),
            Err(SealError::BadIterations),
            "{n}"
        );
    }
}

#[test]
fn iteration_bounds_on_open() {
    let f = seal(b"x", PASS, FAST, &mut rng()).unwrap();
    for n in [0, FAST - 1, 10_000_001, u32::MAX] {
        let mut g = f.clone();
        g[5..9].copy_from_slice(&n.to_le_bytes());
        assert_eq!(open(&g, PASS), Err(SealError::BadIterations), "{n}");
    }
    // The bounds themselves are in range: refused only by the tag.
    let mut g = f.clone();
    g[5..9].copy_from_slice(&FAST.to_le_bytes());
    assert_eq!(open(&g, PASS).unwrap(), b"x");
}

#[test]
fn passphrase_bounds() {
    let f = seal(b"x", PASS, FAST, &mut rng()).unwrap();
    assert_eq!(
        seal(b"x", "1234567", FAST, &mut rng()),
        Err(SealError::BadPassphraseLength)
    );
    assert!(seal(b"x", "12345678", FAST, &mut rng()).is_ok());
    let long = "a".repeat(128);
    let f2 = seal(b"x", &long, FAST, &mut rng()).unwrap();
    assert_eq!(open(&f2, &long).unwrap(), b"x");
    let too_long = "a".repeat(129);
    assert_eq!(
        seal(b"x", &too_long, FAST, &mut rng()),
        Err(SealError::BadPassphraseLength)
    );
    assert_eq!(open(&f, "short"), Err(SealError::BadPassphraseLength));
    assert_eq!(open(&f, &too_long), Err(SealError::BadPassphraseLength));
}

#[test]
fn passphrase_bound_is_in_bytes_after_normalisation() {
    // 4 two-byte letters: 8 bytes, accepted.
    assert!(seal(b"x", "\u{e9}\u{e9}\u{e9}\u{e9}", FAST, &mut rng()).is_ok());
    // NFD form is 12 bytes but normalises to 8: accepted, and equal to the NFC seal.
    let nfd = "e\u{301}e\u{301}e\u{301}e\u{301}";
    let a = seal(b"x", nfd, FAST, &mut rng()).unwrap();
    let b = seal(b"x", "\u{e9}\u{e9}\u{e9}\u{e9}", FAST, &mut rng()).unwrap();
    assert_eq!(a, b);
    // 3 two-byte letters: 6 bytes, refused.
    assert_eq!(
        seal(b"x", "\u{e9}\u{e9}\u{e9}", FAST, &mut rng()),
        Err(SealError::BadPassphraseLength)
    );
    // 64 two-byte letters: 128 bytes, accepted; 65: refused.
    assert!(seal(b"x", &"\u{e9}".repeat(64), FAST, &mut rng()).is_ok());
    assert_eq!(
        seal(b"x", &"\u{e9}".repeat(65), FAST, &mut rng()),
        Err(SealError::BadPassphraseLength)
    );
}

#[test]
fn key_round_trip_and_layout() {
    let key = [7u8; 32];
    let s = seal_with_key(b"record", &key, &mut rng());
    assert_eq!(&s[..4], b"MKSK");
    assert_eq!(s[4], 1);
    assert_eq!(s.len(), 5 + 12 + 6 + 16);
    assert_eq!(open_with_key(&s, &key).unwrap(), b"record");
    assert_eq!(open_with_key(&s, &[8u8; 32]), Err(SealError::Failed));
}

#[test]
fn key_any_flipped_bit_is_refused() {
    let key = [7u8; 32];
    let s = seal_with_key(b"record", &key, &mut rng());
    for i in 0..s.len() {
        for bit in 0..8 {
            let mut g = s.clone();
            g[i] ^= 1 << bit;
            let r = open_with_key(&g, &key);
            assert!(
                matches!(r, Err(SealError::Failed | SealError::NotASealedFile)),
                "byte {i} bit {bit}: {r:?}"
            );
        }
    }
    assert_eq!(
        open_with_key(&s[..20], &key),
        Err(SealError::NotASealedFile)
    );
}

#[test]
fn plan_and_key_formats_do_not_mix() {
    let f = seal(b"x", PASS, FAST, &mut rng()).unwrap();
    assert_eq!(
        open_with_key(&f, &[0u8; 32]),
        Err(SealError::NotASealedFile)
    );
    let s = seal_with_key(b"x", &[0u8; 32], &mut rng());
    assert_eq!(open(&s, PASS), Err(SealError::NotASealedFile));
}

#[test]
fn data_key_sealed_by_passphrase() {
    let data_key = [0x42u8; 32];
    let f = seal(&data_key, PASS, FAST, &mut rng()).unwrap();
    let k: [u8; 32] = open(&f, PASS).unwrap().try_into().unwrap();
    let rec = seal_with_key(b"channel secret", &k, &mut rng());
    assert_eq!(open_with_key(&rec, &data_key).unwrap(), b"channel secret");
}

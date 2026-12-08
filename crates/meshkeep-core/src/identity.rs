//! Packet identity and region facts (wire format sections 4 and 2).
//!
//! The MeshCore packet hash keys a repeater's seen table. It covers the
//! payload type and payload only: route, path and transport codes are
//! excluded (`src/Packet.cpp` L41-50 at meshcore-dev commit a2921870).
//!
//! Meshkeep names a channel packet by its content hash instead: the MeshCore
//! packet hash of the canonical form, the `GRP_DATA` payload with its 2-byte
//! outer MAC set to zero (ADR 0032). Copies that differ only in their MAC
//! bytes are one packet. Prefixes, check hashes, fingerprints, outbox custody
//! and the depot's storage key all use it; the MeshCore hash is only for what
//! repeaters do.
//!
//! A hashtag region's key is the first 16 bytes of SHA-256 of its name,
//! leading `#` included (`src/helpers/TransportKeyStore.cpp` L37-50). Its
//! transport code is the first two bytes of an HMAC-SHA256 under that key,
//! little-endian, with 0x0000 and 0xFFFF replaced
//! (`src/helpers/TransportKeyStore.cpp` L4-18).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::types::PacketHash;

type HmacSha256 = Hmac<Sha256>;

/// A repeater stores a region name in 31 bytes including the terminator
/// (`src/helpers/RegionMap.h` L18), so a stored name is at most 30 characters.
/// A stored name without a leading `#` gets one added before the key is
/// computed (`src/helpers/RegionMap.cpp` L177-185), so a hashtag key can hash
/// `#` plus 30 characters: 31 bytes in all.
const MAX_REGION_NAME: usize = 31;

/// `SHA-256(payload type || payload)[0..8]`.
///
/// TRACE is the one exception upstream, where `path_len` is hashed too
/// (`src/Packet.cpp` L45-47); Meshkeep never sends TRACE.
pub fn packet_hash(payload_type: u8, payload: &[u8]) -> PacketHash {
    let mut hasher = Sha256::new();
    hasher.update([payload_type]);
    hasher.update(payload);
    let digest = hasher.finalize();

    let mut hash = [0u8; 8];
    hash.copy_from_slice(&digest[..8]);
    PacketHash(hash)
}

/// Byte range of the outer MAC in a `GRP_DATA` payload:
/// `channel_hash (1) || MAC (2) || C || T`.
const MAC_FIELD: core::ops::Range<usize> = 1..3;

/// Turns a `GRP_DATA` payload into its canonical form in place: the MAC field
/// (bytes 1-2) set to zero. A payload too short to have one is left as is.
pub fn canonicalize(payload: &mut [u8]) {
    if let Some(mac) = payload.get_mut(MAC_FIELD) {
        mac.fill(0);
    }
}

/// True if `payload` is in canonical form: its MAC field is zero. A payload
/// shorter than 3 bytes has no MAC field and is not.
pub fn is_canonical(payload: &[u8]) -> bool {
    payload.get(MAC_FIELD) == Some(&[0, 0][..])
}

/// The content hash of a `GRP_DATA` payload: `SHA-256(0x06 || canonical
/// form)[0..8]`, whatever its MAC bytes (wire format section 4).
///
/// Equal to [`packet_hash`] of the canonical form. A payload shorter than 3
/// bytes has no MAC field; it is hashed with whatever bytes of the field it
/// has zeroed, which admission refuses anyway.
pub fn content_hash(payload: &[u8]) -> PacketHash {
    let mut hasher = Sha256::new();
    hasher.update([crate::raw::PT_GRP_DATA]);
    let (head, rest) = payload.split_at(payload.len().min(MAC_FIELD.end));
    if let Some((first, mac)) = head.split_first() {
        hasher.update([*first]);
        hasher.update(&[0u8; 2][..mac.len()]);
    }
    hasher.update(rest);
    let digest = hasher.finalize();

    let mut hash = [0u8; 8];
    hash.copy_from_slice(&digest[..8]);
    PacketHash(hash)
}

/// The 16-byte key of a hashtag region, from its name including the `#`.
///
/// Names a repeater would refuse are errors: this function only derives keys
/// for regions the firmware can hold. Private (`$`) regions have stored keys,
/// not names, and are refused.
pub fn region_key(name: &str) -> Result<[u8; 16], Error> {
    if !name.starts_with('#') {
        return Err(Error::Invalid("region name must start with '#'"));
    }
    if name.len() > MAX_REGION_NAME {
        return Err(Error::TooLong);
    }
    if !name.bytes().all(is_name_char) {
        return Err(Error::Invalid(
            "region name has a character a repeater refuses",
        ));
    }

    let digest = Sha256::digest(name.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    Ok(key)
}

/// The characters a repeater accepts in a region name:
/// `-`, `$`, `#`, digits and every byte from `A` upwards
/// (`src/helpers/RegionMap.cpp` L52-55).
fn is_name_char(c: u8) -> bool {
    c == b'-' || c == b'$' || c == b'#' || c.is_ascii_digit() || c >= b'A'
}

/// The first transport code of a scoped flood: HMAC-SHA256 under the region
/// key over `payload type || payload`, first two bytes little-endian.
///
/// The second code is always 0 in Meshkeep.
pub fn transport_code(region_key: &[u8; 16], payload_type: u8, payload: &[u8]) -> u16 {
    let mut mac = HmacSha256::new_from_slice(region_key).expect("HMAC accepts any key length");
    mac.update(&[payload_type]);
    mac.update(payload);
    let tag = mac.finalize().into_bytes();

    fix_reserved_code(u16::from_le_bytes([tag[0], tag[1]]))
}

/// 0x0000 and 0xFFFF are reserved and replaced by their neighbours
/// (`src/helpers/TransportKeyStore.cpp` L4-18).
fn fix_reserved_code(code: u16) -> u16 {
    match code {
        0x0000 => 0x0001,
        0xffff => 0xfffe,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "#reading-half-k3f9";

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// The largest GRP_DATA payload a Meshkeep v1 message produces.
    fn payload() -> [u8; 147] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn reserved_codes_are_mapped() {
        assert_eq!(fix_reserved_code(0x0000), 0x0001);
        assert_eq!(fix_reserved_code(0xffff), 0xfffe);
        assert_eq!(fix_reserved_code(0x0001), 0x0001);
        assert_eq!(fix_reserved_code(0xfffe), 0xfffe);
        assert_eq!(fix_reserved_code(0x1234), 0x1234);
    }

    // Expected values from tools/crosscheck/region.py (Python hmac and
    // hashlib only).
    #[test]
    fn region_facts_match_python_crosscheck() {
        let key = region_key(REGION).unwrap();
        assert_eq!(key, hex::<16>("5311192e3d36675a8c6e7adb66ab4e7a"));
        assert_eq!(transport_code(&key, 0x06, &payload()), 0x85ca);
        assert_eq!(
            packet_hash(0x06, &payload()),
            PacketHash(hex::<8>("e10fdda5a6b24b9d"))
        );
    }

    /// The canonical form of [`payload`]: bytes 1-2 zeroed.
    fn canonical() -> [u8; 147] {
        let mut c = payload();
        canonicalize(&mut c);
        c
    }

    // Expected value from tools/crosscheck/region.py, which zeroes the MAC
    // field and hashes with hashlib.
    #[test]
    fn content_hash_ignores_the_mac_field() {
        let c = canonical();
        assert_eq!(&c[..4], &[0, 0, 0, 3]);
        assert!(is_canonical(&c));
        assert!(!is_canonical(&payload()));
        let want = PacketHash(hex::<8>("a46569b540c6c14e"));
        assert_eq!(content_hash(&payload()), want);
        assert_eq!(content_hash(&c), want);
        assert_eq!(packet_hash(0x06, &c), want);
        // Every MAC value gives the same content hash and another
        // MeshCore hash.
        for mac in [[0x00, 0x01], [0xff, 0xff], [0x80, 0x00]] {
            let mut p = payload();
            p[1..3].copy_from_slice(&mac);
            assert_eq!(content_hash(&p), want);
            assert_ne!(packet_hash(0x06, &p), want);
        }
        // Any other byte changes it.
        for i in [0usize, 3, 146] {
            let mut p = payload();
            p[i] ^= 0x01;
            assert_ne!(content_hash(&p), want, "byte {i}");
        }
    }

    #[test]
    fn short_payloads_hash_without_panicking() {
        assert_eq!(content_hash(&[]), packet_hash(0x06, &[]));
        assert_eq!(content_hash(&[7]), packet_hash(0x06, &[7]));
        assert_eq!(content_hash(&[7, 9]), packet_hash(0x06, &[7, 0]));
        assert_eq!(content_hash(&[7, 9, 9]), packet_hash(0x06, &[7, 0, 0]));
        let mut short = [7u8, 9];
        canonicalize(&mut short);
        assert_eq!(short, [7, 9]);
        assert!(!is_canonical(&[7, 0]));
    }

    #[test]
    fn region_key_refuses_unusable_names() {
        assert_eq!(
            region_key("reading-half-k3f9"),
            Err(Error::Invalid("region name must start with '#'"))
        );
        assert_eq!(
            region_key("$private"),
            Err(Error::Invalid("region name must start with '#'"))
        );
        assert_eq!(
            region_key("#has.dot"),
            Err(Error::Invalid(
                "region name has a character a repeater refuses"
            ))
        );
        assert_eq!(
            region_key("#has space"),
            Err(Error::Invalid(
                "region name has a character a repeater refuses"
            ))
        );
    }

    #[test]
    fn region_key_accepts_full_length_names() {
        // 30 characters including the '#'.
        assert!(region_key("#01234567890123456789012345678").is_ok());
        // '#' plus the 30 characters a repeater can store without a '#',
        // which is what firmware hashes for such a name (RegionMap.cpp
        // L181-184).
        assert!(region_key("#012345678901234567890123456789").is_ok());
        // One byte more than a region can hold in any form.
        assert_eq!(
            region_key("#0123456789012345678901234567890"),
            Err(Error::TooLong)
        );
    }
}

//! The outer channel packet: a Meshkeep record in a `GRP_DATA` payload
//! (wire format section 2, "Envelope" and "Data budget").
//!
//! A member builds `channel_hash || MAC || C || T` with [`seal`]. The outer
//! layer is MeshCore's own, for a 16-byte channel secret `K`: AES-128-ECB
//! under `K`, and `MAC = HMAC-SHA256(K || 0^16, C || T)[0..2]`, so a stock
//! receiver treats `C || T` as its ciphertext and forwards it unchanged
//! (`src/Utils.cpp` L147-175 at meshcore-dev commit a2921870).
//!
//! The trailing 16 bytes are Meshkeep's admission trailer,
//! `T = HMAC-SHA256(K_depot, channel_hash || C)[0..16]`. A depot holds
//! `K_depot` and checks `T` with [`admit`] before storing anything, so only a
//! member can get a packet stored, and the depot never decrypts
//! (ADR 0016).
//!
//! A depot cannot check the outer MAC, so it stores and serves the canonical
//! form, with the MAC field zeroed (ADR 0032). [`open`] does not test the
//! MAC at all: a copy from a depot or from the air is accepted on its trailer
//! and the caller's inner tag check, whatever its MAC bytes, and
//! [`restore_mac`] rebuilds the MeshCore packet when it is needed.

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use heapless::Vec;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::Error;
use crate::keys::MemberKeys;

type HmacSha256 = Hmac<Sha256>;

/// Meshkeep's payload type inside `GRP_DATA`, little-endian on the wire as
/// `6B FF`. Placeholder in the FF00-FFFF development range until it is
/// registered upstream.
pub const DATA_TYPE: u16 = 0xFF6B;

/// Longest record a version 1 message carries: 8 cipher blocks, a payload of
/// 147 bytes (wire format section 2, "Data budget").
pub const MAX_RECORD: usize = 125;

/// Longest record [`open`] returns. Version 1 sends at most [`MAX_RECORD`];
/// the 141 bytes are the wire format's largest data budget (9 cipher blocks,
/// a payload of 163 bytes), which a future version could use.
const MAX_OPENED_RECORD: usize = 141;

const BLOCK: usize = 16;
const MAC_LEN: usize = 2;
const TRAILER_LEN: usize = 16;

/// Shortest payload [`admit`] accepts: channel hash, MAC, and two cipher
/// blocks (one of record, one of trailer). The depot store's index bound
/// counts records of this size.
pub const MIN_PAYLOAD: usize = 1 + MAC_LEN + 2 * BLOCK;

/// Longest ciphertext [`open`] accepts: 10 blocks, the most a 184-byte
/// payload can hold with a channel hash, MAC and trailer.
const MAX_CIPHER_BYTES: usize = 160;

/// Builds the `GRP_DATA` payload for one record:
/// `channel_hash || MAC || C || T`.
pub fn seal(keys: &MemberKeys, record: &[u8]) -> Result<Vec<u8, 184>, Error> {
    if record.len() > MAX_RECORD {
        return Err(Error::TooLong);
    }
    Ok(seal_fields(keys, DATA_TYPE, record.len() as u8, record))
}

/// The envelope around explicit plaintext header fields.
///
/// [`seal`] is the only library caller; tests use it to build packets whose
/// `data_type` or `data_len` is wrong.
fn seal_fields(keys: &MemberKeys, data_type: u16, data_len: u8, body: &[u8]) -> Vec<u8, 184> {
    let mut p0 = Vec::<u8, MAX_CIPHER_BYTES>::new();
    // The capacity is far above the 128 bytes a version 1 record needs.
    p0.extend_from_slice(&data_type.to_le_bytes()).unwrap();
    p0.push(data_len).unwrap();
    p0.extend_from_slice(body).unwrap();
    let blocks = p0.len().div_ceil(BLOCK).max(1);
    p0.resize(blocks * BLOCK, 0).unwrap();

    let cipher = Aes128::new_from_slice(&keys.secret).expect("16-byte channel secret");
    encrypt(&cipher, &mut p0);

    let trailer = trailer(&keys.depot, keys.channel_hash, &p0);
    let mac = outer_mac(&keys.secret, &p0, &trailer);

    let mut payload = Vec::<u8, 184>::new();
    payload.push(keys.channel_hash).unwrap();
    payload.extend_from_slice(&mac).unwrap();
    payload.extend_from_slice(&p0).unwrap();
    payload.extend_from_slice(&trailer).unwrap();
    payload
}

/// Member side: checks the channel hash, the trailer, then decrypts and
/// checks `data_type` and `data_len`. The caller checks the inner tag.
///
/// The outer MAC is not a test (state machines, member sync "Verify"): the
/// canonical form a depot serves has it zeroed, and a copy with wrong MAC
/// bytes heard first must not cost the member the message. The trailer
/// under `K_depot` authenticates `C`, and every copy names the same packet
/// by its content hash.
pub fn open(keys: &MemberKeys, payload: &[u8]) -> Result<Vec<u8, 141>, Error> {
    let (channel_hash, rest) = payload.split_first().ok_or(Error::Truncated)?;
    if rest.len() < MAC_LEN {
        return Err(Error::Truncated);
    }
    let ct = &rest[MAC_LEN..];
    // ct is C || T: one or more cipher blocks plus the 16-byte trailer.
    if ct.len() < 2 * BLOCK || ct.len() % BLOCK != 0 {
        return Err(Error::BadLength);
    }
    if *channel_hash != keys.channel_hash {
        return Err(Error::WrongChannel);
    }

    let (c, t) = ct.split_at(ct.len() - TRAILER_LEN);
    if t.ct_eq(&trailer(&keys.depot, keys.channel_hash, c))
        .unwrap_u8()
        != 1
    {
        return Err(Error::BadTrailer);
    }

    let mut p0 = Vec::<u8, MAX_CIPHER_BYTES>::new();
    p0.extend_from_slice(c).map_err(|_| Error::TooLong)?;
    let cipher = Aes128::new_from_slice(&keys.secret).expect("16-byte channel secret");
    decrypt(&cipher, &mut p0);

    if u16::from_le_bytes([p0[0], p0[1]]) != DATA_TYPE {
        return Err(Error::Invalid("data type"));
    }
    let data_len = p0[2] as usize;
    if data_len > MAX_OPENED_RECORD {
        return Err(Error::TooLong);
    }
    if data_len > p0.len() - 3 {
        return Err(Error::BadLength);
    }

    let mut record = Vec::<u8, 141>::new();
    record
        .extend_from_slice(&p0[3..3 + data_len])
        .map_err(|_| Error::TooLong)?;
    Ok(record)
}

/// The MeshCore packet for a payload in any form: the same bytes with the
/// MAC field set to `HMAC-SHA256(K || 0^16, C || T)[0..2]`.
///
/// Checks the channel hash and framing, not the trailer: [`open`] does that.
/// Errors as [`open`] for a payload of the wrong shape or channel.
pub fn restore_mac(keys: &MemberKeys, payload: &[u8]) -> Result<Vec<u8, 184>, Error> {
    let (channel_hash, rest) = payload.split_first().ok_or(Error::Truncated)?;
    let ct = rest.get(MAC_LEN..).ok_or(Error::Truncated)?;
    if ct.len() < 2 * BLOCK || ct.len() % BLOCK != 0 || ct.len() > MAX_CIPHER_BYTES + TRAILER_LEN {
        return Err(Error::BadLength);
    }
    if *channel_hash != keys.channel_hash {
        return Err(Error::WrongChannel);
    }
    let (c, t) = ct.split_at(ct.len() - TRAILER_LEN);
    let mut out = Vec::<u8, 184>::new();
    out.push(*channel_hash).map_err(|_| Error::TooLong)?;
    out.extend_from_slice(&outer_mac(&keys.secret, c, t))
        .map_err(|_| Error::TooLong)?;
    out.extend_from_slice(ct).map_err(|_| Error::TooLong)?;
    Ok(out)
}

/// Depot side: true if the payload names this channel and its trailer
/// verifies under `k_depot`. Constant-time comparison, and no decryption: a
/// depot cannot read the record, only tell that a member produced it.
///
/// The payload's channel-hash byte must equal `channel_hash`, and that value
/// also goes into the HMAC, so a packet carrying another channel's hash fails
/// both checks.
pub fn admit(channel_hash: u8, k_depot: &[u8; 32], payload: &[u8]) -> bool {
    if payload.first() != Some(&channel_hash) {
        return false;
    }
    let Some(ct) = payload.get(3..) else {
        return false;
    };
    if payload.len() < MIN_PAYLOAD || ct.len() % BLOCK != 0 {
        return false;
    }
    let (c, t) = ct.split_at(ct.len() - TRAILER_LEN);
    t.ct_eq(&trailer(k_depot, channel_hash, c)).unwrap_u8() == 1
}

/// `HMAC-SHA256(K_depot, channel_hash || C)[0..16]`.
fn trailer(k_depot: &[u8; 32], channel_hash: u8, c: &[u8]) -> [u8; TRAILER_LEN] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(k_depot).expect("HMAC accepts any key length");
    mac.update(&[channel_hash]);
    mac.update(c);
    let tag = mac.finalize().into_bytes();

    let mut out = [0u8; TRAILER_LEN];
    out.copy_from_slice(&tag[..TRAILER_LEN]);
    out
}

/// `HMAC-SHA256(K || 0^16, C || T)[0..2]`, MeshCore's outer MAC.
fn outer_mac(secret: &[u8; 16], c: &[u8], t: &[u8]) -> [u8; MAC_LEN] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(secret);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).expect("HMAC accepts any key length");
    mac.update(c);
    mac.update(t);
    let tag = mac.finalize().into_bytes();
    [tag[0], tag[1]]
}

fn encrypt(cipher: &Aes128, bytes: &mut [u8]) {
    let (blocks, _) = bytes.as_chunks_mut::<BLOCK>();
    for block in blocks {
        cipher.encrypt_block(block.into());
    }
}

fn decrypt(cipher: &Aes128, bytes: &mut [u8]) {
    let (blocks, _) = bytes.as_chunks_mut::<BLOCK>();
    for block in blocks {
        cipher.decrypt_block(block.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;
    use crate::types::DepotId;

    fn test_keys() -> MemberKeys {
        MemberKeys::derive(&ChannelSecret(core::array::from_fn(|i| i as u8)))
    }

    fn record(len: usize) -> Vec<u8, MAX_RECORD> {
        (0..len).map(|i| i as u8).collect()
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn constants_match_the_wire_format() {
        assert_eq!(DATA_TYPE, 0xFF6B);
        assert_eq!(DATA_TYPE.to_le_bytes(), [0x6B, 0xFF]);
        assert_eq!(MAX_RECORD, 125);
    }

    #[test]
    fn round_trip_every_record_length() {
        let keys = test_keys();
        for len in 0..=MAX_RECORD {
            let rec = record(len);
            let payload = seal(&keys, &rec).unwrap();
            let opened = open(&keys, &payload).unwrap();

            assert_eq!(&opened[..], &rec[..], "record {len}");
            assert!(
                admit(keys.channel_hash, &keys.depot, &payload),
                "record {len}"
            );
        }
    }

    #[test]
    fn sealed_lengths_follow_the_text_table() {
        let keys = test_keys();
        let cases = [
            (0usize, 35usize),
            (13, 35),
            (14, 51),
            (24, 51),
            (29, 51),
            (30, 67),
            (125, 147),
        ];
        for (len, expected) in cases {
            let payload = seal(&keys, &record(len)).unwrap();
            assert_eq!(payload.len(), expected, "record {len}");
        }

        let too_long: Vec<u8, 126> = (0..126).map(|i| i as u8).collect();
        assert_eq!(seal(&keys, &too_long), Err(Error::TooLong));
    }

    #[test]
    fn every_ciphertext_or_trailer_byte_flip_is_refused() {
        let keys = test_keys();
        let payload = seal(&keys, &record(40)).unwrap();

        // C starts after the channel hash and MAC; T is the last 16 bytes.
        for pos in 3..payload.len() {
            let mut damaged = payload.clone();
            *damaged.get_mut(pos).unwrap() ^= 0x01;
            assert!(open(&keys, &damaged).is_err(), "byte {pos}");
            assert!(
                !admit(keys.channel_hash, &keys.depot, &damaged),
                "byte {pos}"
            );
        }
    }

    #[test]
    fn admit_refuses_another_depot_key_or_channel_hash() {
        let keys = test_keys();
        let payload = seal(&keys, &record(24)).unwrap();
        assert!(admit(keys.channel_hash, &keys.depot, &payload));

        let mut other_depot = keys.depot;
        other_depot[0] ^= 0x01;
        assert!(!admit(keys.channel_hash, &other_depot, &payload));
        assert!(!admit(keys.channel_hash ^ 0x01, &keys.depot, &payload));
    }

    #[test]
    fn admit_refuses_a_flipped_channel_hash_byte() {
        let keys = test_keys();
        let payload = seal(&keys, &record(24)).unwrap();
        assert!(admit(keys.channel_hash, &keys.depot, &payload));

        // The channel hash is public, so anyone can change it. The depot must
        // still refuse the packet, as members do.
        let mut damaged = payload.clone();
        damaged[0] ^= 0x01;
        assert_ne!(damaged[0], keys.channel_hash);
        assert!(!admit(keys.channel_hash, &keys.depot, &damaged));
        assert_eq!(open(&keys, &damaged), Err(Error::WrongChannel));
    }

    #[test]
    fn admit_accepts_exactly_min_payload_and_nothing_shorter() {
        // The depot store's index bound counts records of MIN_PAYLOAD bytes.
        // If admit starts taking shorter payloads, that bound is too low.
        let keys = test_keys();
        let payload = seal(&keys, &record(1)).unwrap();
        assert_eq!(payload.len(), MIN_PAYLOAD);
        assert!(admit(keys.channel_hash, &keys.depot, &payload));
        for n in 0..MIN_PAYLOAD {
            assert!(!admit(keys.channel_hash, &keys.depot, &payload[..n]));
        }
        let mut shorter = payload.clone();
        shorter.truncate(MIN_PAYLOAD - BLOCK);
        assert!(!admit(keys.channel_hash, &keys.depot, &shorter));
    }

    #[test]
    fn admit_refuses_short_and_misaligned_payloads() {
        let keys = test_keys();
        let payload = seal(&keys, &record(24)).unwrap();

        assert!(!admit(keys.channel_hash, &keys.depot, &[]));
        assert!(!admit(keys.channel_hash, &keys.depot, &payload[..2]));
        assert!(!admit(keys.channel_hash, &keys.depot, &payload[..3]));
        // One byte short of C (16) plus T (16).
        assert!(!admit(keys.channel_hash, &keys.depot, &payload[..34]));

        let mut over = payload.clone();
        over.push(0).unwrap();
        assert!(!admit(keys.channel_hash, &keys.depot, &over));
    }

    #[test]
    fn open_rejects_another_channel() {
        let keys = test_keys();
        let other = MemberKeys::derive(&ChannelSecret([0xff; 16]));
        assert_ne!(keys.channel_hash, other.channel_hash);

        let payload = seal(&keys, &record(24)).unwrap();
        assert_eq!(open(&other, &payload), Err(Error::WrongChannel));
    }

    #[test]
    fn open_rejects_bad_framing() {
        let keys = test_keys();
        let payload = seal(&keys, &record(24)).unwrap();

        assert_eq!(open(&keys, &[]), Err(Error::Truncated));
        assert_eq!(open(&keys, &payload[..1]), Err(Error::Truncated));
        assert_eq!(open(&keys, &payload[..3]), Err(Error::BadLength));

        // One byte over a whole number of blocks.
        let mut over = payload.clone();
        over.push(0).unwrap();
        assert_eq!(open(&keys, &over), Err(Error::BadLength));
    }

    #[test]
    fn open_accepts_the_canonical_form_and_restore_mac_rebuilds_the_packet() {
        let keys = test_keys();
        for len in [0usize, 24, 125] {
            let genuine = seal(&keys, &record(len)).unwrap();
            let mut canonical = genuine.clone();
            crate::identity::canonicalize(&mut canonical);
            assert_eq!(&canonical[1..3], &[0, 0]);

            assert_eq!(&open(&keys, &canonical).unwrap()[..], &record(len)[..]);
            assert!(admit(keys.channel_hash, &keys.depot, &canonical));
            assert_eq!(restore_mac(&keys, &canonical).unwrap(), genuine);
            assert_eq!(restore_mac(&keys, &genuine).unwrap(), genuine);
            assert_eq!(
                crate::identity::content_hash(&canonical),
                crate::identity::content_hash(&genuine)
            );
        }
    }

    #[test]
    fn open_accepts_any_mac_value() {
        let keys = test_keys();
        let genuine = seal(&keys, &record(24)).unwrap();
        let real = [genuine[1], genuine[2]];
        for mac in [
            [0x00, 0x01],
            [0x01, 0x00],
            [0xff, 0xff],
            [real[0] ^ 0x80, real[1]],
        ] {
            if mac == real {
                continue;
            }
            let mut forged = genuine.clone();
            forged[1..3].copy_from_slice(&mac);
            assert_eq!(
                &open(&keys, &forged).unwrap()[..],
                &record(24)[..],
                "{mac:02x?}"
            );
            // The depot cannot tell either, and the content is the same.
            assert!(admit(keys.channel_hash, &keys.depot, &forged));
            assert_eq!(restore_mac(&keys, &forged).unwrap(), genuine);
        }
    }

    #[test]
    fn a_canonical_copy_with_a_bad_trailer_is_refused() {
        let keys = test_keys();
        let mut canonical = seal(&keys, &record(24)).unwrap();
        crate::identity::canonicalize(&mut canonical);
        let last = canonical.len() - 1;
        canonical[last] ^= 0x01;
        assert_eq!(open(&keys, &canonical), Err(Error::BadTrailer));
    }

    #[test]
    fn restore_mac_refuses_bad_shapes() {
        let keys = test_keys();
        let payload = seal(&keys, &record(24)).unwrap();
        assert_eq!(restore_mac(&keys, &[]), Err(Error::Truncated));
        assert_eq!(restore_mac(&keys, &payload[..2]), Err(Error::Truncated));
        assert_eq!(restore_mac(&keys, &payload[..34]), Err(Error::BadLength));
        let mut other = payload.clone();
        other[0] ^= 0x01;
        assert_eq!(restore_mac(&keys, &other), Err(Error::WrongChannel));
        let long = [keys.channel_hash; 3 + 192];
        assert_eq!(restore_mac(&keys, &long), Err(Error::BadLength));
    }

    #[test]
    fn open_rejects_a_trailer_under_another_depot_key() {
        let keys = test_keys();
        let mut other_depot = keys.depot;
        other_depot[0] ^= 0x01;

        // Take the genuine ciphertext, give it a trailer from the other key
        // and a MAC that covers that trailer.
        let genuine = seal(&keys, &record(24)).unwrap();
        let c = &genuine[3..genuine.len() - TRAILER_LEN];
        let bad_trailer = trailer(&other_depot, keys.channel_hash, c);
        let mac = outer_mac(&keys.secret, c, &bad_trailer);

        let mut payload = Vec::<u8, 184>::new();
        payload.push(keys.channel_hash).unwrap();
        payload.extend_from_slice(&mac).unwrap();
        payload.extend_from_slice(c).unwrap();
        payload.extend_from_slice(&bad_trailer).unwrap();

        assert_eq!(open(&keys, &payload), Err(Error::BadTrailer));
    }

    #[test]
    fn open_checks_data_type_and_data_len() {
        let keys = test_keys();
        let body = record(24);

        let wrong_type = seal_fields(&keys, DATA_TYPE ^ 0x0001, 24, &body);
        assert_eq!(open(&keys, &wrong_type), Err(Error::Invalid("data type")));

        // 3 + 29 = 32, two blocks, so at most 29 record bytes are present.
        let over_padding = seal_fields(&keys, DATA_TYPE, 30, &body);
        assert_eq!(open(&keys, &over_padding), Err(Error::BadLength));

        // Over the 141-byte buffer, whatever the padding would allow.
        let over_buffer = seal_fields(&keys, DATA_TYPE, 142, &body);
        assert_eq!(open(&keys, &over_buffer), Err(Error::TooLong));
    }

    // Expected values from tools/crosscheck/envelope.py (Python
    // cryptography AES-128-ECB, stdlib HMAC and hashlib).
    #[test]
    fn payloads_match_python_crosscheck() {
        let keys = test_keys();

        let expected_24: [u8; 51] = hex(
            "bee2ffe2aa626be9591301221207bdf4aa513c90944f225ae5a0844ddea2bc07\
             6f475e1f10b4eefd44b87e832bffb2183d1840",
        );
        let sealed_24 = seal(&keys, &record(24)).unwrap();
        assert_eq!(&sealed_24[..], &expected_24[..]);
        assert_eq!(&open(&keys, &expected_24).unwrap()[..], &record(24)[..]);
        assert!(admit(keys.channel_hash, &keys.depot, &expected_24));

        let expected_125: [u8; 147] = hex(
            "be9487961c9240454516271ca7c917e16b175838886a286181604cb310d0\
             325cf2260856fb3b42f34c4c0c3625099cbe14d2204a104881aea27f2523\
             284d9e041b8e3e059506d5ec1a8daef904430deddeb009217a437a4e0f7d\
             c2de7e995e3366cac62406fcddf9bec0b5e6f09465b7364265942ecd5aa2\
             1b45da5070f088d810d92c2d854fb8874692e0ea9c63cbd0cf234e",
        );
        let sealed_125 = seal(&keys, &record(125)).unwrap();
        assert_eq!(&sealed_125[..], &expected_125[..]);
        assert_eq!(&open(&keys, &expected_125).unwrap()[..], &record(125)[..]);
        assert!(admit(keys.channel_hash, &keys.depot, &expected_125));
    }

    // Expected values from tools/crosscheck/envelope.py.
    #[test]
    fn content_hash_of_a_sealed_payload_and_a_mac_variant() {
        use crate::identity::{content_hash, packet_hash};
        let keys = test_keys();
        let payload = seal(&keys, &record(24)).unwrap();
        let mut variant = payload.clone();
        variant[1..3].copy_from_slice(&[0xff, 0xff]);
        let mut canonical = payload.clone();
        crate::identity::canonicalize(&mut canonical);

        let h = |s: &str| crate::types::PacketHash(hex::<8>(s));
        assert_eq!(packet_hash(0x06, &payload), h("61bd187dddc35c0b"));
        assert_eq!(packet_hash(0x06, &variant), h("284def76ef8b35b1"));
        assert_eq!(packet_hash(0x06, &canonical), h("983fff48305eb807"));
        assert_eq!(content_hash(&payload), h("983fff48305eb807"));
        assert_eq!(content_hash(&variant), h("983fff48305eb807"));
        assert_eq!(content_hash(&payload).prefix().0, hex::<4>("983fff48"));
    }

    #[test]
    fn depot_only_needs_k_depot_and_the_channel_hash() {
        let keys = test_keys();
        let depot = crate::keys::DepotChannelKeys::for_depot(&keys, DepotId([0x01; 4]));
        let payload = seal(&keys, &record(24)).unwrap();

        assert!(admit(depot.channel_hash, &depot.depot, &payload));
    }
}

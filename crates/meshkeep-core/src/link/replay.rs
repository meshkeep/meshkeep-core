//! Replay bodies (wire format section 5, "Replay (link kind 5)").
//!
//! A replay is a stored channel packet payload, exactly as heard, encrypted
//! under the depot's link keys for the request tag that asked for it. It
//! carries no MAC: the member checks the payload's own packet hash, then the
//! outer MAC and inner tag. Replaying raw payloads rather than the stored
//! packet gives every replay a new hash, so repeaters that carried the
//! original do not drop it.
//!
//! The reply number is not on air: it changes only the counter block. A
//! member therefore tries every reply number the reply limit allows.

use heapless::Vec;

use super::{LinkHeader, LinkKind, peek, seal};
use crate::error::Error;
use crate::identity::packet_hash;
use crate::keys::LinkKeys;
use crate::raw::PT_GRP_DATA;
use crate::types::{DepotId, Prefix, StoreEpoch};

/// Clear header bytes of every link packet.
const HEADER_LEN: usize = 12;

/// Longest stored payload a replay carries: a channel packet payload at the
/// 125-byte inner data limit, `3 + 16 * 9`.
pub const MAX_PAYLOAD: usize = 147;

/// Longest replay on air: header (12) plus [`MAX_PAYLOAD`], 159 bytes.
pub const MAX_PACKET: usize = HEADER_LEN + MAX_PAYLOAD;

/// Highest reply number a replay can use. A depot sends at most 17 packets
/// per request, numbered from 0 (wire format section 5, "Reply limits").
pub const MAX_INDEX: u8 = 16;

const _: () = assert!(MAX_PACKET == 159);

/// Seals one replay: the stored payload, exactly as heard, and no MAC.
///
/// `index` is the reply number within the answer; a depot assigns 0 to the
/// first reply and counts up. [`MAX_INDEX`] is the last number
/// [`open_replay`] searches, so anything above it is refused: a member could
/// never find such a replay.
///
/// A payload over [`MAX_PAYLOAD`] is [`Error::TooLong`]. The path is the
/// caller's concern: this function seals the payload without one, and the
/// largest result is 159 bytes, which a host depot can send along at most 13
/// path bytes.
pub fn seal_replay(
    keys: &LinkKeys,
    depot: DepotId,
    epoch: StoreEpoch,
    tag: [u8; 4],
    index: u8,
    stored_payload: &[u8],
) -> Result<Vec<u8, 184>, Error> {
    if stored_payload.len() > MAX_PAYLOAD {
        return Err(Error::TooLong);
    }
    if index > MAX_INDEX {
        return Err(Error::Invalid("replay index"));
    }
    let hdr = LinkHeader {
        kind: LinkKind::Replay,
        depot,
        epoch,
        n: tag,
    };
    seal(keys, &hdr, index, stored_payload, false, 0)
}

/// Opens one replay and returns the stored payload if its packet hash starts
/// with one of `wanted`.
///
/// The reply number is not on air, so every number from 0 to [`MAX_INDEX`] is
/// tried; a wrong number decrypts to noise, whose hash matches no wanted
/// prefix. The packet hash is `SHA-256(0x06 || payload)[0..8]`, and only the
/// 4-byte prefix is compared, as a get names prefixes (wire format section
/// 5, "Replay").
///
/// A packet of another link kind and one whose payload matches no wanted
/// prefix are [`Error::Invalid`]. A packet over [`MAX_PACKET`] bytes is
/// [`Error::TooLong`], and one shorter than the 12-byte header is
/// [`Error::Truncated`].
///
/// The payload is only hash-matched here: it carries the outer 2-byte MAC and
/// the inner 8-byte tag as part of its bytes, and the caller must check both
/// before trusting it (wire format section 5, "Replay").
pub fn open_replay(
    keys: &LinkKeys,
    bytes: &[u8],
    wanted: &[Prefix],
) -> Result<Vec<u8, 184>, Error> {
    if bytes.len() > MAX_PACKET {
        return Err(Error::TooLong);
    }
    if peek(bytes)?.kind != LinkKind::Replay {
        return Err(Error::Invalid("link kind is not a replay"));
    }
    for index in 0..=MAX_INDEX {
        let (_, body) = super::open(keys, bytes, index, false)?;
        let hash = packet_hash(PT_GRP_DATA, &body);
        if wanted.contains(&hash.prefix()) {
            let mut out = Vec::new();
            out.extend_from_slice(&body).map_err(|_| Error::TooLong)?;
            return Ok(out);
        }
    }
    Err(Error::Invalid("replay payload hash"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;

    const TEST_SECRET: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const TEST_DEPOT: DepotId = DepotId([0x01, 0x02, 0x03, 0x04]);
    const TEST_EPOCH: StoreEpoch = StoreEpoch(0x1234);
    const TEST_TAG: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    fn keys() -> LinkKeys {
        crate::keys::MemberKeys::derive(&ChannelSecret(TEST_SECRET)).link(TEST_DEPOT)
    }

    /// The 147-byte payload tools/crosscheck/requests.py pins.
    fn payload() -> Vec<u8, 184> {
        (0..147u16).map(|i| i as u8).collect()
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn assert_hex(got: &[u8], expected: &str, what: &str) {
        assert_eq!(got.len() * 2, expected.len(), "{what} length");
        for (i, byte) in got.iter().enumerate() {
            assert_eq!(
                *byte,
                u8::from_str_radix(&expected[2 * i..2 * i + 2], 16).unwrap(),
                "{what} byte {i}"
            );
        }
    }

    /// The packet hash prefix of the pinned payload, from
    /// tools/crosscheck/requests.py.
    fn pinned_prefix() -> Prefix {
        Prefix(hex::<4>("e10fdda5"))
    }

    // Expected from tools/crosscheck/requests.py; the script asserts the same
    // hex, so a drift on either side fails.
    const EXPECTED_REPLAY: &str = "6b15010203043412deadbeefa6cf6699501456b013f1ac96a96a4b345f0df91b89e8afa2f00f80a7a8d3a0be1a568839455cde3335d70f28f04e141343cdb5c606e77aa8e8bcc7ec05378e8bb8ed11122e12184c0381e97d1518385a81aaca401f2a008e0c152112adf21b30a91cd9c2c394cb096639d3b14f354e47ffe78415ad72fe91d83931433b392db775e17dc7827b4dc3af37c095e1bb5987b46275";

    #[test]
    fn sealed_replay_matches_python_crosscheck() {
        let keys = keys();
        let payload = payload();
        let sealed = seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 3, &payload).unwrap();

        assert_hex(&sealed, EXPECTED_REPLAY, "replay");
        assert_eq!(sealed.len(), 12 + 147);
        assert_eq!(sealed.len(), MAX_PACKET);

        // The header: magic, version 1 and kind 5, depot, epoch, tag.
        assert_hex(&sealed[..12], "6b15010203043412deadbeef", "header");

        let opened = open_replay(&keys, &sealed, &[pinned_prefix()]).unwrap();
        assert_eq!(opened, payload);
    }

    #[test]
    fn a_replay_carries_no_mac() {
        // The payload is 147 bytes, so the packet is exactly header plus
        // payload ciphertext: there are no 8 bytes after it that could be a
        // MAC, and opening recovers the payload.
        let keys = keys();
        let payload = payload();
        let sealed = seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 0, &payload).unwrap();
        assert_eq!(sealed.len(), 12 + payload.len());
        assert!(!LinkKind::Replay.has_mac());
        assert_eq!(
            open_replay(&keys, &sealed, &[pinned_prefix()]).unwrap(),
            payload
        );
    }

    #[test]
    fn open_tries_every_reply_number() {
        let keys = keys();
        let payload = payload();
        for index in 0..=MAX_INDEX {
            let sealed =
                seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, index, &payload).unwrap();
            assert_eq!(
                open_replay(&keys, &sealed, &[pinned_prefix()]).unwrap(),
                payload,
                "index {index}"
            );
        }
        // A number no member searches is refused on sealing.
        assert_eq!(
            seal_replay(
                &keys,
                TEST_DEPOT,
                TEST_EPOCH,
                TEST_TAG,
                MAX_INDEX + 1,
                &payload
            ),
            Err(Error::Invalid("replay index"))
        );
    }

    #[test]
    fn a_payload_matching_no_wanted_prefix_is_refused() {
        let keys = keys();
        let sealed = seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 0, &payload()).unwrap();

        // Another prefix, an empty list, and the right hash behind a wrong
        // prefix byte.
        for wanted in [
            &[Prefix([0x00, 0x00, 0x00, 0x00])][..],
            &[][..],
            &[Prefix([0xe1, 0x0f, 0xdd, 0xa6])][..],
        ] {
            assert_eq!(
                open_replay(&keys, &sealed, wanted),
                Err(Error::Invalid("replay payload hash"))
            );
        }

        // The right prefix among several is enough.
        let wanted = [Prefix([0; 4]), Prefix([0xff; 4]), pinned_prefix()];
        assert_eq!(open_replay(&keys, &sealed, &wanted).unwrap(), payload());
    }

    #[test]
    fn another_payload_matches_only_its_own_prefix() {
        let keys = keys();
        let other: Vec<u8, 184> = (0..147u16).map(|i| 0xff - i as u8).collect();
        let sealed = seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 0, &other).unwrap();

        let other_prefix = packet_hash(PT_GRP_DATA, &other).prefix();
        assert_ne!(other_prefix, pinned_prefix());
        assert_eq!(open_replay(&keys, &sealed, &[other_prefix]).unwrap(), other);
        assert_eq!(
            open_replay(&keys, &sealed, &[pinned_prefix()]),
            Err(Error::Invalid("replay payload hash"))
        );
    }

    #[test]
    fn payloads_over_147_bytes_are_refused() {
        let keys = keys();
        let over: Vec<u8, 184> = (0..148u16).map(|i| i as u8).collect();
        assert_eq!(
            seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 0, &over),
            Err(Error::TooLong)
        );
        assert_eq!(
            seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 0, &payload())
                .unwrap()
                .len(),
            159
        );

        // A sealed replay over the limit, built without the payload check,
        // is refused before decryption.
        let hdr = LinkHeader {
            kind: LinkKind::Replay,
            depot: TEST_DEPOT,
            epoch: TEST_EPOCH,
            n: TEST_TAG,
        };
        let sealed = seal(&keys, &hdr, 0, &over, false, 0).unwrap();
        assert_eq!(
            open_replay(&keys, &sealed, &[pinned_prefix()]),
            Err(Error::TooLong)
        );
    }

    #[test]
    fn open_refuses_other_link_kinds() {
        let keys = keys();
        let hdr = LinkHeader {
            kind: LinkKind::Status,
            depot: TEST_DEPOT,
            epoch: TEST_EPOCH,
            n: TEST_TAG,
        };
        let sealed = seal(&keys, &hdr, 0, &[0u8; 8], true, 0).unwrap();
        assert_eq!(
            open_replay(&keys, &sealed, &[pinned_prefix()]),
            Err(Error::Invalid("link kind is not a replay"))
        );
    }

    #[test]
    fn every_truncation_is_an_error() {
        let keys = keys();
        let sealed = seal_replay(&keys, TEST_DEPOT, TEST_EPOCH, TEST_TAG, 3, &payload()).unwrap();
        for len in 0..sealed.len() {
            assert!(
                open_replay(&keys, &sealed[..len], &[pinned_prefix()]).is_err(),
                "length {len}"
            );
        }
    }

    #[test]
    fn constants_match_the_wire_format() {
        assert_eq!(MAX_PAYLOAD, 147);
        assert_eq!(MAX_PACKET, 159);
        assert_eq!(MAX_INDEX, 16);
    }
}

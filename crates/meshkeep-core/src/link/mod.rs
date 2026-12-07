//! Link packets: depot traffic on `RAW_CUSTOM` (wire format section 5).
//!
//! A link packet is `magic (1) || version and kind (1) || depot ID (4) ||
//! store epoch (2) || N (4) || body (b) || MAC (8)`. The body is AES-128-CTR
//! under K_lenc(D); the MAC is the first 8 bytes of
//! HMAC-SHA256(K_lmac(D), everything before it) and is absent on replays and
//! push symbols. [`peek`] reads the clear header without keys, so a depot
//! serving several channels can try each channel's link keys and let the MAC
//! say which one it was.
//!
//! Members and depots exchange these packets along a path or zero-hop. Stock
//! firmware forwards a link packet hop by hop and never floods it (wire
//! format section 5).

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::Error;
use crate::keys::LinkKeys;
use crate::types::{DepotId, StoreEpoch};

pub mod announce;
pub mod list;
pub mod status;

pub use announce::Announce;
pub use list::List;
pub use status::{Status, StatusCode};

type HmacSha256 = Hmac<Sha256>;
type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// First byte of every link packet.
///
/// `RAW_CUSTOM` has no allocation scheme, so other applications may use 0x6B
/// too; MACs and hash checks reject anything that is not ours.
pub const MAGIC: u8 = 0x6B;

/// Version 1, in bits 7-4 of byte 1.
const VERSION: u8 = 1;

/// Clear header bytes: magic, version and kind, depot ID, store epoch and N.
const HEADER_LEN: usize = 12;

/// MAC bytes at the end of a MACed packet.
const MAC_LEN: usize = 8;

/// Longest link packet: one `RAW_CUSTOM` payload, MeshCore's 184-byte
/// `MAX_PACKET_PAYLOAD`.
const MAX_PACKET: usize = 184;

/// Longest body [`open`] returns: everything a packet can carry when it has
/// no MAC.
pub const MAX_BODY: usize = MAX_PACKET - HEADER_LEN;

/// The link kind in bits 3-0 of byte 1.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkKind {
    Announce = 1,
    Request = 2,
    Status = 3,
    List = 4,
    Replay = 5,
    Batch = 6,
    PushSymbol = 7,
}

impl LinkKind {
    fn from_nibble(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Announce),
            2 => Some(Self::Request),
            3 => Some(Self::Status),
            4 => Some(Self::List),
            5 => Some(Self::Replay),
            6 => Some(Self::Batch),
            7 => Some(Self::PushSymbol),
            _ => None,
        }
    }

    /// True for kinds that carry a MAC. Replays and push symbols carry none:
    /// their content is checked by the packet hash it must match, then by the
    /// outer MAC and inner tag.
    pub fn has_mac(self) -> bool {
        !matches!(self, Self::Replay | Self::PushSymbol)
    }
}

/// The clear header of a link packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LinkHeader {
    pub kind: LinkKind,
    pub depot: DepotId,
    pub epoch: StoreEpoch,
    /// Send counter, request tag, or batch ID and ESI, by kind. Kept as the
    /// bytes on air so every kind reads the same field.
    pub n: [u8; 4],
}

/// Reads the clear header without keys, so a depot or member can pick the
/// channel's keys to try.
///
/// An unknown link kind or a version other than 1 is an error, never a panic.
pub fn peek(bytes: &[u8]) -> Result<LinkHeader, Error> {
    parse_header(bytes)
}

/// Seals one link packet: clear header, encrypted body and, when
/// `with_mac`, the MAC.
///
/// `index` is the reply number for replays and 0 for every other kind. It
/// enters the counter block only, so it is not on air.
pub fn seal(
    keys: &LinkKeys,
    hdr: &LinkHeader,
    index: u8,
    body: &[u8],
    with_mac: bool,
) -> Result<heapless::Vec<u8, MAX_PACKET>, Error> {
    let total = HEADER_LEN + body.len() + if with_mac { MAC_LEN } else { 0 };
    if total > MAX_PACKET {
        return Err(Error::TooLong);
    }

    let mut out = heapless::Vec::<u8, MAX_PACKET>::new();
    // The capacity is 184 and `total` was checked above.
    out.push(MAGIC).unwrap();
    out.push(version_and_kind(hdr.kind)).unwrap();
    out.extend_from_slice(&hdr.depot.0).unwrap();
    out.extend_from_slice(&hdr.epoch.0.to_le_bytes()).unwrap();
    out.extend_from_slice(&hdr.n).unwrap();
    let body_at = out.len();
    out.extend_from_slice(body).unwrap();

    apply_ctr(keys, &counter_block(hdr, index), &mut out[body_at..]);

    if with_mac {
        let mac = mac(keys, &out);
        out.extend_from_slice(&mac).unwrap();
    }
    Ok(out)
}

/// Opens one link packet: checks the MAC in constant time when the kind has
/// one, then the magic and version, then decrypts the body.
///
/// The header comes back with the body so the caller can dispatch on the
/// kind. Whether a kind carries a MAC is the caller's to know, which is why
/// `with_mac` is passed rather than read from the header: a flip of the kind
/// byte must fail the MAC, not change how the packet is parsed.
pub fn open(
    keys: &LinkKeys,
    bytes: &[u8],
    index: u8,
    with_mac: bool,
) -> Result<(LinkHeader, heapless::Vec<u8, MAX_BODY>), Error> {
    if bytes.len() > MAX_PACKET {
        return Err(Error::TooLong);
    }
    if bytes.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }

    let body_end = if with_mac {
        if bytes.len() < HEADER_LEN + MAC_LEN {
            return Err(Error::Truncated);
        }
        let (covered, got) = bytes.split_at(bytes.len() - MAC_LEN);
        if !bool::from(got.ct_eq(&mac(keys, covered))) {
            return Err(Error::BadMac);
        }
        covered.len()
    } else {
        bytes.len()
    };

    let hdr = parse_header(&bytes[..HEADER_LEN])?;

    let mut body = heapless::Vec::<u8, MAX_BODY>::new();
    body.extend_from_slice(&bytes[HEADER_LEN..body_end])
        .map_err(|_| Error::TooLong)?;
    apply_ctr(keys, &counter_block(&hdr, index), &mut body);
    Ok((hdr, body))
}

/// The AES-128-CTR initial counter block (wire format section 5, "Common
/// layout"): `depot ID (4) || store epoch (2) || N (4) || version and kind
/// (1) || index (1) || block counter (4, big-endian, from 0)`.
///
/// Byte 10 is the whole of packet byte 1, as byte 10 of an inner record's
/// counter block is the whole of its version and kind byte (wire format
/// section 3, "Body encryption").
pub fn counter_block(hdr: &LinkHeader, index: u8) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..4].copy_from_slice(&hdr.depot.0);
    block[4..6].copy_from_slice(&hdr.epoch.0.to_le_bytes());
    block[6..10].copy_from_slice(&hdr.n);
    block[10] = version_and_kind(hdr.kind);
    block[11] = index;
    // Bytes 12-15 stay zero; the cipher increments them big-endian.
    block
}

fn parse_header(bytes: &[u8]) -> Result<LinkHeader, Error> {
    if bytes.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if bytes[0] != MAGIC {
        return Err(Error::Invalid("link magic"));
    }
    let first = bytes[1];
    if first >> 4 != VERSION {
        return Err(Error::UnknownVersion);
    }
    let kind = LinkKind::from_nibble(first & 0x0f).ok_or(Error::UnknownKind)?;
    Ok(LinkHeader {
        kind,
        depot: DepotId([bytes[2], bytes[3], bytes[4], bytes[5]]),
        epoch: StoreEpoch(u16::from_le_bytes([bytes[6], bytes[7]])),
        n: [bytes[8], bytes[9], bytes[10], bytes[11]],
    })
}

fn version_and_kind(kind: LinkKind) -> u8 {
    (VERSION << 4) | (kind as u8)
}

fn apply_ctr(keys: &LinkKeys, block: &[u8; 16], data: &mut [u8]) {
    let mut cipher = Aes128Ctr::new(&keys.enc.into(), &(*block).into());
    cipher.apply_keystream(data);
}

/// `HMAC-SHA256(K_lmac(D), bytes before it)[0..8]`.
fn mac(keys: &LinkKeys, covered: &[u8]) -> [u8; MAC_LEN] {
    let mut h =
        <HmacSha256 as Mac>::new_from_slice(&keys.mac).expect("HMAC accepts any key length");
    h.update(covered);
    let digest = h.finalize().into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&digest[..MAC_LEN]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;
    use crate::link::announce::Announce;
    use crate::link::list::List;
    use crate::link::status::Status;
    use crate::types::{Path, Prefix};

    const TEST_SECRET: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const TEST_DEPOT: DepotId = DepotId([0x01, 0x02, 0x03, 0x04]);
    const TEST_EPOCH: StoreEpoch = StoreEpoch(0x1234);

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn link_keys() -> LinkKeys {
        crate::keys::MemberKeys::derive(&ChannelSecret(TEST_SECRET)).link(TEST_DEPOT)
    }

    fn header(kind: LinkKind) -> LinkHeader {
        LinkHeader {
            kind,
            depot: TEST_DEPOT,
            epoch: TEST_EPOCH,
            n: 7u32.to_le_bytes(),
        }
    }

    fn sample_announce() -> Announce {
        let mut prefixes = heapless::Vec::new();
        prefixes.push(Prefix([0x01, 0x02, 0x03, 0x04])).unwrap();
        prefixes.push(Prefix([0x05, 0x06, 0x07, 0x08])).unwrap();
        Announce {
            oldest_age: 3,
            held: 2,
            newest_index: 0x0102_0304,
            fingerprint: 0xdead_beef,
            via: Path::from_wire(0x42, &[0xa1, 0xa2, 0xb1, 0xb2]).unwrap(),
            prefixes,
        }
    }

    fn sample_status() -> Status {
        Status {
            send_counter: 0x0a0b_0c0d,
            code: StatusCode::Done,
            n: 8,
            bitmap: 0x00ff,
        }
    }

    fn sample_list() -> List {
        let mut prefixes = heapless::Vec::new();
        prefixes.push(Prefix([0xaa, 0xaa, 0xbb, 0xbb])).unwrap();
        prefixes.push(Prefix([0xcc, 0xcc, 0xdd, 0xdd])).unwrap();
        prefixes.push(Prefix([0xee, 0xee, 0xff, 0xff])).unwrap();
        List {
            more: true,
            through: 0x20,
            prefixes,
        }
    }

    #[test]
    fn constants_match_the_wire_format() {
        assert_eq!(MAGIC, 0x6b);
        assert_eq!(VERSION, 1);
        assert_eq!(MAX_BODY, 172);
        assert_eq!(LinkKind::Announce as u8, 1);
        assert_eq!(LinkKind::Request as u8, 2);
        assert_eq!(LinkKind::Status as u8, 3);
        assert_eq!(LinkKind::List as u8, 4);
        assert_eq!(LinkKind::Replay as u8, 5);
        assert_eq!(LinkKind::Batch as u8, 6);
        assert_eq!(LinkKind::PushSymbol as u8, 7);
    }

    #[test]
    fn only_replay_and_push_symbol_lack_a_mac() {
        for kind in [
            LinkKind::Announce,
            LinkKind::Request,
            LinkKind::Status,
            LinkKind::List,
            LinkKind::Batch,
        ] {
            assert!(kind.has_mac(), "{kind:?}");
        }
        assert!(!LinkKind::Replay.has_mac());
        assert!(!LinkKind::PushSymbol.has_mac());
    }

    // Expected values from tools/crosscheck/link.py (AES-CTR from the
    // cryptography package; HKDF and HMAC from hmac and hashlib).
    #[test]
    fn counter_block_matches_python_crosscheck() {
        assert_eq!(
            counter_block(&header(LinkKind::Announce), 0),
            hex::<16>("01020304341207000000110000000000")
        );
        assert_eq!(
            counter_block(&header(LinkKind::Status), 0),
            hex::<16>("01020304341207000000130000000000")
        );
        // A replay sets the index to its reply number.
        assert_eq!(
            counter_block(&header(LinkKind::Replay), 5),
            hex::<16>("01020304341207000000150500000000")
        );
    }

    #[test]
    fn sealed_announce_matches_python_crosscheck() {
        let keys = link_keys();
        let hdr = header(LinkKind::Announce);
        let body = sample_announce().encode_body();
        assert_eq!(
            body.as_slice(),
            hex::<26>("0300020004030201efbeadde42a1a2b1b2020102030405060708")
        );

        let sealed = seal(&keys, &hdr, 0, &body, true).unwrap();
        assert_eq!(
            sealed.as_slice(),
            hex::<46>(
                "6b11010203043412070000005e702f73bb2c6a68ff7c372225c025e41f2a77\
                 e22e48f98d478d1a74ceacaf621b78"
            )
        );

        let (opened, opened_body) = open(&keys, &sealed, 0, true).unwrap();
        assert_eq!(opened, hdr);
        assert_eq!(opened_body.as_slice(), body.as_slice());
        assert_eq!(
            Announce::decode_body(&opened_body).unwrap(),
            sample_announce()
        );
    }

    #[test]
    fn sealed_status_and_list_match_python_crosscheck() {
        let keys = link_keys();

        let status = sample_status();
        let status_body = status.encode_body();
        let sealed = seal(&keys, &header(LinkKind::Status), 0, &status_body, true).unwrap();
        assert_eq!(
            sealed.as_slice(),
            hex::<28>("6b130102030434120700000063571ff84dfd9098f01b342189a0a255")
        );
        assert_eq!(sealed.len(), 28);
        let (_, opened) = open(&keys, &sealed, 0, true).unwrap();
        assert_eq!(Status::decode_body(&opened).unwrap(), status);

        let list = sample_list();
        let list_body = list.encode_body();
        let sealed = seal(&keys, &header(LinkKind::List), 0, &list_body, true).unwrap();
        assert_eq!(
            sealed.as_slice(),
            hex::<38>(
                "6b14010203043412070000002d6cba1b5e78167fe40fe2679308bfc9f304059bf29\
                 19be20cdb"
            )
        );
        let (_, opened) = open(&keys, &sealed, 0, true).unwrap();
        assert_eq!(List::decode_body(&opened).unwrap(), list);
    }

    #[test]
    fn sealed_replay_matches_python_crosscheck_and_has_no_mac() {
        let keys = link_keys();
        let payload: heapless::Vec<u8, 147> = (0..147u16).map(|i| i as u8).collect();
        let sealed = seal(&keys, &header(LinkKind::Replay), 5, &payload, false).unwrap();
        // Body is the stored payload, exactly as heard.
        assert_eq!(sealed.len(), HEADER_LEN + 147);
        assert_eq!(&sealed[..12], &hex::<12>("6b1501020304341207000000"));

        let (hdr, body) = open(&keys, &sealed, 5, false).unwrap();
        assert_eq!(hdr.kind, LinkKind::Replay);
        assert_eq!(body.as_slice(), payload.as_slice());
    }

    #[test]
    fn round_trip_every_kind() {
        let keys = link_keys();
        let cases = [
            (LinkKind::Announce, sample_announce().encode_body(), true, 0),
            (LinkKind::Status, sample_status().encode_body(), true, 0),
            (LinkKind::List, sample_list().encode_body(), true, 0),
            (
                LinkKind::Replay,
                (0..147u16)
                    .map(|i| i as u8)
                    .collect::<heapless::Vec<u8, 172>>(),
                false,
                5,
            ),
            (
                LinkKind::PushSymbol,
                (0..149u16)
                    .map(|i| i as u8)
                    .collect::<heapless::Vec<u8, 172>>(),
                false,
                0,
            ),
        ];
        for (kind, body, with_mac, index) in cases {
            let sealed = seal(&keys, &header(kind), index, &body, with_mac).unwrap();
            let (hdr, opened) = open(&keys, &sealed, index, with_mac).unwrap();
            assert_eq!(hdr, header(kind));
            assert_eq!(opened.as_slice(), body.as_slice(), "{kind:?}");
        }
    }

    #[test]
    fn every_flipped_byte_fails_the_mac() {
        let keys = link_keys();
        for (kind, body) in [
            (LinkKind::Announce, sample_announce().encode_body()),
            (LinkKind::Status, sample_status().encode_body()),
            (LinkKind::List, sample_list().encode_body()),
        ] {
            let sealed = seal(&keys, &header(kind), 0, &body, true).unwrap();
            for pos in 0..sealed.len() {
                let mut damaged = sealed.clone();
                damaged[pos] ^= 0x01;
                assert_eq!(
                    open(&keys, &damaged, 0, true),
                    Err(Error::BadMac),
                    "{kind:?} byte {pos}"
                );
            }
        }
    }

    #[test]
    fn truncated_packets_of_every_length_are_refused() {
        let keys = link_keys();
        for (kind, body) in [
            (LinkKind::Announce, sample_announce().encode_body()),
            (LinkKind::Status, sample_status().encode_body()),
            (LinkKind::List, sample_list().encode_body()),
        ] {
            let sealed = seal(&keys, &header(kind), 0, &body, true).unwrap();
            for len in 0..sealed.len() {
                assert!(
                    open(&keys, &sealed[..len], 0, true).is_err(),
                    "{kind:?} length {len}"
                );
            }
        }
    }

    #[test]
    fn unknown_kinds_and_versions_are_errors() {
        let keys = link_keys();
        let sealed = seal(
            &keys,
            &header(LinkKind::Status),
            0,
            &sample_status().encode_body(),
            true,
        )
        .unwrap();

        // Kind nibbles 0 and 8 to 15 are not link kinds.
        for nibble in [0u8, 8, 9, 15] {
            let mut bytes = sealed.clone();
            bytes[1] = (VERSION << 4) | nibble;
            assert_eq!(peek(&bytes), Err(Error::UnknownKind), "nibble {nibble}");
            assert_eq!(open(&keys, &bytes, 0, true), Err(Error::BadMac));

            // With a MAC that covers the unknown kind, open still refuses it.
            let fixed = mac(&keys, &bytes[..bytes.len() - MAC_LEN]);
            let len = bytes.len();
            bytes[len - MAC_LEN..].copy_from_slice(&fixed);
            assert_eq!(open(&keys, &bytes, 0, true), Err(Error::UnknownKind));
        }

        // Version 2 is refused by peek, and by open once its MAC checks.
        let mut bytes = sealed.clone();
        bytes[1] = (2 << 4) | LinkKind::Status as u8;
        let fixed = mac(&keys, &bytes[..bytes.len() - MAC_LEN]);
        let len = bytes.len();
        bytes[len - MAC_LEN..].copy_from_slice(&fixed);
        assert_eq!(peek(&bytes), Err(Error::UnknownVersion));
        assert_eq!(open(&keys, &bytes, 0, true), Err(Error::UnknownVersion));

        // Another magic byte is not a link packet.
        let mut bytes = sealed.clone();
        bytes[0] ^= 0xff;
        assert!(matches!(peek(&bytes), Err(Error::Invalid("link magic"))));
    }

    #[test]
    fn peek_never_panics_on_short_input() {
        for len in 0..12 {
            assert_eq!(peek(&[0x6b; 11][..len]), Err(Error::Truncated));
        }
        assert!(peek(&hex::<12>("6b1101020304341207000000")).is_ok());
    }

    #[test]
    fn open_refuses_another_depots_keys() {
        let other = crate::keys::MemberKeys::derive(&ChannelSecret([0xff; 16]))
            .link(DepotId([0x09, 0x09, 0x09, 0x09]));
        let keys = link_keys();
        let sealed = seal(
            &keys,
            &header(LinkKind::Status),
            0,
            &sample_status().encode_body(),
            true,
        )
        .unwrap();
        assert_eq!(open(&other, &sealed, 0, true), Err(Error::BadMac));
    }

    #[test]
    fn seal_refuses_bodies_over_the_packet_limit() {
        let keys = link_keys();
        let hdr = header(LinkKind::Replay);

        // 184 - 12 = 172 without a MAC, 164 with one.
        assert!(seal(&keys, &hdr, 0, &[0u8; 172], false).is_ok());
        assert_eq!(
            seal(&keys, &hdr, 0, &[0u8; 173], false),
            Err(Error::TooLong)
        );
        assert!(seal(&keys, &hdr, 0, &[0u8; 164], true).is_ok());
        assert_eq!(seal(&keys, &hdr, 0, &[0u8; 165], true), Err(Error::TooLong));

        // open refuses a packet longer than a RAW_CUSTOM payload.
        let mut over = heapless::Vec::<u8, 208>::new();
        over.extend_from_slice(&[0x6b; 185]).unwrap();
        assert_eq!(open(&keys, &over, 0, false), Err(Error::TooLong));
    }
}

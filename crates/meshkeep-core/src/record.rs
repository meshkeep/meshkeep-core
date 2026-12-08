//! Inner records: fixed header, body encryption, tag and kinds (wire format
//! section 3).
//!
//! A record is `fixed header (16) || kind header || body || tag (8)`. Text
//! (kind 1) and invite update (kind 3) have no kind header. The body is
//! AES-128-CTR under K_enc; the tag is the first 8 bytes of HMAC-SHA256 under
//! K_mac over everything before it, with the attempt byte set to zero.

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::Error;
use crate::keys::MemberKeys;
use crate::types::DepotId;

type HmacSha256 = Hmac<Sha256>;
type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// Bytes 0-15 keep this layout in every version and kind.
const HEADER_LEN: usize = 16;
/// Tag bytes at the end of every record.
const TAG_LEN: usize = 8;
/// Longest inner record D (wire format section 0, "Data budget").
const MAX_RECORD: usize = 125;
/// Longest text body: 125 minus the header and tag.
const MAX_TEXT: usize = MAX_RECORD - HEADER_LEN - TAG_LEN;
/// Kind header of a coded symbol: F (2), ESI (1) and digest (8).
const CODED_HEADER: usize = 11;
/// Bytes of one coded symbol: T (wire format section 3, "Coded symbol").
const CODED_SYMBOL: usize = MAX_RECORD - HEADER_LEN - CODED_HEADER - TAG_LEN;
/// Largest object F of a coded message: 1 content type byte and 359 of text.
const MAX_CODED_OBJECT: u16 = 360;
/// Smallest coded object: 102 bytes of text and the content type. Shorter
/// texts are one packet.
const MIN_CODED_OBJECT: u16 = 103;
/// Most depots an invite update names.
const MAX_DEPOTS: usize = 8;
/// Invite update bytes before its depot IDs: invite version (2), valid until
/// (4) and depot count (1).
const INVITE_UPDATE_FIXED: usize = 7;

const VERSION: u8 = 1;
const KIND_TEXT: u8 = 1;
const KIND_CODED: u8 = 2;
const KIND_INVITE_UPDATE: u8 = 3;

/// Bytes 0-15 of any record, whatever its version and kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecordHeader {
    /// Bits 7-4 of byte 0.
    pub version: u8,
    /// Bits 3-0 of byte 0.
    pub kind: u8,
    /// 0 on the flood, a new value per resend. Not covered by the tag or
    /// the counter block.
    pub attempt: u8,
    /// First 4 bytes of the sender's MeshCore public key.
    pub sender_prefix: [u8; 4],
    /// Random, chosen when the sender creates its counter.
    pub sender_epoch: u16,
    /// Per (sender client, channel), from 0 in each epoch.
    pub sequence: u32,
    /// The sender's clock, display only.
    pub timestamp: u32,
}

impl RecordHeader {
    /// Parses the fixed header of a record. Any version and kind is accepted:
    /// bytes 0-15 have the same layout in every version.
    ///
    /// A record is at least a fixed header and a tag.
    pub fn parse(record: &[u8]) -> Result<Self, Error> {
        if record.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::Truncated);
        }
        let first = record[0];
        Ok(Self {
            version: first >> 4,
            kind: first & 0x0f,
            attempt: record[1],
            sender_prefix: [record[2], record[3], record[4], record[5]],
            sender_epoch: u16::from_le_bytes([record[6], record[7]]),
            sequence: u32::from_le_bytes([record[8], record[9], record[10], record[11]]),
            timestamp: u32::from_le_bytes([record[12], record[13], record[14], record[15]]),
        })
    }
}

/// A new invite version carried on air, without the secret (wire format
/// section 9, "Invite update (inner kind 3)").
///
/// The invite codec's `InviteUpdate` carries the same content but lives
/// behind `alloc`; this type keeps the record layer `no_std`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InviteUpdate {
    pub invite_version: u16,
    pub valid_until: u32,
    pub depots: heapless::Vec<DepotId, MAX_DEPOTS>,
}

/// What a readable record carries.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Content {
    /// UTF-8 text, no terminator (kind 1).
    Text(heapless::String<MAX_TEXT>),
    /// An invite update (kind 3).
    InviteUpdate(InviteUpdate),
    /// One encoding symbol of a short long message (kind 2).
    Coded {
        /// Object length in bytes, at most 360.
        f: u16,
        /// Encoding symbol ID, the piece index.
        esi: u8,
        /// Object digest, the same in every piece.
        digest: [u8; 8],
        /// The decrypted symbol.
        symbol: [u8; CODED_SYMBOL],
    },
}

/// The result of opening a record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Opened {
    /// A record of this version and a kind it can read, with its tag checked.
    Known {
        hdr: RecordHeader,
        content: Content,
        tag: [u8; TAG_LEN],
    },
    /// A record of an unknown version or kind whose fixed header parses.
    /// Its stream and sequence are still available for gap detection.
    Unreadable { hdr: RecordHeader },
}

/// Builds a record: fixed header, encrypted body and tag.
///
/// The attempt byte is written as given but excluded from the tag and the
/// counter block, so every attempt has the same tag and body ciphertext.
pub fn build(
    keys: &MemberKeys,
    hdr: &RecordHeader,
    content: &Content,
) -> Result<heapless::Vec<u8, MAX_RECORD>, Error> {
    if hdr.version != VERSION {
        return Err(Error::UnknownVersion);
    }

    if let Content::Coded {
        f,
        esi,
        digest,
        symbol,
    } = content
    {
        if hdr.kind != KIND_CODED {
            return Err(Error::Invalid(
                "record header kind does not match the content",
            ));
        }
        return build_coded(keys, hdr, *f, *esi, digest, symbol);
    }

    let mut plaintext = heapless::Vec::<u8, MAX_TEXT>::new();
    match content {
        Content::Coded { .. } => return Err(Error::UnknownKind),
        Content::Text(text) => {
            if hdr.kind != KIND_TEXT {
                return Err(Error::Invalid(
                    "record header kind does not match the content",
                ));
            }
            plaintext
                .extend_from_slice(text.as_bytes())
                .map_err(|_| Error::TooLong)?;
        }
        Content::InviteUpdate(update) => {
            if hdr.kind != KIND_INVITE_UPDATE {
                return Err(Error::Invalid(
                    "record header kind does not match the content",
                ));
            }
            plaintext
                .extend_from_slice(&update.invite_version.to_le_bytes())
                .map_err(|_| Error::TooLong)?;
            plaintext
                .extend_from_slice(&update.valid_until.to_le_bytes())
                .map_err(|_| Error::TooLong)?;
            let count = u8::try_from(update.depots.len()).map_err(|_| Error::TooLong)?;
            plaintext.push(count).map_err(|_| Error::TooLong)?;
            for depot in &update.depots {
                plaintext
                    .extend_from_slice(&depot.0)
                    .map_err(|_| Error::TooLong)?;
            }
        }
    }
    build_body(keys, hdr, &plaintext)
}

/// Opens a record: parses the fixed header, then checks the tag in constant
/// time before using any field.
///
/// A version this code does not know cannot have its tag checked, so it is
/// [`Opened::Unreadable`] and its stream and sequence can still be used for
/// gap detection. Within version 1 the tag key is the same for every kind, so
/// an unknown kind is only reported as unreadable once its tag has checked.
pub fn open(keys: &MemberKeys, record: &[u8]) -> Result<Opened, Error> {
    let hdr = RecordHeader::parse(record)?;

    if hdr.version != VERSION {
        return Ok(Opened::Unreadable { hdr });
    }
    if record.len() > MAX_RECORD {
        return Err(Error::TooLong);
    }

    let tag_start = record.len() - TAG_LEN;
    let expected = tag(keys, &record[..tag_start]);
    let mut got = [0u8; TAG_LEN];
    got.copy_from_slice(&record[tag_start..]);
    if !bool::from(got.ct_eq(&expected)) {
        return Err(Error::BadTag);
    }

    if hdr.kind != KIND_TEXT && hdr.kind != KIND_INVITE_UPDATE && hdr.kind != KIND_CODED {
        // Wire format section 3, Kinds, says an unknown kind cannot have its
        // tag verified. Within version 1 the tag key is the same for every
        // kind, so checking it is possible and rejects corrupted kind bits;
        // an authentic unknown kind is still reported as unreadable.
        return Ok(Opened::Unreadable { hdr });
    }

    if hdr.kind == KIND_CODED {
        return open_coded(keys, &hdr, record, expected);
    }

    let mut plaintext = heapless::Vec::<u8, MAX_TEXT>::new();
    plaintext
        .extend_from_slice(&record[HEADER_LEN..tag_start])
        .map_err(|_| Error::TooLong)?;
    apply_ctr(keys, &counter_block(&hdr, 0), &mut plaintext);

    let content = match hdr.kind {
        KIND_TEXT => Content::Text(parse_text(&plaintext)?),
        KIND_INVITE_UPDATE => Content::InviteUpdate(parse_invite_update(&plaintext)?),
        // Checked above, so this cannot happen.
        _ => return Err(Error::UnknownKind),
    };
    Ok(Opened::Known {
        hdr,
        content,
        tag: expected,
    })
}

/// Sets byte 1. The attempt is not covered by the tag or the counter block.
///
/// The spec allows 0 to 15. Debug builds reject anything else; release builds
/// write the byte, since this function has no error channel.
pub fn set_attempt(record: &mut [u8], attempt: u8) {
    debug_assert!(attempt <= 15, "attempt is 0 to 15");
    if let Some(byte) = record.get_mut(1) {
        *byte = attempt;
    }
}

/// The AES-CTR initial counter block (wire format section 3, "Body
/// encryption"). Bytes 12-15 hold the block counter, big-endian, from 0.
///
/// `sub` is the ESI for coded symbols and 0 for every other kind.
pub fn counter_block(hdr: &RecordHeader, sub: u8) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..4].copy_from_slice(&hdr.sender_prefix);
    block[4..6].copy_from_slice(&hdr.sender_epoch.to_le_bytes());
    block[6..10].copy_from_slice(&hdr.sequence.to_le_bytes());
    block[10] = ((hdr.version & 0x0f) << 4) | (hdr.kind & 0x0f);
    block[11] = sub;
    // Bytes 12-15 stay zero; the cipher increments them big-endian.
    block
}

/// Builds a record from an unencrypted body. `build` uses this after
/// assembling the kind body; tests use it to make malformed records with a
/// valid tag.
fn build_body(
    keys: &MemberKeys,
    hdr: &RecordHeader,
    plaintext: &[u8],
) -> Result<heapless::Vec<u8, MAX_RECORD>, Error> {
    if plaintext.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }

    let mut record = heapless::Vec::<u8, MAX_RECORD>::new();
    record
        .push((hdr.version << 4) | hdr.kind)
        .map_err(|_| Error::TooLong)?;
    record.push(hdr.attempt).map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.sender_prefix)
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.sender_epoch.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.sequence.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.timestamp.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(plaintext)
        .map_err(|_| Error::TooLong)?;

    apply_ctr(keys, &counter_block(hdr, 0), &mut record[HEADER_LEN..]);

    let tag = tag(keys, &record);
    record.extend_from_slice(&tag).map_err(|_| Error::TooLong)?;
    Ok(record)
}

/// Kind 2: `fixed header || F (2) || ESI (1) || digest (8) || symbol (90) ||
/// tag`. Only the symbol is encrypted, with sub = ESI.
fn build_coded(
    keys: &MemberKeys,
    hdr: &RecordHeader,
    f: u16,
    esi: u8,
    digest: &[u8; 8],
    symbol: &[u8; CODED_SYMBOL],
) -> Result<heapless::Vec<u8, MAX_RECORD>, Error> {
    check_coded(f, esi)?;
    let mut record = heapless::Vec::<u8, MAX_RECORD>::new();
    record
        .push((hdr.version << 4) | hdr.kind)
        .map_err(|_| Error::TooLong)?;
    record.push(hdr.attempt).map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.sender_prefix)
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.sender_epoch.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.sequence.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&hdr.timestamp.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(&f.to_le_bytes())
        .map_err(|_| Error::TooLong)?;
    record.push(esi).map_err(|_| Error::TooLong)?;
    record
        .extend_from_slice(digest)
        .map_err(|_| Error::TooLong)?;
    let body_at = record.len();
    record
        .extend_from_slice(symbol)
        .map_err(|_| Error::TooLong)?;
    apply_ctr(keys, &counter_block(hdr, esi), &mut record[body_at..]);
    let tag = tag(keys, &record);
    record.extend_from_slice(&tag).map_err(|_| Error::TooLong)?;
    Ok(record)
}

/// F is 103 to 360 and ESI is 0 to K, where K is F divided by T, rounded up
/// (K source symbols and one repair symbol).
fn check_coded(f: u16, esi: u8) -> Result<(), Error> {
    if !(MIN_CODED_OBJECT..=MAX_CODED_OBJECT).contains(&f) {
        return Err(Error::Invalid("object length"));
    }
    if usize::from(esi) > usize::from(f).div_ceil(CODED_SYMBOL) {
        return Err(Error::Invalid("ESI beyond the repair symbol"));
    }
    Ok(())
}

/// Reads a kind 2 record whose tag has already been checked.
fn open_coded(
    keys: &MemberKeys,
    hdr: &RecordHeader,
    record: &[u8],
    tag: [u8; TAG_LEN],
) -> Result<Opened, Error> {
    if record.len() != MAX_RECORD {
        return Err(Error::BadLength);
    }
    let kh = &record[HEADER_LEN..HEADER_LEN + CODED_HEADER];
    let f = u16::from_le_bytes([kh[0], kh[1]]);
    let esi = kh[2];
    check_coded(f, esi)?;
    let mut digest = [0u8; 8];
    digest.copy_from_slice(&kh[3..11]);
    let mut symbol = [0u8; CODED_SYMBOL];
    symbol.copy_from_slice(&record[HEADER_LEN + CODED_HEADER..MAX_RECORD - TAG_LEN]);
    apply_ctr(keys, &counter_block(hdr, esi), &mut symbol);
    Ok(Opened::Known {
        hdr: *hdr,
        content: Content::Coded {
            f,
            esi,
            digest,
            symbol,
        },
        tag,
    })
}

fn apply_ctr(keys: &MemberKeys, block: &[u8; 16], data: &mut [u8]) {
    let mut cipher = Aes128Ctr::new(&keys.enc.into(), &(*block).into());
    cipher.apply_keystream(data);
}

/// `HMAC-SHA256(K_mac, record[0 .. len-8] with byte 1 set to 0)[0..8]`.
fn tag(keys: &MemberKeys, without_tag: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = HmacSha256::new_from_slice(&keys.mac).expect("HMAC accepts any key length");
    mac.update(&without_tag[..1]);
    mac.update(&[0u8]);
    mac.update(&without_tag[2..]);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&digest[..TAG_LEN]);
    out
}

fn parse_text(plaintext: &[u8]) -> Result<heapless::String<MAX_TEXT>, Error> {
    let text = core::str::from_utf8(plaintext).map_err(|_| Error::Invalid("text is not UTF-8"))?;
    let mut out = heapless::String::new();
    out.push_str(text).map_err(|_| Error::TooLong)?;
    Ok(out)
}

fn parse_invite_update(plaintext: &[u8]) -> Result<InviteUpdate, Error> {
    if plaintext.len() < INVITE_UPDATE_FIXED {
        return Err(Error::Truncated);
    }
    let invite_version = u16::from_le_bytes([plaintext[0], plaintext[1]]);
    let valid_until = u32::from_le_bytes([plaintext[2], plaintext[3], plaintext[4], plaintext[5]]);
    let count = plaintext[6] as usize;
    if count > MAX_DEPOTS {
        return Err(Error::Invalid("depot count"));
    }
    if plaintext.len() != INVITE_UPDATE_FIXED + 4 * count {
        return Err(Error::BadLength);
    }

    let mut depots = heapless::Vec::new();
    for i in 0..count {
        let at = INVITE_UPDATE_FIXED + 4 * i;
        depots
            .push(DepotId([
                plaintext[at],
                plaintext[at + 1],
                plaintext[at + 2],
                plaintext[at + 3],
            ]))
            .map_err(|_| Error::TooLong)?;
    }
    Ok(InviteUpdate {
        invite_version,
        valid_until,
        depots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;

    const TEST_PREFIX: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
    const TEST_EPOCH: u16 = 0x1234;
    const TEST_SEQUENCE: u32 = 7;
    const TEST_TIMESTAMP: u32 = 1_700_000_000;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn keys() -> MemberKeys {
        let mut secret = [0u8; 16];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = i as u8;
        }
        MemberKeys::derive(&ChannelSecret(secret))
    }

    fn text_header() -> RecordHeader {
        RecordHeader {
            version: 1,
            kind: KIND_TEXT,
            attempt: 0,
            sender_prefix: TEST_PREFIX,
            sender_epoch: TEST_EPOCH,
            sequence: TEST_SEQUENCE,
            timestamp: TEST_TIMESTAMP,
        }
    }

    fn invite_header() -> RecordHeader {
        RecordHeader {
            version: 1,
            kind: KIND_INVITE_UPDATE,
            attempt: 0,
            sender_prefix: [0xa1, 0xb2, 0xc3, 0xd4],
            sender_epoch: 0xabcd,
            sequence: 8,
            timestamp: TEST_TIMESTAMP,
        }
    }

    fn text(s: &str) -> Content {
        let mut out = heapless::String::new();
        out.push_str(s).unwrap();
        Content::Text(out)
    }

    fn text_of_bytes(n: usize) -> Content {
        let mut out = heapless::String::new();
        for _ in 0..n {
            out.push('x').unwrap();
        }
        Content::Text(out)
    }

    fn sample_invite() -> InviteUpdate {
        let mut depots = heapless::Vec::new();
        depots.push(DepotId([1, 2, 3, 4])).unwrap();
        depots.push(DepotId([5, 6, 7, 8])).unwrap();
        InviteUpdate {
            invite_version: 4,
            valid_until: 1_800_086_400,
            depots,
        }
    }

    fn built(keys: &MemberKeys, hdr: &RecordHeader, content: &Content) -> heapless::Vec<u8, 125> {
        build(keys, hdr, content).unwrap()
    }

    #[test]
    fn header_parses_every_field_of_a_record() {
        let keys = keys();
        let record = built(&keys, &text_header(), &text("Hello"));
        let hdr = RecordHeader::parse(&record).unwrap();

        assert_eq!(hdr, text_header());
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.kind, KIND_TEXT);
        assert_eq!(hdr.attempt, 0);
        assert_eq!(hdr.sender_prefix, TEST_PREFIX);
        assert_eq!(hdr.sender_epoch, TEST_EPOCH);
        assert_eq!(hdr.sequence, TEST_SEQUENCE);
        assert_eq!(hdr.timestamp, TEST_TIMESTAMP);
    }

    #[test]
    fn header_parse_rejects_a_record_shorter_than_header_and_tag() {
        assert_eq!(RecordHeader::parse(&[]), Err(Error::Truncated));
        assert_eq!(RecordHeader::parse(&[0; 23]), Err(Error::Truncated));
        assert!(RecordHeader::parse(&[0; 24]).is_ok());
    }

    // Expected values from tools/crosscheck/record.py (AES-CTR from the
    // cryptography package; HKDF and HMAC from hmac and hashlib).
    #[test]
    fn counter_block_matches_python_crosscheck() {
        let hdr = text_header();
        assert_eq!(
            counter_block(&hdr, 0),
            hex::<16>("11223344341207000000110000000000")
        );
        assert_eq!(
            counter_block(&invite_header(), 0),
            hex::<16>("a1b2c3d4cdab08000000130000000000")
        );
        // A coded symbol sets sub to its ESI; the block counter stays zero.
        assert_eq!(
            counter_block(&hdr, 5),
            hex::<16>("11223344341207000000110500000000")
        );
    }

    #[test]
    fn text_record_matches_python_crosscheck() {
        let keys = keys();
        let record = built(&keys, &text_header(), &text("Meshkeep test message"));
        assert_eq!(
            record.as_slice(),
            hex::<45>(
                "11001122334434120700000000f153655ec0c5b8d94426ee37b43fc109ad71cb103db5747353c9644662cfb265"
            )
        );

        match open(&keys, &record).unwrap() {
            Opened::Known { hdr, content, tag } => {
                assert_eq!(hdr, text_header());
                assert_eq!(content, text("Meshkeep test message"));
                assert_eq!(tag, hex::<8>("53c9644662cfb265"));
            }
            other => panic!("expected a readable record, got {other:?}"),
        }
    }

    #[test]
    fn invite_update_record_matches_python_crosscheck() {
        let keys = keys();
        let record = built(
            &keys,
            &invite_header(),
            &Content::InviteUpdate(sample_invite()),
        );
        assert_eq!(
            record.as_slice(),
            hex::<39>(
                "1300a1b2c3d4cdab0800000000f1536558c1674c090256fc0e4e181d71c28d49bcfa691d6d7b6e"
            )
        );

        match open(&keys, &record).unwrap() {
            Opened::Known { hdr, content, tag } => {
                assert_eq!(hdr, invite_header());
                assert_eq!(content, Content::InviteUpdate(sample_invite()));
                assert_eq!(tag, hex::<8>("49bcfa691d6d7b6e"));
            }
            other => panic!("expected a readable record, got {other:?}"),
        }
    }

    #[test]
    fn text_round_trips_at_both_limits() {
        let keys = keys();
        for len in [0, 101] {
            let content = text_of_bytes(len);
            let record = built(&keys, &text_header(), &content);
            assert_eq!(record.len(), HEADER_LEN + len + TAG_LEN);
            assert_eq!(record.len(), if len == 101 { 125 } else { 24 });

            match open(&keys, &record).unwrap() {
                Opened::Known {
                    hdr,
                    content: opened,
                    tag,
                } => {
                    assert_eq!(hdr, text_header());
                    assert_eq!(opened, content);
                    assert_eq!(tag, record[record.len() - TAG_LEN..]);
                }
                other => panic!("expected a readable record, got {other:?}"),
            }
        }
    }

    #[test]
    fn text_over_101_bytes_is_too_long() {
        let keys = keys();
        let long = [b'x'; 102];
        assert_eq!(
            build_body(&keys, &text_header(), &long),
            Err(Error::TooLong)
        );

        // A record of 126 bytes is longer than D, and open refuses it before
        // it looks at the tag.
        let record = built(&keys, &text_header(), &text_of_bytes(101));
        let mut over = heapless::Vec::<u8, 128>::new();
        over.extend_from_slice(&record).unwrap();
        over.push(0).unwrap();
        assert_eq!(open(&keys, &over), Err(Error::TooLong));
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let keys = keys();
        for body in [&[0xff, 0xfe][..], &[b'o', b'k', 0x80][..]] {
            let record = build_body(&keys, &text_header(), body).unwrap();
            assert!(matches!(
                open(&keys, &record),
                Err(Error::Invalid("text is not UTF-8"))
            ));
        }
    }

    #[test]
    fn attempts_share_tag_and_body_ciphertext() {
        let keys = keys();
        let hdr = text_header();
        let attempt_0 = built(&keys, &hdr, &text("Hello"));

        let mut hdr_7 = hdr;
        hdr_7.attempt = 7;
        let attempt_7 = built(&keys, &hdr_7, &text("Hello"));

        // Build writes the attempt but excludes it from the tag and the
        // counter block, so every byte from offset 2 is identical.
        assert_eq!(attempt_0.len(), attempt_7.len());
        assert_eq!(attempt_0[0], attempt_7[0]);
        assert_eq!(attempt_0[1], 0);
        assert_eq!(attempt_7[1], 7);
        assert_eq!(&attempt_0[2..], &attempt_7[2..]);

        let mut patched = attempt_0.clone();
        set_attempt(&mut patched, 7);
        assert_eq!(patched, attempt_7);

        let opened_0 = open(&keys, &attempt_0).unwrap();
        let opened_7 = open(&keys, &attempt_7).unwrap();
        match (opened_0, opened_7) {
            (
                Opened::Known {
                    content: c0,
                    tag: t0,
                    ..
                },
                Opened::Known {
                    hdr,
                    content: c7,
                    tag: t7,
                },
            ) => {
                assert_eq!(hdr.attempt, 7);
                assert_eq!(c0, c7);
                assert_eq!(t0, t7);
            }
            other => panic!("expected two readable records, got {other:?}"),
        }
    }

    #[test]
    fn set_attempt_tolerates_short_slices() {
        let mut empty = [0u8; 0];
        set_attempt(&mut empty, 7);
        let mut one = [0u8; 1];
        set_attempt(&mut one, 7);
        assert_eq!(one, [0]);
    }

    // Byte 0 selects the version and kind. Within version 1 the tag key is
    // the same for every kind, so a kind bit flip is still a tag failure;
    // a version bit flip makes the record unreadable.
    #[test]
    fn flipping_any_covered_byte_after_the_attempt_gives_bad_tag() {
        let keys = keys();
        let record = built(&keys, &text_header(), &text("Hello"));
        for i in 2..record.len() {
            let mut flipped = record.clone();
            flipped[i] ^= 0x01;
            assert_eq!(open(&keys, &flipped), Err(Error::BadTag), "byte {i}");
        }
        for bit in [0x01, 0x02, 0x04, 0x08] {
            let mut flipped = record.clone();
            flipped[0] ^= bit;
            assert_eq!(
                open(&keys, &flipped),
                Err(Error::BadTag),
                "kind bit {bit:#04x}"
            );
        }
    }

    #[test]
    fn flipping_a_version_bit_gives_an_unreadable_record() {
        let keys = keys();
        let record = built(&keys, &text_header(), &text("Hello"));
        for bit in [0x10, 0x20, 0x40, 0x80] {
            let mut flipped = record.clone();
            flipped[0] ^= bit;
            let hdr = RecordHeader::parse(&flipped).unwrap();
            assert_ne!(hdr.version, 1);
            assert_eq!(open(&keys, &flipped), Ok(Opened::Unreadable { hdr }));
        }
    }

    #[test]
    fn unknown_version_and_kind_parse_but_are_unreadable() {
        let keys = keys();
        let mut hdr = text_header();

        hdr.kind = 5;
        let kind_5 = build_body(&keys, &hdr, b"Hello").unwrap();
        let parsed = RecordHeader::parse(&kind_5).unwrap();
        assert_eq!(parsed.kind, 5);
        assert_eq!(open(&keys, &kind_5), Ok(Opened::Unreadable { hdr: parsed }));

        // Kind 2 is readable now; one that is not a full 125-byte record
        // with a valid tag is refused, never unreadable and never a panic.
        hdr.kind = 2;
        let kind_2 = build_body(&keys, &hdr, b"Hello").unwrap();
        assert_eq!(open(&keys, &kind_2), Err(Error::BadLength));

        hdr.version = 2;
        hdr.kind = KIND_TEXT;
        let version_2 = build_body(&keys, &hdr, b"Hello").unwrap();
        let parsed = RecordHeader::parse(&version_2).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(
            open(&keys, &version_2),
            Ok(Opened::Unreadable { hdr: parsed })
        );
    }

    #[test]
    fn an_unreadable_kind_with_a_bad_tag_is_rejected() {
        let keys = keys();
        let mut record = built(&keys, &text_header(), &text("Hello"));
        record[0] = 0x15;
        assert_eq!(open(&keys, &record), Err(Error::BadTag));
    }

    #[test]
    fn invite_update_round_trips_with_zero_and_eight_depots() {
        let keys = keys();
        for depots in [heapless::Vec::new(), {
            let mut full = heapless::Vec::new();
            for i in 0..MAX_DEPOTS {
                full.push(DepotId([i as u8, 0xa1, 0xb2, 0xc3])).unwrap();
            }
            full
        }] {
            let update = InviteUpdate {
                invite_version: 9,
                valid_until: 1_900_000_000,
                depots,
            };
            let record = built(
                &keys,
                &invite_header(),
                &Content::InviteUpdate(update.clone()),
            );
            assert_eq!(
                record.len(),
                HEADER_LEN + INVITE_UPDATE_FIXED + 4 * update.depots.len() + TAG_LEN
            );
            match open(&keys, &record).unwrap() {
                Opened::Known {
                    content: Content::InviteUpdate(opened),
                    ..
                } => assert_eq!(opened, update),
                other => panic!("expected an invite update, got {other:?}"),
            }
        }
    }

    #[test]
    fn invite_update_bad_bodies_are_rejected() {
        let keys = keys();
        let hdr = invite_header();

        let mut too_many = heapless::Vec::<u8, MAX_TEXT>::new();
        too_many.extend_from_slice(&[4, 0, 0, 0, 0, 0, 9]).unwrap();
        let record = build_body(&keys, &hdr, &too_many).unwrap();
        assert!(matches!(
            open(&keys, &record),
            Err(Error::Invalid("depot count"))
        ));

        let mut short = heapless::Vec::<u8, MAX_TEXT>::new();
        short.extend_from_slice(&[4, 0, 0, 0, 0, 0]).unwrap();
        let record = build_body(&keys, &hdr, &short).unwrap();
        assert_eq!(open(&keys, &record), Err(Error::Truncated));

        let trailing = [4, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 9];
        let record = build_body(&keys, &hdr, &trailing).unwrap();
        assert_eq!(open(&keys, &record), Err(Error::BadLength));
    }

    #[test]
    fn build_rejects_other_versions_and_mismatched_kinds() {
        let keys = keys();
        let mut hdr = text_header();
        hdr.version = 2;
        assert_eq!(
            build(&keys, &hdr, &text("Hello")),
            Err(Error::UnknownVersion)
        );

        let mut hdr = text_header();
        hdr.kind = KIND_INVITE_UPDATE;
        assert!(matches!(
            build(&keys, &hdr, &text("Hello")),
            Err(Error::Invalid(
                "record header kind does not match the content"
            ))
        ));
    }
}

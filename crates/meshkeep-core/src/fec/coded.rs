//! Long messages: coded symbols (inner kind 2, wire format section 3,
//! "Coded symbol (kind 2): short long messages").
//!
//! A text of 102 to 359 bytes is one object of at most 4 source symbols,
//! sent as K source symbols and one repair symbol: K + 1 pieces, each a full
//! 125-byte record with its own tag.

use alloc::string::String;
use alloc::vec::Vec;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::{Decoder, Encoder, Oti, Symbol};
use crate::error::Error;
use crate::keys::MemberKeys;
use crate::message::MessageId;
use crate::record::{self, Content, Opened, RecordHeader};

/// Symbol size T: 125 - 16 - 11 - 8.
pub const LONG_T: usize = 90;
/// Longest text: one content type byte leaves 359 of the 360-byte object.
pub const MAX_LONG_TEXT: usize = 359;
/// Longest text that fits one packet (kind 1).
const MAX_SINGLE_TEXT: usize = 101;
/// Content type 1 is UTF-8 text.
const CONTENT_TEXT: u8 = 1;
const KIND_CODED: u8 = 2;

/// `HMAC-SHA256(K_mac, "meshkeep v1 obj" || prefix || epoch || sequence || F
/// || object)[0..8]`. F is the object length, little-endian, 2 bytes.
pub fn digest(
    keys: &MemberKeys,
    prefix: [u8; 4],
    epoch: u16,
    sequence: u32,
    object: &[u8],
) -> [u8; 8] {
    let mut mac = Hmac::<Sha256>::new_from_slice(&keys.mac).expect("HMAC accepts any key length");
    mac.update(b"meshkeep v1 obj");
    mac.update(&prefix);
    mac.update(&epoch.to_le_bytes());
    mac.update(&sequence.to_le_bytes());
    mac.update(&(object.len() as u16).to_le_bytes());
    mac.update(object);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

fn oti(f: usize) -> Result<Oti, Error> {
    Oti::new(f as u64, LONG_T as u16, 1, 1, 1)
}

/// Encodes a text of 102 to 359 bytes as K + 1 records, ESI 0 to K. `hdr`
/// must be a version 1 kind 2 header; every record carries its attempt.
pub fn encode_long(
    keys: &MemberKeys,
    hdr: &RecordHeader,
    text: &str,
) -> Result<Vec<heapless::Vec<u8, 125>>, Error> {
    if hdr.kind != KIND_CODED {
        return Err(Error::Invalid(
            "record header kind does not match the content",
        ));
    }
    if text.len() > MAX_LONG_TEXT {
        return Err(Error::TooLong);
    }
    if text.len() <= MAX_SINGLE_TEXT {
        return Err(Error::Invalid("text fits one packet"));
    }
    let mut object = Vec::with_capacity(text.len() + 1);
    object.push(CONTENT_TEXT);
    object.extend_from_slice(text.as_bytes());
    let f = object.len() as u16;
    let dig = digest(
        keys,
        hdr.sender_prefix,
        hdr.sender_epoch,
        hdr.sequence,
        &object,
    );
    let encoder = Encoder::new(&object, oti(object.len())?)?;
    let mut out = Vec::new();
    for sym in encoder.symbols(1)? {
        let mut symbol = [0u8; LONG_T];
        if sym.data.len() != LONG_T {
            return Err(Error::BadLength);
        }
        symbol.copy_from_slice(&sym.data);
        let content = Content::Coded {
            f,
            esi: u8::try_from(sym.esi).map_err(|_| Error::Invalid("ESI"))?,
            digest: dig,
            symbol,
        };
        out.push(record::build(keys, hdr, &content)?);
    }
    Ok(out)
}

/// Distinct symbols kept for one ESI. Two covers one wrong piece and the
/// genuine one; later variants are dropped, which bounds memory and the
/// decode attempts one piece can trigger.
const MAX_VARIANTS: usize = 2;

/// One distinct symbol held, in arrival order.
struct Piece {
    esi: u8,
    symbol: [u8; LONG_T],
}

/// Collects the pieces of one long message and decodes it.
///
/// Every piece is authenticated by its record tag, so a piece whose symbol
/// is wrong can only come from a channel member. The assembler keeps every
/// distinct symbol it hears, up to [`MAX_VARIANTS`] per ESI, and decodes
/// from exactly K symbols with distinct ESIs. When a decode fails the
/// digest, the symbols stay held; each new piece is tried in every K-symbol
/// combination with the pieces already held, so one wrong piece costs only
/// the extra genuine piece needed to leave it out.
pub struct LongAssembler {
    id: MessageId,
    k: u8,
    f: u16,
    oti: Option<Oti>,
    held: Vec<Piece>,
    state: State,
}

enum State {
    Collecting,
    Done(String),
    Failed,
}

impl LongAssembler {
    /// `k` and `f` come from the first piece seen: F is in every kind
    /// header and K is F divided by T, rounded up. Parameters that do not
    /// agree make every `add` fail.
    pub fn new(id: MessageId, k: u8, f: u16) -> Self {
        let valid = (1..=4).contains(&k)
            && usize::from(f) > MAX_SINGLE_TEXT + 1
            && usize::from(f) <= MAX_LONG_TEXT + 1
            && usize::from(f).div_ceil(LONG_T) == usize::from(k);
        let oti = if valid {
            oti(usize::from(f)).ok()
        } else {
            None
        };
        let state = if oti.is_some() {
            State::Collecting
        } else {
            State::Failed
        };
        Self {
            id,
            k,
            f,
            oti,
            held: Vec::new(),
            state,
        }
    }

    /// Adds one record. Returns `Some(text)` on the piece that completes the
    /// message and again on every later piece of it, so callers dedupe (the
    /// message index shows a message once). A record of another message, or
    /// with a bad tag or a different F, is an error and changes nothing. If
    /// every combination the new piece completes decodes to an object that
    /// fails its digest, this returns an error and keeps the pieces, so a
    /// later genuine piece can still complete the message without the
    /// wrong one.
    pub fn add(&mut self, keys: &MemberKeys, record: &[u8]) -> Result<Option<String>, Error> {
        let (hdr, f, esi, dig, symbol) = match record::open(keys, record)? {
            Opened::Known {
                hdr,
                content:
                    Content::Coded {
                        f,
                        esi,
                        digest,
                        symbol,
                    },
                ..
            } => (hdr, f, esi, digest, symbol),
            Opened::Known { .. } | Opened::Unreadable { .. } => {
                return Err(Error::Invalid("not a coded symbol"));
            }
        };
        if MessageId::from_header(&hdr, dig) != self.id {
            return Err(Error::Invalid("piece of another message"));
        }
        if f != self.f {
            return Err(Error::Invalid("object length differs"));
        }
        match &self.state {
            State::Done(text) => return Ok(Some(text.clone())),
            State::Failed => return Err(Error::Invalid("message cannot be decoded")),
            State::Collecting => {}
        }
        if esi > self.k {
            return Err(Error::Invalid("ESI beyond the repair symbol"));
        }
        let same_esi = self.held.iter().filter(|p| p.esi == esi);
        if same_esi.clone().any(|p| p.symbol == symbol) || same_esi.count() >= MAX_VARIANTS {
            return Ok(None);
        }
        self.held.push(Piece { esi, symbol });
        let object = match self.decode_with_newest(keys)? {
            Some(object) => object,
            None => return Ok(None),
        };
        // The object matches the sender's digest, so it is what the sender
        // sent: content it cannot show will not change with more pieces.
        self.held = Vec::new();
        let text = match object.split_first() {
            Some((&CONTENT_TEXT, rest)) => core::str::from_utf8(rest)
                .map(String::from)
                .map_err(|_| Error::Invalid("text is not UTF-8")),
            _ => Err(Error::Invalid("unknown content type")),
        };
        match text {
            Ok(text) => {
                self.state = State::Done(text.clone());
                Ok(Some(text))
            }
            Err(e) => {
                self.state = State::Failed;
                Err(e)
            }
        }
    }

    /// Tries every combination of K held pieces with distinct ESIs that
    /// includes the newest piece, earliest variants first. Combinations
    /// without it were tried when their own last piece arrived. Returns the
    /// first object that passes the digest, `None` if there are not yet K
    /// distinct ESIs, or an error if every decode failed the digest.
    fn decode_with_newest(&self, keys: &MemberKeys) -> Result<Option<Vec<u8>>, Error> {
        let (Some(oti), Some(newest)) = (self.oti, self.held.last()) else {
            return Err(Error::Invalid("message cannot be decoded"));
        };
        let k = usize::from(self.k);
        // The other ESIs held, ascending, each with its variants in arrival
        // order. At most K groups (ESIs 0 to K less the newest's).
        let mut groups: Vec<(u8, Vec<&[u8; LONG_T]>)> = Vec::new();
        for esi in 0..=self.k {
            if esi == newest.esi {
                continue;
            }
            let variants: Vec<&[u8; LONG_T]> = self
                .held
                .iter()
                .filter(|p| p.esi == esi)
                .map(|p| &p.symbol)
                .collect();
            if !variants.is_empty() {
                groups.push((esi, variants));
            }
        }
        if groups.len() + 1 < k {
            return Ok(None);
        }
        let mut mismatched = false;
        // Leave out one other ESI when K of them are held, none when K - 1.
        let leave_outs: Vec<Option<usize>> = if groups.len() + 1 == k {
            alloc::vec![None]
        } else {
            (0..groups.len()).rev().map(Some).collect()
        };
        for leave in leave_outs {
            let chosen: Vec<&(u8, Vec<&[u8; LONG_T]>)> = groups
                .iter()
                .enumerate()
                .filter(|(i, _)| Some(*i) != leave)
                .map(|(_, g)| g)
                .collect();
            // Mixed-radix counter over the variant choice in each group.
            let mut pick = alloc::vec![0usize; chosen.len()];
            loop {
                let mut decoder = Decoder::new(oti);
                let mut out = None;
                let symbols = chosen
                    .iter()
                    .zip(&pick)
                    .map(|((e, v), &i)| (*e, v[i]))
                    .chain(core::iter::once((newest.esi, &newest.symbol)));
                for (e, data) in symbols {
                    out = decoder
                        .push(Symbol {
                            sbn: 0,
                            esi: u32::from(e),
                            data: data.to_vec(),
                        })?
                        .map(<[u8]>::to_vec);
                }
                if let Some(object) = out {
                    let expected = digest(
                        keys,
                        self.id.sender_prefix,
                        self.id.sender_epoch,
                        self.id.sequence,
                        &object,
                    );
                    if bool::from(expected.ct_eq(&self.id.digest))
                        && object.len() == usize::from(self.f)
                    {
                        return Ok(Some(object));
                    }
                    mismatched = true;
                }
                let mut i = 0;
                while i < pick.len() {
                    pick[i] += 1;
                    if pick[i] < chosen[i].1.len() {
                        break;
                    }
                    pick[i] = 0;
                    i += 1;
                }
                if i == pick.len() {
                    break;
                }
            }
        }
        if mismatched {
            Err(Error::Invalid("object digest mismatch"))
        } else {
            Ok(None)
        }
    }

    /// Source symbols in the object.
    pub fn k(&self) -> u8 {
        self.k
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;

    fn keys() -> MemberKeys {
        let mut secret = [0u8; 16];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = i as u8;
        }
        MemberKeys::derive(&ChannelSecret(secret))
    }

    fn hdr() -> RecordHeader {
        RecordHeader {
            version: 1,
            kind: KIND_CODED,
            attempt: 0,
            sender_prefix: [0x11, 0x22, 0x33, 0x44],
            sender_epoch: 0x1234,
            sequence: 9,
            timestamp: 1_700_000_000,
        }
    }

    fn text(n: usize) -> String {
        (0..n).map(|i| (b'a' + (i % 26) as u8) as char).collect()
    }

    fn id_of(keys: &MemberKeys, h: &RecordHeader, text: &str) -> MessageId {
        let mut object = alloc::vec![CONTENT_TEXT];
        object.extend_from_slice(text.as_bytes());
        MessageId::from_header(
            h,
            digest(keys, h.sender_prefix, h.sender_epoch, h.sequence, &object),
        )
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    #[test]
    fn every_k_subset_decodes() {
        let keys = keys();
        for n in [102usize, 179, 180, 270, 359] {
            let t = text(n);
            let h = hdr();
            let pieces = encode_long(&keys, &h, &t).unwrap();
            let k = (n + 1).div_ceil(LONG_T);
            assert_eq!(pieces.len(), k + 1, "{n}");
            assert!(pieces.iter().all(|p| p.len() == 125));
            let n_pieces = pieces.len();
            for mask in 0u32..(1 << n_pieces) {
                if mask.count_ones() as usize != k {
                    continue;
                }
                let mut asm = LongAssembler::new(id_of(&keys, &h, &t), k as u8, (n + 1) as u16);
                let mut got = None;
                for (i, p) in pieces.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        got = asm.add(&keys, p).unwrap();
                    }
                }
                assert_eq!(got.as_deref(), Some(t.as_str()), "{n} mask {mask:b}");
            }
        }
    }

    #[test]
    fn size_limits() {
        let keys = keys();
        assert_eq!(
            encode_long(&keys, &hdr(), &text(360)).err(),
            Some(Error::TooLong)
        );
        assert!(encode_long(&keys, &hdr(), &text(101)).is_err());
        assert!(encode_long(&keys, &hdr(), &text(102)).is_ok());
        let mut h = hdr();
        h.kind = 1;
        assert!(encode_long(&keys, &h, &text(200)).is_err());
    }

    #[test]
    fn other_digest_is_rejected() {
        let keys = keys();
        let h = hdr();
        let a = encode_long(&keys, &h, &text(200)).unwrap();
        let b = encode_long(&keys, &h, &text(201)).unwrap();
        let mut asm = LongAssembler::new(id_of(&keys, &h, &text(200)), 3, 201);
        assert!(asm.add(&keys, &a[0]).unwrap().is_none());
        assert!(asm.add(&keys, &b[1]).is_err());
        assert!(asm.add(&keys, &a[1]).unwrap().is_none());
        assert_eq!(
            asm.add(&keys, &a[2]).unwrap().as_deref(),
            Some(text(200).as_str())
        );
    }

    /// A valid-tag piece whose symbol differs from the genuine one under the
    /// same ESI: what a channel member could send.
    fn corrupt(keys: &MemberKeys, h: &RecordHeader, piece: &[u8], flip: u8) -> Vec<u8> {
        let Opened::Known {
            content:
                Content::Coded {
                    f,
                    esi,
                    digest,
                    mut symbol,
                },
            ..
        } = record::open(keys, piece).unwrap()
        else {
            panic!()
        };
        // Byte 0 is inside F in every symbol; the tail of the last source
        // symbol is padding, where a change does not alter the object.
        symbol[0] ^= flip;
        record::build(
            keys,
            h,
            &Content::Coded {
                f,
                esi,
                digest,
                symbol,
            },
        )
        .unwrap()
        .to_vec()
    }

    #[test]
    fn bad_piece_first_then_genuine_piece_of_the_same_esi() {
        let keys = keys();
        let h = hdr();
        let pieces = encode_long(&keys, &h, &text(200)).unwrap();
        let bad = corrupt(&keys, &h, &pieces[0], 0x40);
        let mut asm = LongAssembler::new(id_of(&keys, &h, &text(200)), 3, 201);
        assert!(asm.add(&keys, &bad).unwrap().is_none());
        assert!(asm.add(&keys, &pieces[1]).unwrap().is_none());
        assert_eq!(
            asm.add(&keys, &pieces[2]),
            Err(Error::Invalid("object digest mismatch"))
        );
        // Pieces 1 and 2 are kept: the genuine ESI 0 alone completes it.
        assert_eq!(
            asm.add(&keys, &pieces[0]).unwrap().as_deref(),
            Some(text(200).as_str())
        );
        assert_eq!(
            asm.add(&keys, &pieces[1]).unwrap().as_deref(),
            Some(text(200).as_str())
        );
    }

    #[test]
    fn bad_piece_first_then_fewer_than_k_sources_plus_the_repair() {
        let keys = keys();
        let h = hdr();
        let pieces = encode_long(&keys, &h, &text(200)).unwrap();
        let bad = corrupt(&keys, &h, &pieces[0], 0x40);
        let mut asm = LongAssembler::new(id_of(&keys, &h, &text(200)), 3, 201);
        assert!(asm.add(&keys, &bad).unwrap().is_none());
        assert!(asm.add(&keys, &pieces[1]).unwrap().is_none());
        assert!(asm.add(&keys, &pieces[2]).is_err());
        assert_eq!(
            asm.add(&keys, &pieces[3]).unwrap().as_deref(),
            Some(text(200).as_str())
        );
    }

    /// For every K, every ESI the wrong piece takes and every set of K
    /// genuine pieces heard after it, in both orders: the message decodes on
    /// the K-th genuine piece, never earlier and never wrongly.
    #[test]
    fn bad_piece_first_then_any_k_genuine_pieces() {
        let keys = keys();
        for n in [102usize, 180, 270, 359] {
            let t = text(n);
            let h = hdr();
            let id = id_of(&keys, &h, &t);
            let pieces = encode_long(&keys, &h, &t).unwrap();
            let k = (n + 1).div_ceil(LONG_T);
            for b in 0..=k {
                let bad = corrupt(&keys, &h, &pieces[b], 0x01);
                for mask in 0u32..(1 << (k + 1)) {
                    if mask.count_ones() as usize != k {
                        continue;
                    }
                    let mut order: Vec<usize> = (0..=k).filter(|i| mask & (1 << i) != 0).collect();
                    for _ in 0..2 {
                        let mut asm = LongAssembler::new(id, k as u8, (n + 1) as u16);
                        assert!(asm.add(&keys, &bad).unwrap().is_none());
                        for (j, &i) in order.iter().enumerate() {
                            let got = asm.add(&keys, &pieces[i]);
                            if j + 1 < k {
                                assert!(!matches!(got, Ok(Some(_))), "{n} b {b} {order:?}");
                            } else {
                                assert_eq!(
                                    got.unwrap().as_deref(),
                                    Some(t.as_str()),
                                    "{n} b {b} {order:?}"
                                );
                            }
                        }
                        order.reverse();
                    }
                }
            }
        }
    }

    #[test]
    fn variants_per_esi_are_bounded() {
        let keys = keys();
        let h = hdr();
        let pieces = encode_long(&keys, &h, &text(270)).unwrap();
        let mut asm = LongAssembler::new(id_of(&keys, &h, &text(270)), 4, 271);
        for flip in 1..=20u8 {
            for p in &pieces {
                let _ = asm.add(&keys, &corrupt(&keys, &h, p, flip));
            }
        }
        assert_eq!(asm.held.len(), 5 * MAX_VARIANTS);
        // Every ESI is full of wrong pieces: genuine ones are dropped.
        for p in &pieces {
            assert!(!matches!(asm.add(&keys, p), Ok(Some(_))));
        }
        assert_eq!(asm.held.len(), 5 * MAX_VARIANTS);
    }

    #[test]
    fn digest_matched_object_that_is_not_text_fails_for_good() {
        let keys = keys();
        let h = hdr();
        let mut object = alloc::vec![9u8];
        object.extend_from_slice(text(200).as_bytes());
        let dig = digest(&keys, h.sender_prefix, h.sender_epoch, h.sequence, &object);
        let enc = Encoder::new(&object, oti(201).unwrap()).unwrap();
        let pieces: Vec<_> = enc
            .symbols(1)
            .unwrap()
            .into_iter()
            .map(|s| {
                record::build(
                    &keys,
                    &h,
                    &Content::Coded {
                        f: 201,
                        esi: s.esi as u8,
                        digest: dig,
                        symbol: s.data.try_into().unwrap(),
                    },
                )
                .unwrap()
            })
            .collect();
        let mut asm = LongAssembler::new(MessageId::from_header(&h, dig), 3, 201);
        assert!(asm.add(&keys, &pieces[0]).unwrap().is_none());
        assert!(asm.add(&keys, &pieces[1]).unwrap().is_none());
        assert_eq!(
            asm.add(&keys, &pieces[2]),
            Err(Error::Invalid("unknown content type"))
        );
        assert!(asm.held.is_empty());
        assert!(asm.add(&keys, &pieces[3]).is_err());
    }

    #[test]
    fn out_of_range_esi_and_f_are_refused() {
        let keys = keys();
        let h = hdr();
        let pieces = encode_long(&keys, &h, &text(200)).unwrap();
        let Opened::Known {
            content: Content::Coded {
                f, digest, symbol, ..
            },
            ..
        } = record::open(&keys, &pieces[0]).unwrap()
        else {
            panic!()
        };
        for (f, esi) in [(f, 4u8), (f, 255), (102, 0), (0, 0), (361, 0)] {
            let r = record::build(
                &keys,
                &h,
                &Content::Coded {
                    f,
                    esi,
                    digest,
                    symbol,
                },
            );
            assert!(r.is_err(), "build f {f} esi {esi}");
        }
        // The repair piece is ESI K.
        assert!(
            record::build(
                &keys,
                &h,
                &Content::Coded {
                    f,
                    esi: 3,
                    digest,
                    symbol
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn bad_parameters_never_panic() {
        let keys = keys();
        let h = hdr();
        let pieces = encode_long(&keys, &h, &text(200)).unwrap();
        let id = id_of(&keys, &h, &text(200));
        for (k, f) in [(0, 0), (5, 400), (2, 201), (3, 0), (3, 1000)] {
            let mut asm = LongAssembler::new(id, k, f);
            assert!(asm.add(&keys, &pieces[0]).is_err());
        }
        let mut asm = LongAssembler::new(id, 3, 201);
        assert!(asm.add(&keys, &[0u8; 5]).is_err());
        assert!(asm.add(&keys, &pieces[0][..100]).is_err());
    }

    #[test]
    fn duplicate_pieces_are_ignored() {
        let keys = keys();
        let h = hdr();
        let pieces = encode_long(&keys, &h, &text(150)).unwrap();
        let mut asm = LongAssembler::new(id_of(&keys, &h, &text(150)), 2, 151);
        assert!(asm.add(&keys, &pieces[0]).unwrap().is_none());
        assert!(asm.add(&keys, &pieces[0]).unwrap().is_none());
        assert!(asm.add(&keys, &pieces[2]).unwrap().is_some());
    }

    /// Fixed inputs; the same values are asserted by
    /// tools/crosscheck/long.py.
    #[test]
    fn a_two_symbol_long_message() {
        let keys = keys();
        let h = RecordHeader {
            sender_prefix: [0xa1, 0xb2, 0xc3, 0xd4],
            sender_epoch: 0xabcd,
            sequence: 3,
            timestamp: 1_700_000_000,
            ..hdr()
        };
        let t = "Marshals: the water point at checkpoint 4 is closed. Use the one at \
                 the village hall, 400 m east. Radio check at 1400 on this channel.";
        assert_eq!(t.len(), 134);
        let pieces = encode_long(&keys, &h, t).unwrap();
        assert_eq!(pieces.len(), 3);
        let mut object = alloc::vec![CONTENT_TEXT];
        object.extend_from_slice(t.as_bytes());
        assert_eq!(
            hex(&digest(&keys, h.sender_prefix, h.sender_epoch, 3, &object)),
            EXPECTED_DIGEST
        );
        for (p, want) in pieces.iter().zip(EXPECTED_RECORDS) {
            assert_eq!(hex(p), want);
        }
        let mut asm = LongAssembler::new(id_of(&keys, &h, t), 2, 135);
        assert!(asm.add(&keys, &pieces[1]).unwrap().is_none());
        assert_eq!(asm.add(&keys, &pieces[2]).unwrap().as_deref(), Some(t));
    }

    const EXPECTED_DIGEST: &str = "9f8239472ff39d06";
    const EXPECTED_RECORDS: [&str; 3] = [
        "1200a1b2c3d4cdab0300000000f153658700009f8239472ff39d06fba9edc8255c5037e6a416e2f8855b072ec7ac2aaa2af9f01dd7233bccd581968dda8a24413d9151710cdba71cda30ea19dcdeb94234ae00d0bfda3870d1b5d396d45136f72a69ff3311055ef6a1cfb081beae11b99c1a1c06ae8d8a5fd0820635e9",
        "1200a1b2c3d4cdab0300000000f153658700019f8239472ff39d06ca700eaf14229f2c31c3fed330b3f77bedfe0edf3a754aa8741797804c157271a9421df248a5244a4308d8edec1b0198c11e2d415933c31599976a30ec592ca70f5e29b4f52886beba95a4b85380a43c8e6ce8067d674fe063ad331fe3a55f9b4b06",
        "1200a1b2c3d4cdab0300000000f153658700029f8239472ff39d068ce2799f1c72574c5f46196c9ecfcfd3687d365cf6582c925db47fd9d91962f4f5f25ad4ba12b2ad9ba227263e1fb175c07981d3c8858cc623872bb15b380de7ff3797534ac250d50dce5ab36932655aa4c86e0e87acdca2a2c0abf2dc1d0a8cc303",
    ];
}

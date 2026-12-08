//! Announce bodies (wire format section 5, "Announce (link kind 1)").
//!
//! A depot says what it holds for a channel: its running time (what members
//! stamp requests with), the age of its oldest packet,
//! how many packets it holds, the newest arrival index, a fingerprint of the
//! set, and the arrival prefixes of up to 16 held packets, with the path the
//! announcement was sent along so a member can reverse it.

use heapless::Vec;

use super::MAX_BODY as LINK_BODY_LIMIT;
use crate::error::Error;
use crate::types::{Path, Prefix};

/// Bytes before the via path: depot time (4), oldest age (2), held (2),
/// newest index (4) and fingerprint (4).
const FIXED: usize = 16;
/// The via `path_len` byte and the prefix count are one byte each.
const ONE: usize = 1;
/// The shared `Path` buffer holds at most 64 bytes, so no via path is
/// longer in a body.
const MAX_PATH_BYTES: usize = 64;
/// Version 1 caps prefixes at 16.
pub const MAX_PREFIXES: usize = 16;
/// Longest announce body: fixed, path length, a 64-byte path, the count and
/// 16 prefixes, 146 bytes. The whole body fits the 172-byte link body limit.
pub const MAX_BODY: usize = FIXED + ONE + MAX_PATH_BYTES + ONE + 4 * MAX_PREFIXES;

const _: () = assert!(MAX_BODY <= LINK_BODY_LIMIT);

/// An announcement of what a depot holds for one channel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Announce {
    /// The depot's running time in seconds when it built the announcement;
    /// never beyond its saved time ceiling (wire format, Request freshness).
    pub depot_time: u32,
    /// Age of the oldest packet held, in 10-minute units of the depot's
    /// running time, saturating.
    pub oldest_age: u16,
    /// Packets held for this channel, saturating.
    pub held: u16,
    /// Last arrival index assigned in this epoch; 0 before the first packet
    /// is stored.
    pub newest_index: u32,
    /// XOR of the first 4 bytes of the hash of every packet held.
    pub fingerprint: u32,
    /// The path this announcement was sent along; empty when zero-hop.
    pub via: Path,
    /// Prefixes in arrival order.
    pub prefixes: Vec<Prefix, MAX_PREFIXES>,
}

impl Announce {
    /// `depot_time (4) || oldest_age (2) || held (2) || newest_index (4) || fingerprint (4) ||
    /// path_len (1) || path || n (1) || prefixes (4n)`, all little-endian
    /// except the path bytes.
    pub fn encode_body(&self) -> Vec<u8, LINK_BODY_LIMIT> {
        let mut out = Vec::new();
        // Every field is bounded by its type, so the 172-byte capacity holds.
        out.extend_from_slice(&self.depot_time.to_le_bytes())
            .unwrap();
        out.extend_from_slice(&self.oldest_age.to_le_bytes())
            .unwrap();
        out.extend_from_slice(&self.held.to_le_bytes()).unwrap();
        out.extend_from_slice(&self.newest_index.to_le_bytes())
            .unwrap();
        out.extend_from_slice(&self.fingerprint.to_le_bytes())
            .unwrap();
        out.push(self.via.path_len_byte()).unwrap();
        out.extend_from_slice(self.via.bytes()).unwrap();
        out.push(self.prefixes.len() as u8).unwrap();
        for prefix in &self.prefixes {
            out.extend_from_slice(&prefix.0).unwrap();
        }
        out
    }

    /// Reads an announce body. Any count over 16, any length that does not
    /// match the count, and any malformed path are errors.
    pub fn decode_body(body: &[u8]) -> Result<Self, Error> {
        if body.len() < FIXED + ONE {
            return Err(Error::Truncated);
        }
        let depot_time = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let oldest_age = u16::from_le_bytes([body[4], body[5]]);
        let held = u16::from_le_bytes([body[6], body[7]]);
        let newest_index = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        let fingerprint = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);

        let path_len = body[FIXED];
        let hash_size = ((path_len >> 6) + 1) as usize;
        if hash_size == 4 {
            return Err(Error::Invalid("path hash size 4"));
        }
        let path_bytes = (path_len & 0x3f) as usize * hash_size;
        let rest = &body[FIXED + ONE..];
        if rest.len() < path_bytes + ONE {
            return Err(Error::Truncated);
        }
        let via = Path::from_wire(path_len, &rest[..path_bytes])?;

        let count = rest[path_bytes] as usize;
        if count > MAX_PREFIXES {
            return Err(Error::Invalid("prefix count"));
        }
        if rest.len() != path_bytes + ONE + 4 * count {
            return Err(Error::BadLength);
        }

        let mut prefixes = Vec::new();
        for chunk in rest[path_bytes + ONE..].as_chunks::<4>().0 {
            prefixes.push(Prefix(*chunk)).map_err(|_| Error::TooLong)?;
        }
        Ok(Self {
            depot_time,
            oldest_age,
            held,
            newest_index,
            fingerprint,
            via,
            prefixes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefixes(n: usize) -> Vec<Prefix, MAX_PREFIXES> {
        (0..n)
            .map(|i| {
                let b = i as u8;
                Prefix([b, b.wrapping_add(1), b.wrapping_add(2), b.wrapping_add(3)])
            })
            .collect()
    }

    fn announce(path_len: u8, path: &[u8], n: usize) -> Announce {
        Announce {
            depot_time: 0x0a0b_0c0d,
            oldest_age: 3,
            held: 2,
            newest_index: 0x0102_0304,
            fingerprint: 0xdead_beef,
            via: Path::from_wire(path_len, path).unwrap(),
            prefixes: prefixes(n),
        }
    }

    #[test]
    fn body_layout_is_little_endian_with_the_path_verbatim() {
        let a = announce(0x42, &[0xa1, 0xa2, 0xb1, 0xb2], 2);
        assert_eq!(
            a.encode_body().as_slice(),
            &[
                0x0d, 0x0c, 0x0b, 0x0a, 0x03, 0x00, 0x02, 0x00, 0x04, 0x03, 0x02, 0x01, 0xef, 0xbe,
                0xad, 0xde, 0x42, 0xa1, 0xa2, 0xb1, 0xb2, 0x02, 0x00, 0x01, 0x02, 0x03, 0x01, 0x02,
                0x03, 0x04,
            ]
        );
    }

    #[test]
    fn round_trip_paths_and_counts() {
        for (path_len, path) in [
            (0x40u8, &[][..]),
            (0x00, &[][..]),
            (0x42, &[0xa1, 0xa2, 0xb1, 0xb2][..]),
            (0x43, &[1, 2, 3, 4, 5, 6][..]),
        ] {
            for n in [0, 1, MAX_PREFIXES] {
                let a = announce(path_len, path, n);
                assert_eq!(Announce::decode_body(&a.encode_body()).unwrap(), a);
            }
        }
    }

    #[test]
    fn size_on_air_is_38_plus_path_plus_4n() {
        let keys = crate::keys::MemberKeys::derive(&crate::keys::ChannelSecret([0; 16]))
            .link(crate::types::DepotId([1, 2, 3, 4]));
        let hdr = super::super::LinkHeader {
            kind: super::super::LinkKind::Announce,
            depot: crate::types::DepotId([1, 2, 3, 4]),
            epoch: crate::types::StoreEpoch(0x1234),
            n: 1u32.to_le_bytes(),
        };
        for (path_len, path_bytes) in [(0x40u8, 0usize), (0x42, 4), (0x43, 6)] {
            let path: heapless::Vec<u8, 64> = (0..path_bytes).map(|i| i as u8).collect();
            for n in [0, 1, MAX_PREFIXES] {
                let body = announce(path_len, &path, n).encode_body();
                let sealed = super::super::seal(&keys, &hdr, 0, &body, true, path_bytes).unwrap();
                assert_eq!(sealed.len(), 38 + path_bytes + 4 * n);
            }
        }
    }

    #[test]
    fn decode_rejects_more_than_sixteen_prefixes() {
        let mut body = announce(0x40, &[], 0).encode_body();
        // Drop the count, put 17 in it and append 17 prefixes.
        body.pop().unwrap();
        body.push(17).unwrap();
        for i in 0..17u8 {
            body.extend_from_slice(&[i, 0, 0, 0]).unwrap();
        }
        assert_eq!(
            Announce::decode_body(&body),
            Err(Error::Invalid("prefix count"))
        );
    }

    #[test]
    fn decode_rejects_trailing_and_missing_bytes() {
        let body = announce(0x42, &[0xa1, 0xa2, 0xb1, 0xb2], 2);

        let mut over = body.encode_body();
        over.push(0).unwrap();
        assert_eq!(Announce::decode_body(&over), Err(Error::BadLength));

        let mut short = body.encode_body();
        short.pop().unwrap();
        assert_eq!(Announce::decode_body(&short), Err(Error::BadLength));
    }

    #[test]
    fn every_truncation_is_an_error() {
        let body = announce(0x42, &[0xa1, 0xa2, 0xb1, 0xb2], 2).encode_body();
        for len in 0..body.len() {
            assert!(Announce::decode_body(&body[..len]).is_err(), "length {len}");
        }
    }

    #[test]
    fn a_path_claiming_too_many_bytes_is_refused() {
        // path_len says three hops of two bytes, one byte present.
        let mut short = heapless::Vec::<u8, 32>::from_slice(&[0u8; 16]).unwrap();
        short.extend_from_slice(&[0x43, 0xaa, 0x01]).unwrap();
        assert_eq!(Announce::decode_body(&short), Err(Error::Truncated));

        // Hash size 4 is reserved.
        let mut bad = announce(0x40, &[], 0).encode_body();
        bad[16] = 0xc0;
        assert!(matches!(
            Announce::decode_body(&bad),
            Err(Error::Invalid("path hash size 4"))
        ));
    }
}

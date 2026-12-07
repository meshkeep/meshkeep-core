//! List bodies (wire format section 5, "List (link kind 4)").
//!
//! A list carries up to 32 arrival prefixes for a member's request tag.
//! `since` is exclusive and arrival indices start at 1, so `since` 0 lists
//! from the first packet.

use heapless::Vec;

use super::MAX_BODY as LINK_BODY_LIMIT;
use crate::error::Error;
use crate::types::Prefix;

/// Bytes before the prefixes: flags (1), through (4), n (1).
const FIXED: usize = 6;
/// Version 1 caps prefixes at 32.
pub const MAX_PREFIXES: usize = 32;
/// Longest list body: 134 bytes, a 154-byte packet on air.
pub const MAX_BODY: usize = FIXED + 4 * MAX_PREFIXES;

const _: () = assert!(MAX_BODY <= LINK_BODY_LIMIT);

/// The flag bit that says another list follows.
const MORE: u8 = 0x01;

/// One page of a depot's arrival prefixes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct List {
    /// True when the depot has more entries after these.
    pub more: bool,
    /// Arrival index of the last entry; the next list asks since this.
    pub through: u32,
    /// Prefixes in arrival order.
    pub prefixes: Vec<Prefix, MAX_PREFIXES>,
}

impl List {
    /// `flags (1) || through (4) || n (1) || prefixes (4n)`, little-endian
    /// except the prefix bytes. Only bit 0 of flags is defined.
    pub fn encode_body(&self) -> Vec<u8, LINK_BODY_LIMIT> {
        let mut out = Vec::new();
        out.push(if self.more { MORE } else { 0 }).unwrap();
        out.extend_from_slice(&self.through.to_le_bytes()).unwrap();
        out.push(self.prefixes.len() as u8).unwrap();
        for prefix in &self.prefixes {
            out.extend_from_slice(&prefix.0).unwrap();
        }
        out
    }

    /// Reads a list body. Any count over 32 and any length that does not
    /// match the count are errors. Flags other than bit 0 are ignored, as a
    /// receiver ignores what it does not know.
    pub fn decode_body(body: &[u8]) -> Result<Self, Error> {
        if body.len() < FIXED {
            return Err(Error::Truncated);
        }
        let more = body[0] & MORE != 0;
        let through = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
        let count = body[5] as usize;
        if count > MAX_PREFIXES {
            return Err(Error::Invalid("prefix count"));
        }
        if body.len() != FIXED + 4 * count {
            return Err(Error::BadLength);
        }

        let mut prefixes = Vec::new();
        for chunk in body[FIXED..].as_chunks::<4>().0 {
            prefixes.push(Prefix(*chunk)).map_err(|_| Error::TooLong)?;
        }
        Ok(Self {
            more,
            through,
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

    fn list(more: bool, n: usize) -> List {
        List {
            more,
            through: 0x0102_0304,
            prefixes: prefixes(n),
        }
    }

    #[test]
    fn body_layout_is_little_endian() {
        let l = List {
            more: true,
            through: 0x0102_0304,
            prefixes: {
                let mut p = Vec::new();
                p.push(Prefix([0xaa, 0xbb, 0xcc, 0xdd])).unwrap();
                p
            },
        };
        assert_eq!(
            l.encode_body().as_slice(),
            &[0x01, 0x04, 0x03, 0x02, 0x01, 0x01, 0xaa, 0xbb, 0xcc, 0xdd]
        );
    }

    #[test]
    fn round_trip_counts_and_flags() {
        for more in [false, true] {
            for n in [0, 1, MAX_PREFIXES] {
                let l = list(more, n);
                assert_eq!(List::decode_body(&l.encode_body()).unwrap(), l);
            }
        }
    }

    #[test]
    fn size_on_air_is_26_plus_4n_up_to_154() {
        let keys = crate::keys::MemberKeys::derive(&crate::keys::ChannelSecret([0; 16]))
            .link(crate::types::DepotId([1, 2, 3, 4]));
        let hdr = super::super::LinkHeader {
            kind: super::super::LinkKind::List,
            depot: crate::types::DepotId([1, 2, 3, 4]),
            epoch: crate::types::StoreEpoch(0x1234),
            n: 9u32.to_le_bytes(),
        };
        for n in [0, 1, MAX_PREFIXES] {
            let sealed =
                super::super::seal(&keys, &hdr, 0, &list(false, n).encode_body(), true).unwrap();
            assert_eq!(sealed.len(), 26 + 4 * n);
        }
        assert_eq!(26 + 4 * MAX_PREFIXES, 154);
    }

    #[test]
    fn unknown_flag_bits_are_ignored() {
        let mut body = list(false, 1).encode_body();
        body[0] = 0xfe;
        let decoded = List::decode_body(&body).unwrap();
        assert!(!decoded.more);
        assert_eq!(decoded.prefixes.len(), 1);
    }

    #[test]
    fn decode_rejects_thirty_three_prefixes() {
        let mut body = list(false, 0).encode_body();
        body[5] = 33;
        body.extend_from_slice(&[0u8; 132]).unwrap();
        assert_eq!(
            List::decode_body(&body),
            Err(Error::Invalid("prefix count"))
        );
    }

    #[test]
    fn decode_rejects_a_count_that_does_not_match() {
        let body = list(false, 3).encode_body();
        let mut short = body.clone();
        short.pop().unwrap();
        assert_eq!(List::decode_body(&short), Err(Error::BadLength));

        let mut over = body;
        over.push(0).unwrap();
        assert_eq!(List::decode_body(&over), Err(Error::BadLength));
    }

    #[test]
    fn every_truncation_is_an_error() {
        let body = list(true, 3).encode_body();
        for len in 0..body.len() {
            assert!(List::decode_body(&body[..len]).is_err(), "length {len}");
        }
    }
}

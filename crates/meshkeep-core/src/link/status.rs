//! Status bodies (wire format section 5, "Status (link kind 3)").
//!
//! A depot answers a check with a status and answers a get with replays for
//! what it holds plus a status if anything is missing. Code 0 means done,
//! 1 means the member should refresh and resend, 2 means it is over a reply
//! limit and should try later, 3 means the depot cannot store.

use heapless::Vec;

use super::MAX_BODY as LINK_BODY_LIMIT;
use crate::error::Error;

/// Status body length: depot time (4), code (1), n (1), bitmap (2).
pub const BODY_LEN: usize = 8;
/// Bits in the bitmap, the most `n` can usefully name.
const MAX_ENTRIES: u8 = 16;

/// The answer code.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StatusCode {
    /// The request is answered.
    Done = 0,
    /// Stale or wrong epoch: refresh and resend.
    Stale = 1,
    /// Over a reply limit: try later.
    OverLimit = 2,
    /// The depot cannot store for this channel.
    NotStoring = 3,
}

impl StatusCode {
    fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Done),
            1 => Some(Self::Stale),
            2 => Some(Self::OverLimit),
            3 => Some(Self::NotStoring),
            _ => None,
        }
    }
}

/// The result of a check, or the tail of a get.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    /// The depot's running time in seconds, so the member can refresh its
    /// value (wire format, Request freshness).
    pub depot_time: u32,
    pub code: StatusCode,
    /// Entries the bitmap covers.
    pub n: u8,
    /// Bit i set: entry i of the request is held.
    pub bitmap: u16,
}

impl Status {
    /// `depot_time (4) || code (1) || n (1) || bitmap (2)`, little-endian.
    pub fn encode_body(&self) -> Vec<u8, LINK_BODY_LIMIT> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.depot_time.to_le_bytes())
            .unwrap();
        out.push(self.code as u8).unwrap();
        out.push(self.n).unwrap();
        out.extend_from_slice(&self.bitmap.to_le_bytes()).unwrap();
        out
    }

    /// Reads a status body. The length is fixed at 8, `n` cannot exceed the
    /// 16 bits of the bitmap and an unknown code is an error.
    pub fn decode_body(body: &[u8]) -> Result<Self, Error> {
        if body.len() < BODY_LEN {
            return Err(Error::Truncated);
        }
        if body.len() > BODY_LEN {
            return Err(Error::BadLength);
        }
        let depot_time = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let code = StatusCode::from_byte(body[4]).ok_or(Error::Invalid("status code"))?;
        let n = body[5];
        if n > MAX_ENTRIES {
            return Err(Error::Invalid("status n"));
        }
        let bitmap = u16::from_le_bytes([body[6], body[7]]);
        Ok(Self {
            depot_time,
            code,
            n,
            bitmap,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: StatusCode, n: u8, bitmap: u16) -> Status {
        Status {
            depot_time: 0x0a0b_0c0d,
            code,
            n,
            bitmap,
        }
    }

    #[test]
    fn body_layout_is_little_endian() {
        let s = status(StatusCode::Done, 8, 0x00ff);
        assert_eq!(
            s.encode_body().as_slice(),
            &[0x0d, 0x0c, 0x0b, 0x0a, 0x00, 0x08, 0xff, 0x00]
        );
        assert_eq!(StatusCode::Stale as u8, 1);
        assert_eq!(StatusCode::OverLimit as u8, 2);
        assert_eq!(StatusCode::NotStoring as u8, 3);
    }

    #[test]
    fn size_on_air_is_28() {
        let keys = crate::keys::MemberKeys::derive(&crate::keys::ChannelSecret([0; 16]))
            .link(crate::types::DepotId([1, 2, 3, 4]));
        let hdr = super::super::LinkHeader {
            kind: super::super::LinkKind::Status,
            depot: crate::types::DepotId([1, 2, 3, 4]),
            epoch: crate::types::StoreEpoch(0x1234),
            n: 9u32.to_le_bytes(),
        };
        let sealed = super::super::seal(
            &keys,
            &hdr,
            0,
            &status(StatusCode::Done, 8, 0xff).encode_body(),
            true,
            0,
        )
        .unwrap();
        assert_eq!(sealed.len(), 28);
    }

    #[test]
    fn round_trip_every_code_and_count() {
        for code in [
            StatusCode::Done,
            StatusCode::Stale,
            StatusCode::OverLimit,
            StatusCode::NotStoring,
        ] {
            for n in 0..=MAX_ENTRIES {
                for bitmap in [0x0000, 0xffff, 0x00ff, 0x5a5a] {
                    let s = status(code, n, bitmap);
                    assert_eq!(Status::decode_body(&s.encode_body()).unwrap(), s);
                }
            }
        }
    }

    #[test]
    fn every_truncation_and_extension_is_an_error() {
        let body = status(StatusCode::Done, 8, 0xff).encode_body();
        for len in 0..BODY_LEN {
            assert_eq!(Status::decode_body(&body[..len]), Err(Error::Truncated));
        }
        let mut over = body;
        over.push(0).unwrap();
        assert_eq!(Status::decode_body(&over), Err(Error::BadLength));
    }

    #[test]
    fn unknown_code_and_oversized_n_are_refused() {
        for code in 4..=255u8 {
            let mut body = status(StatusCode::Done, 8, 0).encode_body();
            body[4] = code;
            assert_eq!(
                Status::decode_body(&body),
                Err(Error::Invalid("status code")),
                "code {code}"
            );
        }

        let mut body = status(StatusCode::Done, 8, 0).encode_body();
        body[5] = 17;
        assert_eq!(Status::decode_body(&body), Err(Error::Invalid("status n")));
        body[5] = 255;
        assert_eq!(Status::decode_body(&body), Err(Error::Invalid("status n")));
    }
}

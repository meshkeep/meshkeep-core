//! Batch packets (wire format section 6, "Batch (link kind 6)").
//!
//! A depot announces an area push with one batch packet: the batch ID, K and
//! T of the batch object, and the 4-byte hash prefix of each of the K stored
//! packets in source symbol order. A listener that holds packet i knows
//! source symbol i without receiving it.
//!
//! Size on air is `24 + 4K`: header (12), batch ID (2), K (1), T (1),
//! prefixes (4K) and the 8-byte MAC.

use heapless::Vec;

use super::{LinkHeader, LinkKind, MAX_BODY, open, peek, seal};
use crate::error::Error;
use crate::keys::LinkKeys;
use crate::types::{DepotId, Prefix, StoreEpoch};

/// Most stored packets in one batch.
pub const MAX_K: usize = 32;
/// Largest symbol size T: 1 + the longest stored payload (147).
pub const MAX_T: usize = 148;
/// Smallest symbol size T: a length byte and a one-byte payload.
pub const MIN_T: usize = 2;

/// Bytes before the prefixes: batch ID (2), K (1) and T (1).
const FIXED: usize = 4;

/// Longest batch body: `4 + 4 * 32`.
pub const MAX_BODY_LEN: usize = FIXED + 4 * MAX_K;

const _: () = assert!(MAX_BODY_LEN <= MAX_BODY);

/// A batch packet's content.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Batch {
    /// The low 16 bits of the batch packet's send counter.
    pub batch_id: u16,
    /// Stored packets in the batch, 1 to 32.
    pub k: u8,
    /// Symbol size: 1 + the largest stored payload, 2 to 148.
    pub t: u8,
    /// Prefixes in source symbol order; `k` of them.
    pub prefixes: Vec<Prefix, MAX_K>,
}

impl Batch {
    /// `batch_id (2) || K (1) || T (1) || prefixes (4K)`, batch ID
    /// little-endian.
    ///
    /// `k` must equal the number of prefixes and `k` and `t` must be in
    /// range; anything else is [`Error::Invalid`].
    pub fn encode_body(&self) -> Result<Vec<u8, MAX_BODY_LEN>, Error> {
        self.check()?;
        let mut out = Vec::new();
        // The capacity is 4 + 4 * 32, and `check` bounded the prefixes.
        out.extend_from_slice(&self.batch_id.to_le_bytes()).unwrap();
        out.push(self.k).unwrap();
        out.push(self.t).unwrap();
        for prefix in &self.prefixes {
            out.extend_from_slice(&prefix.0).unwrap();
        }
        Ok(out)
    }

    /// The inverse of [`Batch::encode_body`]. A body whose length does not
    /// match its K, or whose K or T is out of range, is an error.
    pub fn decode_body(body: &[u8]) -> Result<Self, Error> {
        if body.len() < FIXED {
            return Err(Error::Truncated);
        }
        let batch_id = u16::from_le_bytes([body[0], body[1]]);
        let k = body[2];
        let t = body[3];
        check_k_t(k, t)?;
        let want = FIXED + 4 * usize::from(k);
        if body.len() < want {
            return Err(Error::Truncated);
        }
        if body.len() > want {
            return Err(Error::BadLength);
        }
        let mut prefixes = Vec::new();
        for chunk in body[FIXED..].chunks_exact(4) {
            // At most 32 chunks: `check_k_t` bounded K.
            prefixes
                .push(Prefix([chunk[0], chunk[1], chunk[2], chunk[3]]))
                .unwrap();
        }
        Ok(Self {
            batch_id,
            k,
            t,
            prefixes,
        })
    }

    fn check(&self) -> Result<(), Error> {
        check_k_t(self.k, self.t)?;
        if self.prefixes.len() != usize::from(self.k) {
            return Err(Error::Invalid("batch prefixes do not match K"));
        }
        Ok(())
    }
}

/// Checks K and T against the limits of a batch object.
pub(crate) fn check_k_t(k: u8, t: u8) -> Result<(), Error> {
    if k == 0 || usize::from(k) > MAX_K {
        return Err(Error::Invalid("batch K out of range"));
    }
    if usize::from(t) < MIN_T || usize::from(t) > MAX_T {
        return Err(Error::Invalid("batch T out of range"));
    }
    Ok(())
}

/// Seals a batch packet with its MAC. N is the send counter, whose low 16
/// bits must equal the batch's ID.
///
/// `path_bytes` is the length of the path it will travel, as for
/// [`seal`](super::seal). The packet is `24 + 4K` bytes, at most 152, so it
/// fits a path of up to 20 bytes.
pub fn seal_batch(
    keys: &LinkKeys,
    depot: DepotId,
    epoch: StoreEpoch,
    send_counter: u32,
    batch: &Batch,
    path_bytes: usize,
) -> Result<Vec<u8, 184>, Error> {
    if batch.batch_id != send_counter as u16 {
        return Err(Error::Invalid(
            "batch ID is not the low bits of the counter",
        ));
    }
    let body = batch.encode_body()?;
    let hdr = LinkHeader {
        kind: LinkKind::Batch,
        depot,
        epoch,
        n: send_counter.to_le_bytes(),
    };
    seal(keys, &hdr, 0, &body, true, path_bytes)
}

/// Opens a batch packet: checks the MAC, then that the batch ID in the body
/// is the low 16 bits of the send counter (a listener ignores a batch where
/// the two differ). Returns the clear header and the batch.
pub fn open_batch(keys: &LinkKeys, bytes: &[u8]) -> Result<(LinkHeader, Batch), Error> {
    if peek(bytes)?.kind != LinkKind::Batch {
        return Err(Error::Invalid("link kind is not a batch"));
    }
    let (hdr, body) = open(keys, bytes, 0, true)?;
    let batch = Batch::decode_body(&body)?;
    if batch.batch_id != u32::from_le_bytes(hdr.n) as u16 {
        return Err(Error::Invalid(
            "batch ID is not the low bits of the counter",
        ));
    }
    Ok((hdr, batch))
}

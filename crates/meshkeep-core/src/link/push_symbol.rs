//! Push symbols (wire format section 6, "Push symbol (link kind 7)").
//!
//! N is `batch ID (2) || ESI (2)`, little-endian. The body is K (1), T (1)
//! and one encoding symbol of T bytes. There is no MAC: a listener checks
//! decoded payloads against the content hash prefixes of the batch, then the
//! trailer and inner tag. Size `14 + T`, at most 162.

use heapless::Vec;

use super::batch::{MAX_T, check_k_t};
use super::{LinkHeader, LinkKind, open, peek, seal};
use crate::error::Error;
use crate::keys::LinkKeys;
use crate::types::{DepotId, StoreEpoch};

/// The content of a push symbol.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PushSymbol {
    pub batch_id: u16,
    /// Encoding symbol ID: below K for a source symbol, K upwards for repair.
    pub esi: u16,
    pub k: u8,
    pub t: u8,
    /// Exactly T bytes.
    pub symbol: Vec<u8, MAX_T>,
}

/// Seals a push symbol, with no MAC.
///
/// `path_bytes` is the length of the path it will travel, as for
/// [`seal`](super::seal). At T = 148 the packet is 162 bytes, which fits a
/// path of at most 10 bytes. K and T must be in range and the symbol exactly
/// T bytes.
pub fn seal_push_symbol(
    keys: &LinkKeys,
    depot: DepotId,
    epoch: StoreEpoch,
    sym: &PushSymbol,
    path_bytes: usize,
) -> Result<Vec<u8, 184>, Error> {
    check_k_t(sym.k, sym.t)?;
    if sym.symbol.len() != usize::from(sym.t) {
        return Err(Error::BadLength);
    }
    let mut body = Vec::<u8, { 2 + MAX_T }>::new();
    // The capacity is 150 and T is at most 148.
    body.push(sym.k).unwrap();
    body.push(sym.t).unwrap();
    body.extend_from_slice(&sym.symbol).unwrap();
    let mut n = [0u8; 4];
    n[..2].copy_from_slice(&sym.batch_id.to_le_bytes());
    n[2..].copy_from_slice(&sym.esi.to_le_bytes());
    let hdr = LinkHeader {
        kind: LinkKind::PushSymbol,
        depot,
        epoch,
        n,
    };
    seal(keys, &hdr, 0, &body, false, path_bytes)
}

/// Opens a push symbol. Returns the clear header and the symbol; a packet of
/// another kind, a body whose length disagrees with its T, or K or T out of
/// range is an error.
pub fn open_push_symbol(keys: &LinkKeys, bytes: &[u8]) -> Result<(LinkHeader, PushSymbol), Error> {
    if peek(bytes)?.kind != LinkKind::PushSymbol {
        return Err(Error::Invalid("link kind is not a push symbol"));
    }
    let (hdr, body) = open(keys, bytes, 0, false)?;
    if body.len() < 2 {
        return Err(Error::Truncated);
    }
    let (k, t) = (body[0], body[1]);
    check_k_t(k, t)?;
    let want = 2 + usize::from(t);
    if body.len() < want {
        return Err(Error::Truncated);
    }
    if body.len() > want {
        return Err(Error::BadLength);
    }
    let mut symbol = Vec::new();
    // T is at most 148.
    symbol.extend_from_slice(&body[2..]).unwrap();
    Ok((
        hdr,
        PushSymbol {
            batch_id: u16::from_le_bytes([hdr.n[0], hdr.n[1]]),
            esi: u16::from_le_bytes([hdr.n[2], hdr.n[3]]),
            k,
            t,
            symbol,
        },
    ))
}

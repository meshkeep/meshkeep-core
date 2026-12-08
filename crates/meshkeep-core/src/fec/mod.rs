//! RaptorQ (RFC 6330) forward error correction.
//!
//! This module is the only place in Meshkeep that encodes or decodes RaptorQ.
//! It uses the `raptorq` crate's object-level interface only
//! (`ObjectTransmissionInformation`, `Encoder`, `Decoder`), never the
//! source-block or matrix internals, so every encode and decode is a full
//! RFC 6330 implementation. See ADR 0028 in meshkeep-spec. The conformance
//! suite in `conformance/rfc6330` checks this module against an independent
//! implementation.
//!
//! The wrapper validates parameters and symbols and returns errors where the
//! underlying crate would panic.
#![cfg(feature = "raptorq")]

use alloc::vec::Vec;

use crate::Error;

// Kept at src/coded.rs; declared here so that only this directory names the
// crate (check-boundary.sh).
#[path = "../coded.rs"]
pub mod coded;

/// Largest transfer length F (RFC 6330 section 4.3, errata 5548).
pub const MAX_TRANSFER_LENGTH: u64 = 942_574_504_275;
/// Largest number of source symbols in one source block (K'_max).
pub const MAX_SOURCE_SYMBOLS: u64 = 56_403;
/// Encoding symbol IDs are 24 bits.
pub const MAX_ESI: u32 = (1 << 24) - 1;

/// Object Transmission Information: F, T, Z, N and Al (RFC 6330 section 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Oti {
    transfer_length: u64,
    symbol_size: u16,
    source_blocks: u8,
    sub_blocks: u16,
    alignment: u8,
}

impl Oti {
    /// Checks the parameters against RFC 6330 section 4.4.1.2.
    pub fn new(
        transfer_length: u64,
        symbol_size: u16,
        source_blocks: u8,
        sub_blocks: u16,
        alignment: u8,
    ) -> Result<Self, Error> {
        if transfer_length == 0 || transfer_length > MAX_TRANSFER_LENGTH {
            return Err(Error::Invalid("transfer length out of range"));
        }
        if alignment == 0 || symbol_size == 0 || !symbol_size.is_multiple_of(u16::from(alignment)) {
            return Err(Error::Invalid(
                "symbol size must be a non-zero multiple of Al",
            ));
        }
        if sub_blocks == 0 || sub_blocks > symbol_size / u16::from(alignment) {
            return Err(Error::Invalid("sub-blocks must be from 1 to T/Al"));
        }
        let kt = transfer_length.div_ceil(u64::from(symbol_size));
        if source_blocks == 0 || u64::from(source_blocks) > kt {
            return Err(Error::Invalid("source blocks must be from 1 to ceil(F/T)"));
        }
        if kt.div_ceil(u64::from(source_blocks)) > MAX_SOURCE_SYMBOLS {
            return Err(Error::Invalid("source block larger than K'max"));
        }
        Ok(Self {
            transfer_length,
            symbol_size,
            source_blocks,
            sub_blocks,
            alignment,
        })
    }

    pub fn transfer_length(&self) -> u64 {
        self.transfer_length
    }

    pub fn symbol_size(&self) -> u16 {
        self.symbol_size
    }

    pub fn source_blocks(&self) -> u8 {
        self.source_blocks
    }

    pub fn sub_blocks(&self) -> u16 {
        self.sub_blocks
    }

    pub fn alignment(&self) -> u8 {
        self.alignment
    }

    /// Number of source symbols in source block `sbn` (RFC 6330 section 4.4.1.2).
    pub fn source_symbols(&self, sbn: u8) -> Option<u32> {
        if sbn >= self.source_blocks {
            return None;
        }
        let kt = self.transfer_length.div_ceil(u64::from(self.symbol_size));
        let z = u64::from(self.source_blocks);
        let kl = kt.div_ceil(z);
        let ks = kt / z;
        let zl = kt - ks * z;
        let k = if u64::from(sbn) < zl { kl } else { ks };
        Some(k as u32)
    }

    fn inner(&self) -> raptorq::ObjectTransmissionInformation {
        raptorq::ObjectTransmissionInformation::new(
            self.transfer_length,
            self.symbol_size,
            self.source_blocks,
            self.sub_blocks,
            self.alignment,
        )
    }
}

/// One encoding symbol: source block number, encoding symbol ID and T bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub sbn: u8,
    pub esi: u32,
    pub data: Vec<u8>,
}

/// Encodes one object.
pub struct Encoder {
    oti: Oti,
    inner: raptorq::Encoder,
}

impl Encoder {
    /// `data` must be exactly F bytes.
    pub fn new(data: &[u8], oti: Oti) -> Result<Self, Error> {
        if data.len() as u64 != oti.transfer_length {
            return Err(Error::BadLength);
        }
        Ok(Self {
            oti,
            inner: raptorq::Encoder::new(data, oti.inner()),
        })
    }

    pub fn oti(&self) -> Oti {
        self.oti
    }

    /// For each source block in order: its K source symbols (ESI 0 to K-1),
    /// then `repair` repair symbols (ESI K to K+repair-1).
    pub fn symbols(&self, repair: u32) -> Result<Vec<Symbol>, Error> {
        let k_max = self.oti.source_symbols(0).unwrap_or(0);
        if u64::from(k_max) + u64::from(repair) > u64::from(MAX_ESI) + 1 {
            return Err(Error::Invalid("ESI beyond 24 bits"));
        }
        Ok(self
            .inner
            .get_encoded_packets(repair)
            .into_iter()
            .map(|p| {
                let (id, data) = p.split();
                Symbol {
                    sbn: id.source_block_number(),
                    esi: id.encoding_symbol_id(),
                    data,
                }
            })
            .collect())
    }
}

/// Decodes one object from symbols received in any order.
pub struct Decoder {
    oti: Oti,
    inner: raptorq::Decoder,
    done: Option<Vec<u8>>,
}

impl Decoder {
    pub fn new(oti: Oti) -> Self {
        Self {
            oti,
            inner: raptorq::Decoder::new(oti.inner()),
            done: None,
        }
    }

    pub fn oti(&self) -> Oti {
        self.oti
    }

    /// Adds one symbol. Returns the object once it can be recovered.
    pub fn push(&mut self, symbol: Symbol) -> Result<Option<&[u8]>, Error> {
        if symbol.sbn >= self.oti.source_blocks || symbol.esi > MAX_ESI {
            return Err(Error::Invalid("symbol outside the object"));
        }
        if symbol.data.len() != usize::from(self.oti.symbol_size) {
            return Err(Error::BadLength);
        }
        if self.done.is_none() {
            let id = raptorq::PayloadId::new(symbol.sbn, symbol.esi);
            self.done = self
                .inner
                .decode(raptorq::EncodingPacket::new(id, symbol.data));
        }
        Ok(self.done.as_deref())
    }

    /// The object, once recovered.
    pub fn object(&self) -> Option<&[u8]> {
        self.done.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(len: usize) -> Vec<u8> {
        let mut s: u32 = 0x6330_0001;
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                s as u8
            })
            .collect()
    }

    #[test]
    fn oti_rejects_invalid() {
        assert!(Oti::new(0, 90, 1, 1, 1).is_err());
        assert!(Oti::new(MAX_TRANSFER_LENGTH + 1, 1024, 255, 1, 1).is_err());
        assert!(Oti::new(100, 0, 1, 1, 1).is_err());
        assert!(Oti::new(100, 10, 1, 1, 4).is_err());
        assert!(Oti::new(100, 10, 1, 1, 0).is_err());
        assert!(Oti::new(100, 8, 1, 0, 1).is_err());
        assert!(Oti::new(100, 8, 1, 3, 4).is_err());
        assert!(Oti::new(100, 10, 0, 1, 1).is_err());
        assert!(Oti::new(100, 10, 11, 1, 1).is_err());
        assert!(Oti::new(56_404, 1, 1, 1, 1).is_err());
        assert!(Oti::new(56_403, 1, 1, 1, 1).is_ok());
        assert!(Oti::new(100, 8, 1, 2, 4).is_ok());
    }

    #[test]
    fn source_symbols_per_block() {
        let oti = Oti::new(601 * 40, 40, 3, 1, 1).unwrap();
        assert_eq!(oti.source_symbols(0), Some(201));
        assert_eq!(oti.source_symbols(1), Some(200));
        assert_eq!(oti.source_symbols(2), Some(200));
        assert_eq!(oti.source_symbols(3), None);
    }

    #[test]
    fn round_trip_from_repair_only() {
        let oti = Oti::new(3 * 90 - 7, 90, 1, 1, 1).unwrap();
        let obj = data(oti.transfer_length() as usize);
        let enc = Encoder::new(&obj, oti).unwrap();
        let syms = enc.symbols(8).unwrap();
        assert_eq!(syms.len(), 11);
        let mut dec = Decoder::new(oti);
        let mut out = None;
        for s in syms.into_iter().filter(|s| s.esi >= 3) {
            if let Some(o) = dec.push(s).unwrap() {
                out = Some(o.to_vec());
                break;
            }
        }
        assert_eq!(out.as_deref(), Some(&obj[..]));
    }

    #[test]
    fn rejects_bad_input() {
        let oti = Oti::new(180, 90, 1, 1, 1).unwrap();
        assert_eq!(Encoder::new(&[0; 179], oti).err(), Some(Error::BadLength));
        let mut dec = Decoder::new(oti);
        let bad_len = Symbol {
            sbn: 0,
            esi: 0,
            data: alloc::vec![0; 89],
        };
        assert_eq!(dec.push(bad_len), Err(Error::BadLength));
        let bad_sbn = Symbol {
            sbn: 1,
            esi: 0,
            data: alloc::vec![0; 90],
        };
        assert!(dec.push(bad_sbn).is_err());
        let enc = Encoder::new(&[0; 180], oti).unwrap();
        assert!(enc.symbols(MAX_ESI).is_err());
    }
}

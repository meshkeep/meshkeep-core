//! Shared types.

use crate::error::Error;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct DepotId(pub [u8; 4]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct StoreEpoch(pub u16);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PacketHash(pub [u8; 8]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Prefix(pub [u8; 4]);

impl PacketHash {
    /// The first four bytes.
    pub fn prefix(&self) -> Prefix {
        Prefix([self.0[0], self.0[1], self.0[2], self.0[3]])
    }
}

const MAX_PATH_BYTES: usize = 64;

/// A MeshCore path: path_len bits 7-6 = hash size - 1, bits 5-0 = hop count.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Path {
    hash_size: u8,
    bytes: heapless::Vec<u8, MAX_PATH_BYTES>,
}

impl Path {
    /// An empty path. `hash_size` must be 1 to 3; other values panic.
    pub fn empty(hash_size: u8) -> Self {
        assert!((1..=3).contains(&hash_size), "hash size must be 1 to 3");
        Self {
            hash_size,
            bytes: heapless::Vec::new(),
        }
    }

    pub fn from_wire(path_len: u8, bytes: &[u8]) -> Result<Self, Error> {
        let hash_size = (path_len >> 6) + 1;
        if hash_size == 4 {
            return Err(Error::Invalid("path hash size 4"));
        }
        let hops = (path_len & 0x3f) as usize;
        let expected = hops * hash_size as usize;
        if expected > MAX_PATH_BYTES {
            return Err(Error::TooLong);
        }
        if bytes.len() != expected {
            return Err(Error::BadLength);
        }
        let mut v = heapless::Vec::new();
        v.extend_from_slice(bytes).map_err(|_| Error::TooLong)?;
        Ok(Self {
            hash_size,
            bytes: v,
        })
    }

    pub fn path_len_byte(&self) -> u8 {
        ((self.hash_size - 1) << 6) | (self.hops() as u8)
    }

    pub fn hops(&self) -> usize {
        self.bytes.len() / self.hash_size as usize
    }

    pub fn hash_size(&self) -> u8 {
        self.hash_size
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reverses hop order, not bytes within a hop.
    pub fn reversed(&self) -> Self {
        let hs = self.hash_size as usize;
        let mut v = heapless::Vec::new();
        for hop in self.bytes.chunks(hs).rev() {
            // Capacity equals the source length, so this cannot fail.
            let _ = v.extend_from_slice(hop);
        }
        Self {
            hash_size: self.hash_size,
            bytes: v,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_hash_size_two() {
        let p = Path::from_wire(0x40, &[]).unwrap();
        assert_eq!(p.hops(), 0);
        assert_eq!(p.hash_size(), 2);
        assert_eq!(p.path_len_byte(), 0x40);
    }

    #[test]
    fn three_hops() {
        let p = Path::from_wire(0x43, &[1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(p.hops(), 3);
        assert_eq!(p.bytes(), &[1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn bad_length() {
        assert_eq!(
            Path::from_wire(0x43, &[1, 2, 3, 4, 5]),
            Err(Error::BadLength)
        );
        assert_eq!(Path::from_wire(0x43, &[0; 7]), Err(Error::BadLength));
    }

    #[test]
    fn hash_size_bits_11_invalid() {
        assert!(matches!(Path::from_wire(0xc0, &[]), Err(Error::Invalid(_))));
    }

    #[test]
    fn too_long() {
        // 63 hops of 3 bytes is 189 bytes, over capacity.
        assert_eq!(Path::from_wire(0x80 | 63, &[0; 189]), Err(Error::TooLong));
    }

    #[test]
    fn reversed_keeps_hop_bytes() {
        let p = Path::from_wire(0x43, &[0xa1, 0xa2, 0xb1, 0xb2, 0xc1, 0xc2]).unwrap();
        assert_eq!(p.reversed().bytes(), &[0xc1, 0xc2, 0xb1, 0xb2, 0xa1, 0xa2]);
        assert_eq!(p.reversed().reversed(), p);
    }

    #[test]
    fn round_trip_hash_sizes() {
        for hs in 1u8..=3 {
            let hops = 4u8;
            let bytes: [u8; 12] = core::array::from_fn(|i| i as u8 + 1);
            let n = hops as usize * hs as usize;
            let len = ((hs - 1) << 6) | hops;
            let p = Path::from_wire(len, &bytes[..n]).unwrap();
            assert_eq!(p.hash_size(), hs);
            assert_eq!(p.hops(), hops as usize);
            assert_eq!(p.path_len_byte(), len);
            assert_eq!(p.bytes(), &bytes[..n]);
        }
    }

    #[test]
    fn empty_constructor() {
        let p = Path::empty(3);
        assert_eq!(p.path_len_byte(), 0x80);
        assert_eq!(p.hops(), 0);
    }

    #[test]
    fn prefix_is_first_four() {
        let h = PacketHash([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(h.prefix(), Prefix([1, 2, 3, 4]));
    }
}

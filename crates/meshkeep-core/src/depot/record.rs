//! The depot channel record (wire format section 8): what an organiser's
//! app, `mkhost` or the depot's web page gives a depot per channel.
//!
//! Fields in order: channel hash (1), depot ID (4), K_depot (32), K_lenc(D)
//! (16), K_lmac(D) (32), area path count (1, at most 8), then each path as
//! `path_len || path` (at most 32 path bytes). At most 350 bytes.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use super::MAX_AREA_PATHS;
use crate::error::Error;
use crate::keys::{ChannelSecret, DepotChannelKeys, LinkKeys, MemberKeys};
use crate::types::{DepotId, Path};

/// Fixed part: everything before the area paths.
const FIXED: usize = 1 + 4 + 32 + 16 + 32 + 1;
/// Longest area path, in bytes.
pub const MAX_PATH_BYTES: usize = 32;
/// Longest record: the fixed part and 8 paths of 32 bytes.
pub const MAX_RECORD_BYTES: usize = FIXED + MAX_AREA_PATHS * (1 + MAX_PATH_BYTES);

/// What a depot receives per channel.
#[derive(Clone, Debug)]
pub struct DepotChannelRecord {
    pub keys: DepotChannelKeys,
    pub area_paths: Vec<Path>,
}

impl DepotChannelRecord {
    /// Reads a record. A record that is short, long, has more than 8 paths,
    /// a path over 32 bytes or trailing bytes is refused.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() > MAX_RECORD_BYTES {
            return Err(Error::BadLength);
        }
        if b.len() < FIXED {
            return Err(Error::Truncated);
        }
        let mut depot = [0u8; 32];
        depot.copy_from_slice(&b[5..37]);
        let mut enc = [0u8; 16];
        enc.copy_from_slice(&b[37..53]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&b[53..85]);
        let count = usize::from(b[85]);
        if count > MAX_AREA_PATHS {
            return Err(Error::TooLong);
        }
        let mut at = FIXED;
        let mut area_paths = Vec::with_capacity(count);
        for _ in 0..count {
            let &len = b.get(at).ok_or(Error::Truncated)?;
            let hash_size = usize::from(len >> 6) + 1;
            let bytes = usize::from(len & 0x3f) * hash_size;
            if bytes > MAX_PATH_BYTES {
                return Err(Error::TooLong);
            }
            let path = b.get(at + 1..at + 1 + bytes).ok_or(Error::Truncated)?;
            area_paths.push(Path::from_wire(len, path)?);
            at += 1 + bytes;
        }
        if at != b.len() {
            return Err(Error::BadLength);
        }
        Ok(Self {
            keys: DepotChannelKeys {
                channel_hash: b[0],
                depot_id: DepotId([b[1], b[2], b[3], b[4]]),
                depot,
                link: LinkKeys { enc, mac },
            },
            area_paths,
        })
    }

    /// The bytes [`Self::from_bytes`] reads. More than 8 paths, or a path
    /// over 32 bytes, is [`Error::TooLong`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.area_paths.len() > MAX_AREA_PATHS
            || self
                .area_paths
                .iter()
                .any(|p| p.bytes().len() > MAX_PATH_BYTES)
        {
            return Err(Error::TooLong);
        }
        let mut out = Vec::with_capacity(FIXED);
        out.push(self.keys.channel_hash);
        out.extend_from_slice(&self.keys.depot_id.0);
        out.extend_from_slice(&self.keys.depot);
        out.extend_from_slice(&self.keys.link.enc);
        out.extend_from_slice(&self.keys.link.mac);
        out.extend_from_slice(&self.paths_bytes());
        Ok(out)
    }

    /// Area path count then each path as `path_len || path`: the part of the
    /// record the digest covers.
    fn paths_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.area_paths.len() as u8);
        for p in &self.area_paths {
            out.push(p.path_len_byte());
            out.extend_from_slice(p.bytes());
        }
        out
    }

    /// SHA-256 over the area path count and paths, bytes 0 to 3
    /// (`DEPOT_CHANNEL`'s area paths digest).
    pub fn paths_digest(&self) -> [u8; 4] {
        paths_digest(&self.area_paths)
    }

    /// True if `other` is the same channel under the same depot ID and keys,
    /// whatever its area paths.
    pub fn same_keys(&self, other: &DepotChannelKeys) -> bool {
        same_keys(&self.keys, other)
    }
}

/// The area paths digest for `paths`: SHA-256 over the count and the
/// `path_len || path` of each, bytes 0 to 3.
pub fn paths_digest(paths: &[Path]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update([paths.len() as u8]);
    for p in paths {
        h.update([p.path_len_byte()]);
        h.update(p.bytes());
    }
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// Same channel hash, depot ID and every key.
pub(crate) fn same_keys(a: &DepotChannelKeys, b: &DepotChannelKeys) -> bool {
    a.channel_hash == b.channel_hash
        && a.depot_id == b.depot_id
        && a.depot == b.depot
        && a.link.enc == b.link.enc
        && a.link.mac == b.link.mac
}

/// The record for depot `d` of the channel `secret`, with `area_paths` each
/// as `path_len || path`. This is what `Session::depot_record` and the depot
/// web page call.
pub fn depot_record(
    secret: &ChannelSecret,
    d: DepotId,
    area_paths: &[&[u8]],
) -> Result<Vec<u8>, Error> {
    if area_paths.len() > MAX_AREA_PATHS {
        return Err(Error::TooLong);
    }
    let mut paths = Vec::with_capacity(area_paths.len());
    for p in area_paths {
        let (&len, rest) = p.split_first().ok_or(Error::Truncated)?;
        if rest.len() > MAX_PATH_BYTES {
            return Err(Error::TooLong);
        }
        paths.push(Path::from_wire(len, rest)?);
    }
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(secret), d);
    DepotChannelRecord {
        keys,
        area_paths: paths,
    }
    .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: ChannelSecret = ChannelSecret([7; 16]);
    const D: DepotId = DepotId([1, 2, 3, 4]);

    fn path(n: usize) -> Vec<u8> {
        // hash size 1, n hops
        let mut v = alloc::vec![n as u8];
        v.extend((0..n).map(|i| i as u8 + 1));
        v
    }

    #[test]
    fn round_trip_with_zero_and_eight_paths() {
        for n in [0usize, 8] {
            let ps: Vec<Vec<u8>> = (0..n).map(|i| path(i + 1)).collect();
            let refs: Vec<&[u8]> = ps.iter().map(Vec::as_slice).collect();
            let bytes = depot_record(&SECRET, D, &refs).unwrap();
            let rec = DepotChannelRecord::from_bytes(&bytes).unwrap();
            assert_eq!(rec.area_paths.len(), n);
            assert_eq!(rec.to_bytes().unwrap(), bytes);
            assert_eq!(rec.keys.depot_id, D);
        }
    }

    #[test]
    fn largest_record_is_350_bytes() {
        // 8 paths of 32 bytes: hash size 1, 32 hops.
        let p = path(32);
        let refs: Vec<&[u8]> = (0..8).map(|_| p.as_slice()).collect();
        let bytes = depot_record(&SECRET, D, &refs).unwrap();
        assert_eq!(bytes.len(), 350);
        assert!(DepotChannelRecord::from_bytes(&bytes).is_ok());
        let mut long = bytes;
        long.push(0);
        assert_eq!(
            DepotChannelRecord::from_bytes(&long).unwrap_err(),
            Error::BadLength
        );
    }

    #[test]
    fn nine_paths_and_a_33_byte_path_are_refused() {
        let p = path(1);
        let refs: Vec<&[u8]> = (0..9).map(|_| p.as_slice()).collect();
        assert!(depot_record(&SECRET, D, &refs).is_err());
        let long = path(33);
        assert!(depot_record(&SECRET, D, &[long.as_slice()]).is_err());
        // On the read side: nine paths under the 350-byte cap, and a 33-byte path.
        let mut b = depot_record(&SECRET, D, &[]).unwrap();
        b[85] = 9;
        for _ in 0..9 {
            b.extend_from_slice(&[0]);
        }
        assert!(DepotChannelRecord::from_bytes(&b).is_err());
        let mut b = depot_record(&SECRET, D, &[]).unwrap();
        b[85] = 1;
        b.extend_from_slice(&long);
        assert!(DepotChannelRecord::from_bytes(&b).is_err());
    }

    #[test]
    fn digest_matches_an_independent_computation() {
        let p = path(2);
        let bytes = depot_record(&SECRET, D, &[p.as_slice()]).unwrap();
        let rec = DepotChannelRecord::from_bytes(&bytes).unwrap();
        // Count 1, path_len 2, hops 1 and 2.
        let d = Sha256::digest([1u8, 2, 1, 2]);
        assert_eq!(rec.paths_digest(), [d[0], d[1], d[2], d[3]]);
        // No paths: the digest of the single count byte.
        let none = DepotChannelRecord::from_bytes(&depot_record(&SECRET, D, &[]).unwrap()).unwrap();
        let d = Sha256::digest([0u8]);
        assert_eq!(none.paths_digest(), [d[0], d[1], d[2], d[3]]);
    }

    #[test]
    fn short_records_are_refused() {
        let b = depot_record(&SECRET, D, &[]).unwrap();
        assert!(DepotChannelRecord::from_bytes(&b[..b.len() - 1]).is_err());
    }
}

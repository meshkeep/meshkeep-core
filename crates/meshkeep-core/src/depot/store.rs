//! The depot's packet store: the interface the depot machine uses and an
//! in-memory implementation for tests and the simulator.
//!
//! One `Store` holds one channel in one epoch. Format, eviction and what the
//! announcement reports are in docs/depot-store.md; the flash and file
//! backends implement this trait over the log described there.
//!
//! Arrival indices start at 1 and are assigned by `append`. Eviction removes
//! the oldest packet and never lowers `newest_index`, so the held indices are
//! always one contiguous run.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::time::Millis;
use crate::types::{PacketHash, Prefix, StoreEpoch};

/// Most entries one `list_since` call returns (wire format, list).
pub const MAX_LIST: u8 = 32;

/// Bytes charged per packet on top of its payload. The packet record frame
/// without path or payload is 27 bytes (depot-store.md, Packet).
pub const RECORD_OVERHEAD: u32 = 27;

/// Longest payload a store accepts: the largest `GRP_DATA` payload on air.
pub const MAX_PAYLOAD: usize = crate::raw::MAX_APP_RX_LOG;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// The device refused a write or erase. State is unchanged.
    Write,
    /// No room for the record; evict and try again.
    Full,
    /// The hash is already held. Callers check `contains` first.
    Duplicate,
    /// The payload is longer than `MAX_PAYLOAD`.
    TooLong,
    /// Every arrival index of the epoch has been used.
    IndexExhausted,
    /// Nothing held to evict.
    Empty,
}

pub trait Store {
    fn epoch(&self) -> StoreEpoch;
    fn contains(&self, hash: &PacketHash) -> bool;
    /// Stores one packet and returns its arrival index. The packet is held
    /// but not necessarily durable until `flush` returns `Ok`.
    fn append(&mut self, hash: PacketHash, payload: &[u8], now: Millis) -> Result<u32, StoreError>;
    /// Durable when `Ok`.
    fn flush(&mut self) -> Result<(), StoreError>;
    /// The payload of the first held packet whose hash starts with `prefix`,
    /// in arrival order.
    fn get_by_prefix(&self, prefix: &Prefix) -> Option<Vec<u8>>;
    /// Up to `max` (at most `MAX_LIST`) entries with an index above `since`,
    /// in arrival order, and whether more follow. A `since` below the oldest
    /// held index starts at the oldest.
    fn list_since(&self, since: u32, max: u8) -> (Vec<(u32, Prefix)>, bool);
    /// Last arrival index assigned in this epoch; 0 before the first packet.
    fn newest_index(&self) -> u32;
    fn held(&self) -> u32;
    /// Arrival time of the oldest held packet.
    fn oldest_arrival(&self) -> Option<Millis>;
    /// XOR of the first four hash bytes (little-endian) of every packet held.
    fn fingerprint(&self) -> u32;
    /// Space used, 0 to 1000.
    fn usage_permille(&self) -> u16;
    /// Drops the oldest held packet.
    fn evict_oldest(&mut self) -> Result<(), StoreError>;
}

struct Entry {
    index: u32,
    hash: PacketHash,
    arrival: Millis,
    payload: Vec<u8>,
}

fn hash_word(hash: &PacketHash) -> u32 {
    u32::from_le_bytes([hash.0[0], hash.0[1], hash.0[2], hash.0[3]])
}

fn cost(payload_len: usize) -> u64 {
    RECORD_OVERHEAD as u64 + payload_len as u64
}

/// A store in memory. Capacity is in bytes, each packet costing its payload
/// plus `RECORD_OVERHEAD`.
pub struct MemStore {
    epoch: StoreEpoch,
    capacity: u64,
    used: u64,
    entries: VecDeque<Entry>,
    newest: u32,
    fingerprint: u32,
    fail_writes: bool,
}

impl MemStore {
    pub fn new(epoch: StoreEpoch, capacity_bytes: u32) -> Self {
        Self {
            epoch,
            capacity: capacity_bytes as u64,
            used: 0,
            entries: VecDeque::new(),
            newest: 0,
            fingerprint: 0,
            fail_writes: false,
        }
    }

    /// While set, `append`, `flush` and `evict_oldest` fail with
    /// `StoreError::Write` and change nothing.
    pub fn set_fail_writes(&mut self, fail: bool) {
        self.fail_writes = fail;
    }

    /// Starts the index run at `newest` so tests can reach the end of the
    /// index space. Only valid on an empty store.
    pub fn set_newest_index(&mut self, newest: u32) {
        if self.entries.is_empty() {
            self.newest = newest;
        }
    }
}

impl Store for MemStore {
    fn epoch(&self) -> StoreEpoch {
        self.epoch
    }

    fn contains(&self, hash: &PacketHash) -> bool {
        self.entries.iter().any(|e| e.hash == *hash)
    }

    fn append(&mut self, hash: PacketHash, payload: &[u8], now: Millis) -> Result<u32, StoreError> {
        if self.fail_writes {
            return Err(StoreError::Write);
        }
        if payload.len() > MAX_PAYLOAD {
            return Err(StoreError::TooLong);
        }
        if self.contains(&hash) {
            return Err(StoreError::Duplicate);
        }
        let c = cost(payload.len());
        if self.used + c > self.capacity {
            return Err(StoreError::Full);
        }
        let index = self
            .newest
            .checked_add(1)
            .ok_or(StoreError::IndexExhausted)?;
        self.entries.push_back(Entry {
            index,
            hash,
            arrival: now,
            payload: payload.to_vec(),
        });
        self.newest = index;
        self.used += c;
        self.fingerprint ^= hash_word(&hash);
        Ok(index)
    }

    fn flush(&mut self) -> Result<(), StoreError> {
        if self.fail_writes {
            Err(StoreError::Write)
        } else {
            Ok(())
        }
    }

    fn get_by_prefix(&self, prefix: &Prefix) -> Option<Vec<u8>> {
        self.entries
            .iter()
            .find(|e| e.hash.prefix() == *prefix)
            .map(|e| e.payload.clone())
    }

    fn list_since(&self, since: u32, max: u8) -> (Vec<(u32, Prefix)>, bool) {
        let max = max.min(MAX_LIST) as usize;
        // Indices are contiguous, so the first entry above `since` is found
        // by position; a binary search keeps this cheap on large stores.
        let start = self.entries.partition_point(|e| e.index <= since);
        let mut out = Vec::new();
        for e in self.entries.iter().skip(start).take(max) {
            out.push((e.index, e.hash.prefix()));
        }
        let more = self.entries.len() > start + out.len();
        (out, more)
    }

    fn newest_index(&self) -> u32 {
        self.newest
    }

    fn held(&self) -> u32 {
        self.entries.len() as u32
    }

    fn oldest_arrival(&self) -> Option<Millis> {
        self.entries.front().map(|e| e.arrival)
    }

    fn fingerprint(&self) -> u32 {
        self.fingerprint
    }

    fn usage_permille(&self) -> u16 {
        if self.capacity == 0 {
            return 1000;
        }
        (self.used.saturating_mul(1000) / self.capacity).min(1000) as u16
    }

    fn evict_oldest(&mut self) -> Result<(), StoreError> {
        if self.fail_writes {
            return Err(StoreError::Write);
        }
        let e = self.entries.pop_front().ok_or(StoreError::Empty)?;
        self.used -= cost(e.payload.len());
        self.fingerprint ^= hash_word(&e.hash);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> PacketHash {
        PacketHash([n, n ^ 1, n ^ 2, n ^ 3, n, 0, 0, 1])
    }

    fn store(cap: u32) -> MemStore {
        MemStore::new(StoreEpoch(7), cap)
    }

    #[test]
    fn first_packet_is_index_one_and_listed() {
        let mut s = store(10_000);
        assert_eq!(s.newest_index(), 0);
        assert_eq!(s.append(h(1), b"abc", 100), Ok(1));
        assert_eq!(s.newest_index(), 1);
        assert_eq!(s.held(), 1);
        let (list, more) = s.list_since(0, 32);
        assert_eq!(list, alloc::vec![(1, h(1).prefix())]);
        assert!(!more);
        assert_eq!(s.epoch(), StoreEpoch(7));
    }

    #[test]
    fn more_is_set_when_entries_remain() {
        let mut s = store(100_000);
        for n in 0..40u8 {
            s.append(h(n), b"x", n as u64).unwrap();
        }
        let (list, more) = s.list_since(0, 32);
        assert_eq!(list.len(), 32);
        assert_eq!(list[0].0, 1);
        assert_eq!(list[31].0, 32);
        assert!(more);
        let (list, more) = s.list_since(32, 32);
        assert_eq!(list.len(), 8);
        assert!(!more);
        // A max above the wire limit is capped.
        let (list, _) = s.list_since(0, 255);
        assert_eq!(list.len(), 32);
        let (list, more) = s.list_since(0, 0);
        assert!(list.is_empty());
        assert!(more);
        let (list, more) = s.list_since(40, 32);
        assert!(list.is_empty());
        assert!(!more);
        let (list, more) = s.list_since(u32::MAX, 32);
        assert!(list.is_empty());
        assert!(!more);
    }

    #[test]
    fn fingerprint_xors_in_and_out() {
        let mut s = store(10_000);
        assert_eq!(s.fingerprint(), 0);
        s.append(h(1), b"a", 0).unwrap();
        s.append(h(2), b"b", 0).unwrap();
        let w = |n: u8| u32::from_le_bytes([n, n ^ 1, n ^ 2, n ^ 3]);
        assert_eq!(s.fingerprint(), w(1) ^ w(2));
        s.evict_oldest().unwrap();
        assert_eq!(s.fingerprint(), w(2));
        s.evict_oldest().unwrap();
        assert_eq!(s.fingerprint(), 0);
    }

    #[test]
    fn eviction_is_oldest_first() {
        let mut s = store(10_000);
        s.append(h(1), b"one", 10).unwrap();
        s.append(h(2), b"two", 20).unwrap();
        s.append(h(3), b"three", 30).unwrap();
        assert_eq!(s.oldest_arrival(), Some(10));
        s.evict_oldest().unwrap();
        assert_eq!(s.oldest_arrival(), Some(20));
        assert!(!s.contains(&h(1)));
        assert!(s.contains(&h(2)));
        assert_eq!(s.held(), 2);
        // The index never goes back.
        assert_eq!(s.newest_index(), 3);
        let (list, _) = s.list_since(0, 32);
        assert_eq!(list.iter().map(|e| e.0).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(s.append(h(4), b"four", 40), Ok(4));
        s.evict_oldest().unwrap();
        s.evict_oldest().unwrap();
        s.evict_oldest().unwrap();
        assert_eq!(s.oldest_arrival(), None);
        assert_eq!(s.evict_oldest(), Err(StoreError::Empty));
        assert_eq!(s.newest_index(), 4);
        assert_eq!(s.append(h(5), b"five", 50), Ok(5));
    }

    #[test]
    fn failing_write_leaves_state_unchanged() {
        let mut s = store(10_000);
        s.append(h(1), b"one", 10).unwrap();
        let fp = s.fingerprint();
        s.set_fail_writes(true);
        assert_eq!(s.append(h(2), b"two", 20), Err(StoreError::Write));
        assert_eq!(s.flush(), Err(StoreError::Write));
        assert_eq!(s.evict_oldest(), Err(StoreError::Write));
        assert_eq!(s.held(), 1);
        assert_eq!(s.newest_index(), 1);
        assert_eq!(s.fingerprint(), fp);
        assert!(!s.contains(&h(2)));
        assert!(s.contains(&h(1)));
        assert_eq!(s.oldest_arrival(), Some(10));
        s.set_fail_writes(false);
        assert_eq!(s.flush(), Ok(()));
        assert_eq!(s.append(h(2), b"two", 20), Ok(2));
    }

    #[test]
    fn full_store_refuses_until_evicted() {
        // Each packet costs 27 + 3 = 30 bytes.
        let mut s = store(90);
        for n in 1..=3u8 {
            s.append(h(n), b"abc", 0).unwrap();
        }
        assert_eq!(s.usage_permille(), 1000);
        assert_eq!(s.append(h(4), b"abc", 0), Err(StoreError::Full));
        assert_eq!(s.held(), 3);
        assert_eq!(s.newest_index(), 3);
        s.evict_oldest().unwrap();
        assert_eq!(s.usage_permille(), 666);
        assert_eq!(s.append(h(4), b"abc", 0), Ok(4));
    }

    #[test]
    fn usage_is_zero_empty_and_safe_at_zero_capacity() {
        assert_eq!(store(1000).usage_permille(), 0);
        let mut z = store(0);
        assert_eq!(z.usage_permille(), 1000);
        assert_eq!(z.append(h(1), b"", 0), Err(StoreError::Full));
    }

    #[test]
    fn duplicate_and_oversize_refused() {
        let mut s = store(100_000);
        s.append(h(1), b"a", 0).unwrap();
        assert_eq!(s.append(h(1), b"a", 1), Err(StoreError::Duplicate));
        assert_eq!(s.held(), 1);
        let big = alloc::vec![0u8; MAX_PAYLOAD + 1];
        assert_eq!(s.append(h(2), &big, 0), Err(StoreError::TooLong));
        let ok = alloc::vec![0u8; MAX_PAYLOAD];
        assert_eq!(s.append(h(2), &ok, 0), Ok(2));
    }

    #[test]
    fn get_by_prefix_returns_payload() {
        let mut s = store(10_000);
        s.append(h(1), b"one", 0).unwrap();
        s.append(h(2), b"two", 0).unwrap();
        assert_eq!(s.get_by_prefix(&h(2).prefix()), Some(b"two".to_vec()));
        assert_eq!(s.get_by_prefix(&Prefix([9, 9, 9, 9])), None);
        s.evict_oldest().unwrap();
        assert_eq!(s.get_by_prefix(&h(1).prefix()), None);
    }

    #[test]
    fn index_exhaustion_is_an_error_not_a_wrap() {
        let mut s = store(10_000);
        s.set_newest_index(u32::MAX - 1);
        assert_eq!(s.append(h(1), b"a", 0), Ok(u32::MAX));
        assert_eq!(s.append(h(2), b"a", 0), Err(StoreError::IndexExhausted));
        assert_eq!(s.held(), 1);
        assert_eq!(s.newest_index(), u32::MAX);
    }
}

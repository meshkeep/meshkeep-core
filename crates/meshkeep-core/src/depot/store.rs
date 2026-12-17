//! The depot's packet store: the interface the depot machine uses and an
//! in-memory implementation that models the log of docs/depot-store.md.
//!
//! One `Store` is the whole log, shared by every channel the depot serves.
//! Channels are named by slot. Eviction is by whole segment, oldest first,
//! across channels, and the store owns it together with the reserve: `append`
//! evicts when it must and the dropped packets are reported through
//! `drain_evictions`, so announcements, fingerprints and the `FULL` state stay
//! correct. A flash or file backend implements the same trait.
//!
//! Durability: `append` and the ceiling raises return `Ok` only once the
//! record is durable, so a prefix is never queued for an append that may be
//! lost. There is no separate flush.
//!
//! Running time: the store keeps one durable time ceiling per depot, raised
//! by `TIME_RESERVE_S` as two checkpoints (shared with a send ceiling raise
//! due at the same time). A start resumes at the restart point, the highest
//! ceiling found plus `START_SKIP_S`; until the start's raise is durable the
//! ceiling is below it and no time may be reported. `append` raises the time
//! ceiling itself when its `now` has reached it, so the start's raise is the
//! first write of a start whichever comes first. See `depot::clock`.
//!
//! Reads return `Result<Option<_>, StoreError>`: `Ok(None)` is "not held",
//! `Err` is a failed read and must never be answered as "not held". A read
//! that fails twice, or a write that cannot be placed after one retry in a
//! fresh segment, puts the store in a fault state the caller sees through
//! `fault`; while faulted every storage operation returns `StoreError::Stuck`
//! until `recover` succeeds.
//!
//! Packets: each record's hash is the packet's content hash and its payload
//! the canonical form, with the outer MAC field zeroed (ADR 0032). The
//! store does not compute either; the depot machine passes both. Format
//! version 1 carries these meanings. A log written when records held the
//! MeshCore packet hash and the payload as heard must be wiped, not reused:
//! its hashes would read as "not held" for packets still in it.
//!
//! Arrival indices start at 1 per channel and epoch, are assigned by `append`
//! and are never lowered by eviction, so a channel's held indices are one
//! contiguous run. `append` times are the depot's running time in
//! milliseconds, not wall clock; ceilings and the restart point are in
//! seconds.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::time::Millis;
use crate::types::{PacketHash, Path, Prefix, StoreEpoch};

pub use super::clock::{START_SKIP_S, TIME_RESERVE_S};

/// Most entries one `list_since` call returns (wire format, list).
pub const MAX_LIST: u8 = 32;

/// Packet record bytes besides path and payload (depot-store.md, Packet).
pub const RECORD_OVERHEAD: u32 = 27;

/// Longest payload a store accepts: the largest `GRP_DATA` payload on air
/// (the 147 bytes of version 1 plus headroom for later growth).
pub const MAX_PAYLOAD: usize = crate::raw::MAX_APP_RX_LOG;

/// Channels one depot serves (**Proposed**): a checkpoint of nine is 123
/// bytes. Provisioning a tenth is refused.
pub const MAX_CHANNELS: usize = 9;

/// Send counter values reserved by each ceiling raise.
pub const SEND_RESERVE: u32 = 256;

/// Smallest segment `MemStore` accepts.
pub const MIN_SEGMENT_BYTES: u32 = 4096;

const SEGMENT_HEADER: u32 = 16;
const MAX_PATH_BYTES: u32 = 64;

/// Checkpoint record size for `n` channels: frame, count, running time, time
/// ceiling, tail sequence and gap from, then 11 bytes per channel.
pub const fn checkpoint_bytes(n: u32) -> u32 {
    24 + 11 * n
}

/// A channel's slot in the log.
pub type Slot = u8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// A write or erase failed and could not be placed elsewhere.
    Write,
    /// A read failed twice.
    Read,
    /// A durable record was found damaged, or the log was lost.
    Corrupt,
    /// The store is in a fault state; call `recover`.
    Stuck,
    /// No room and nothing can be evicted.
    Full,
    /// The hash is already held. Callers check `contains` first.
    Duplicate,
    /// Payload or buffer too small or too long for the operation.
    TooLong,
    /// Every arrival index of the epoch has been used.
    IndexExhausted,
    /// The send counter or the time ceiling cannot be raised further.
    CounterExhausted,
    /// No such channel.
    UnknownChannel,
    /// The slot is already provisioned, or the depot is at `MAX_CHANNELS`.
    ChannelLimit,
    /// An epoch that is current or carried by a live record of the slot.
    EpochInUse,
    /// Geometry too small for the log.
    Geometry,
}

/// Why the store is not accepting work.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Write,
    Read,
    Full,
    Corrupt,
}

/// A packet that stopped being held because its segment was evicted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Dropped {
    pub slot: Slot,
    pub epoch: StoreEpoch,
    pub index: u32,
    pub hash: PacketHash,
}

/// What `recover` found.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Recovery {
    /// The log is intact: same epochs, same contents.
    Intact,
    /// The log was lost and a new one made. Every channel was removed and
    /// must be provisioned again with a new epoch; these are the slots.
    NewLog(Vec<Slot>),
}

/// What a ceiling raise left durable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Raised {
    /// The time ceiling, raised or not.
    pub time: u32,
    /// The channel's send ceiling, if one was raised.
    pub send: Option<u32>,
}

pub trait Store {
    /// Provisions a channel in `slot` with a new epoch the caller drew. The
    /// epoch must not be carried by a live record of the slot.
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError>;
    /// Removes a channel. Its records become dead space until evicted.
    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError>;
    /// Gives a channel a new epoch: arrival index and send counter restart,
    /// its records become dead space, and it is no longer `FULL`.
    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError>;
    fn epoch(&self, slot: Slot) -> Option<StoreEpoch>;

    /// `Ok(false)` is "not held"; `Err` is a failed read. `hash` is a
    /// content hash.
    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError>;
    /// Stores one packet, its content hash and canonical payload, and
    /// returns its arrival index; durable on `Ok`. May evict the oldest segment, reported by `drain_evictions`. On `Err` the
    /// packet is not held.
    fn append(
        &mut self,
        slot: Slot,
        hash: PacketHash,
        payload: &[u8],
        path: &Path,
        now: Millis,
    ) -> Result<u32, StoreError>;
    /// Copies the canonical payload of the first held packet (arrival order)
    /// whose content hash starts with `prefix` into `buf` and returns its length. `Ok(None)` is
    /// "not held". A `buf` that is too small is `TooLong`.
    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError>;
    /// Up to `max` (at most `MAX_LIST`) entries with an index above `since`,
    /// in arrival order, and whether more follow. A `since` below the oldest
    /// held index starts at the oldest.
    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError>;

    /// Last arrival index assigned in the epoch; 0 before the first packet.
    fn newest_index(&self, slot: Slot) -> u32;
    fn held(&self, slot: Slot) -> u32;
    /// Arrival time of the channel's oldest held packet, in whole seconds.
    fn oldest_arrival(&self, slot: Slot) -> Option<Millis>;
    /// XOR of the first four content hash bytes (little-endian) of every
    /// packet the channel holds.
    fn fingerprint(&self, slot: Slot) -> u32;
    /// True from the first eviction of one of the channel's records in its
    /// epoch. Evictions that take only other channels' records do not count.
    fn is_full(&self, slot: Slot) -> bool;
    /// Space used by the log, 0 to 1000.
    fn usage_permille(&self) -> u16;
    /// Packets dropped by eviction since the last call, oldest first. Also
    /// reports evictions that happened before a failed append. After a
    /// damaged record in an evicted segment, later records in that segment
    /// are not reported.
    fn drain_evictions(&mut self) -> Vec<Dropped>;

    /// The channel's send counter ceiling: no value above it is transmitted.
    fn send_ceiling(&self, slot: Slot) -> u32;

    /// This start's restart point R, in seconds of running time: the highest
    /// time ceiling recovery found plus `START_SKIP_S`. Every time an earlier
    /// start reported is below it.
    fn restart_point(&self) -> u32;
    /// The newest durable time ceiling, in seconds. Below the restart point
    /// until the start's raise is durable.
    fn time_ceiling(&self) -> u32;
    /// Raises ceilings as two durable checkpoints. With `time`, the time
    /// ceiling moves to `TIME_RESERVE_S` above the larger of itself and the
    /// restart point; it is raised anyway if the start's raise is not done.
    /// With `slot`, that channel's send ceiling moves up by `SEND_RESERVE`.
    /// Needs no append, so a start can raise before it first reports a time.
    /// On `Err` no ceiling moves and nothing above an old one may be used.
    fn raise_ceilings(&mut self, time: bool, slot: Option<Slot>) -> Result<Raised, StoreError>;
    /// Raises the time ceiling and returns it.
    fn raise_time_ceiling(&mut self) -> Result<u32, StoreError> {
        self.raise_ceilings(true, None).map(|r| r.time)
    }
    /// Raises the send ceiling by `SEND_RESERVE` and returns the new
    /// ceiling. Shares its checkpoints with the start's time raise if that
    /// is not done.
    fn raise_send_ceiling(&mut self, slot: Slot) -> Result<u32, StoreError> {
        self.raise_ceilings(false, Some(slot))?
            .send
            .ok_or(StoreError::UnknownChannel)
    }

    /// Why the store is faulted, if it is.
    fn fault(&self) -> Option<Fault>;
    /// Reruns recovery; the caller does this every 10 minutes while faulted.
    /// Writes nothing until it must.
    fn recover(&mut self) -> Result<Recovery, StoreError>;
}

struct Rec {
    slot: Slot,
    epoch: StoreEpoch,
    index: u32,
    hash: PacketHash,
    arrival: Millis,
    payload: Vec<u8>,
}

struct Segment {
    used: u32,
    retired: bool,
    recs: Vec<Rec>,
    /// Highest time ceiling any checkpoint in the segment carries.
    time_ceiling: u32,
}

struct Chan {
    slot: Slot,
    epoch: StoreEpoch,
    newest: u32,
    ceiling: u32,
    full: bool,
}

fn hash_word(hash: &PacketHash) -> u32 {
    u32::from_le_bytes([hash.0[0], hash.0[1], hash.0[2], hash.0[3]])
}

/// A log in memory. Segments, the reserve, segment-sized eviction, retired
/// blocks, epoch resets and the fault state follow depot-store.md; byte
/// costs are the record sizes there, not an encoding. Lookups scan, so this
/// is not a model of the index for a 15,000 to 54,000 packet store.
pub struct MemStore {
    block_count: u32,
    block_bytes: u32,
    reserve: u32,
    live: VecDeque<Segment>,
    /// Retired blocks no longer in the live log.
    lost: u32,
    chans: Vec<Chan>,
    dropped: Vec<Dropped>,
    fault: Option<Fault>,
    log_lost: bool,
    head_lost: bool,
    time_ceiling: u32,
    restart: u32,
    fail_writes_all: bool,
    fail_writes_next: u32,
    fail_reads_all: bool,
    fail_reads_next: u32,
}

impl MemStore {
    /// A log of `block_count` segments of `block_bytes`. The reserve is 5%
    /// of the blocks, at least 2.
    pub fn new(block_count: u32, block_bytes: u32) -> Result<Self, StoreError> {
        let reserve = (block_count / 20).max(2);
        if block_bytes < MIN_SEGMENT_BYTES || block_count < reserve + 3 {
            return Err(StoreError::Geometry);
        }
        Ok(Self {
            block_count,
            block_bytes,
            reserve,
            live: VecDeque::new(),
            lost: 0,
            chans: Vec::new(),
            dropped: Vec::new(),
            fault: None,
            log_lost: false,
            head_lost: false,
            time_ceiling: 0,
            restart: START_SKIP_S,
            fail_writes_all: false,
            fail_writes_next: 0,
            fail_reads_all: false,
            fail_reads_next: 0,
        })
    }

    pub fn reserve(&self) -> u32 {
        self.reserve
    }

    /// Bytes of log space: every segment.
    pub fn capacity_bytes(&self) -> u32 {
        self.block_count.saturating_mul(self.block_bytes)
    }

    /// Bytes in live segments.
    pub fn live_bytes(&self) -> u32 {
        self.live_segments().saturating_mul(self.block_bytes)
    }

    /// Segments in the live log.
    pub fn live_segments(&self) -> u32 {
        self.live.len() as u32
    }

    /// While set, every write attempt fails.
    pub fn set_fail_writes(&mut self, fail: bool) {
        self.fail_writes_all = fail;
    }

    /// The next `n` write attempts fail.
    pub fn fail_next_writes(&mut self, n: u32) {
        self.fail_writes_next = n;
    }

    pub fn set_fail_reads(&mut self, fail: bool) {
        self.fail_reads_all = fail;
    }

    /// The next `n` read attempts fail.
    pub fn fail_next_reads(&mut self, n: u32) {
        self.fail_reads_next = n;
    }

    /// Models a lost or unrecoverable log: the store faults as `Corrupt`
    /// until `recover`, which makes a new log.
    pub fn lose_log(&mut self) {
        self.log_lost = true;
        self.fault = Some(Fault::Corrupt);
    }

    /// Models losing the head segment (erased, unreadable or failing its
    /// header): its predecessor's successor mark shows it was opened, so the
    /// log is unrecoverable (depot-store.md, Losing the head). The store
    /// faults as `Corrupt`; `recover` or `restart` makes a new log, and at a
    /// restart running time resumes from the highest ceiling the remaining
    /// segments carry.
    pub fn lose_head(&mut self) {
        if let Some(seg) = self.live.pop_back()
            && seg.retired
        {
            self.lost += 1;
        }
        self.head_lost = true;
        self.fault = Some(Fault::Corrupt);
    }

    /// Models a power cycle: everything in RAM is lost and recovery runs as
    /// at a start. Running time resumes at the restart point, the highest
    /// time ceiling the log carries plus `START_SKIP_S`, and the start's
    /// raise is due again.
    pub fn restart(&mut self) -> Recovery {
        let found = if self.log_lost {
            0
        } else {
            self.live.iter().map(|s| s.time_ceiling).max().unwrap_or(0)
        };
        self.time_ceiling = found;
        self.restart = found.saturating_add(START_SKIP_S);
        self.dropped.clear();
        if self.log_lost || self.head_lost {
            return self.new_log();
        }
        self.lost = 0;
        for s in &mut self.live {
            s.retired = false;
        }
        self.fault = None;
        Recovery::Intact
    }

    fn new_log(&mut self) -> Recovery {
        let slots: Vec<Slot> = self.chans.iter().map(|c| c.slot).collect();
        self.chans.clear();
        self.live.clear();
        self.lost = 0;
        self.dropped.clear();
        self.log_lost = false;
        self.head_lost = false;
        self.fault = None;
        Recovery::NewLog(slots)
    }

    /// Starts the index run of an empty channel at `newest`, to reach the end
    /// of the index space in tests.
    pub fn set_newest_index(&mut self, slot: Slot, newest: u32) -> Result<(), StoreError> {
        if self.held(slot) != 0 {
            return Err(StoreError::Duplicate);
        }
        self.chan_mut(slot)?.newest = newest;
        Ok(())
    }

    fn chan(&self, slot: Slot) -> Option<&Chan> {
        self.chans.iter().find(|c| c.slot == slot)
    }

    fn chan_mut(&mut self, slot: Slot) -> Result<&mut Chan, StoreError> {
        self.chans
            .iter_mut()
            .find(|c| c.slot == slot)
            .ok_or(StoreError::UnknownChannel)
    }

    fn is_live(&self, r: &Rec) -> bool {
        self.chan(r.slot).is_some_and(|c| c.epoch == r.epoch)
    }

    fn live_recs<'a>(&'a self, slot: Slot) -> impl Iterator<Item = &'a Rec> + 'a {
        self.live
            .iter()
            .flat_map(|s| s.recs.iter())
            .filter(move |r| r.slot == slot && self.is_live(r))
    }

    fn free_blocks(&self) -> u32 {
        self.block_count
            .saturating_sub(self.live.len() as u32 + self.lost)
    }

    fn usable_blocks(&self) -> u32 {
        let retired_live = self.live.iter().filter(|s| s.retired).count() as u32;
        self.block_count.saturating_sub(self.lost + retired_live)
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        if self.fault.is_some() {
            Err(StoreError::Stuck)
        } else {
            Ok(())
        }
    }

    fn write_attempt(&mut self) -> bool {
        if self.fail_writes_all {
            return false;
        }
        if self.fail_writes_next > 0 {
            self.fail_writes_next -= 1;
            return false;
        }
        true
    }

    fn read_once(&mut self) -> bool {
        if self.fail_reads_all {
            return false;
        }
        if self.fail_reads_next > 0 {
            self.fail_reads_next -= 1;
            return false;
        }
        true
    }

    /// One device read, retried once. Two failures fault the store.
    fn read_attempt(&mut self) -> Result<(), StoreError> {
        if self.read_once() || self.read_once() {
            return Ok(());
        }
        self.fault = Some(Fault::Read);
        Err(StoreError::Read)
    }

    /// Evicts the tail segment: every record in it stops being held, and a
    /// channel that loses one becomes `FULL`, as the block store reports it.
    fn evict_tail(&mut self) {
        let Some(seg) = self.live.pop_front() else {
            return;
        };
        if seg.retired {
            self.lost += 1;
        }
        for r in &seg.recs {
            if self.is_live(r) {
                if let Some(c) = self.chans.iter_mut().find(|c| c.slot == r.slot) {
                    c.full = true;
                }
                self.dropped.push(Dropped {
                    slot: r.slot,
                    epoch: r.epoch,
                    index: r.index,
                    hash: r.hash,
                });
            }
        }
    }

    /// Opens a new head segment, evicting first so the reserve stays free.
    fn open_segment(&mut self) -> Result<(), StoreError> {
        while self.free_blocks().saturating_sub(1) < self.reserve {
            if self.live.len() <= 1 {
                return Err(StoreError::Full);
            }
            self.evict_tail();
        }
        if !self.write_attempt() {
            // The erase failed: the block is retired and never joins the log.
            self.lost += 1;
            return Err(StoreError::Write);
        }
        let used = SEGMENT_HEADER + checkpoint_bytes(self.chans.len() as u32);
        self.live.push_back(Segment {
            used,
            retired: false,
            recs: Vec::new(),
            time_ceiling: self.time_ceiling,
        });
        Ok(())
    }

    /// Places `cost` bytes, with the packet record if any, in the head or a
    /// fresh segment. `cp` is the time ceiling a checkpoint carries. A failed
    /// write retires the head and is repeated once in a fresh segment; a
    /// second failure faults the store.
    fn place(&mut self, cost: u32, rec: Option<Rec>, cp: Option<u32>) -> Result<(), StoreError> {
        let mut rec = rec;
        for attempt in 0..2 {
            let fits = self
                .live
                .back()
                .is_some_and(|s| !s.retired && s.used + cost <= self.block_bytes);
            if !fits {
                match self.open_segment() {
                    Ok(()) => {}
                    Err(StoreError::Full) => {
                        self.fault = Some(Fault::Full);
                        return Err(StoreError::Full);
                    }
                    Err(_) => {
                        if attempt == 1 {
                            self.fault = Some(Fault::Write);
                            return Err(StoreError::Write);
                        }
                        continue;
                    }
                }
            }
            if self.write_attempt() {
                if let Some(head) = self.live.back_mut() {
                    head.used += cost;
                    if let Some(r) = rec.take() {
                        head.recs.push(r);
                    }
                    if let Some(c) = cp {
                        head.time_ceiling = head.time_ceiling.max(c);
                    }
                }
                return Ok(());
            }
            if let Some(head) = self.live.back_mut() {
                head.retired = true;
            }
            if attempt == 1 || self.usable_blocks() < self.reserve + 2 {
                self.fault = Some(Fault::Write);
                return Err(StoreError::Write);
            }
        }
        self.fault = Some(Fault::Write);
        Err(StoreError::Write)
    }
}

impl Store for MemStore {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.check_ready()?;
        if self.chan(slot).is_some() || self.chans.len() >= MAX_CHANNELS {
            return Err(StoreError::ChannelLimit);
        }
        let carried = self
            .live
            .iter()
            .flat_map(|s| s.recs.iter())
            .any(|r| r.slot == slot && r.epoch == epoch);
        if carried {
            return Err(StoreError::EpochInUse);
        }
        self.chans.push(Chan {
            slot,
            epoch,
            newest: 0,
            ceiling: 0,
            full: false,
        });
        Ok(())
    }

    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.check_ready()?;
        let n = self.chans.len();
        self.chans.retain(|c| c.slot != slot);
        if self.chans.len() == n {
            return Err(StoreError::UnknownChannel);
        }
        Ok(())
    }

    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.check_ready()?;
        let carried = self
            .live
            .iter()
            .flat_map(|s| s.recs.iter())
            .any(|r| r.slot == slot && r.epoch == epoch);
        let c = self.chan_mut(slot)?;
        if c.epoch == epoch || carried {
            return Err(StoreError::EpochInUse);
        }
        c.epoch = epoch;
        c.newest = 0;
        c.ceiling = 0;
        c.full = false;
        Ok(())
    }

    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        self.chan(slot).map(|c| c.epoch)
    }

    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        self.check_ready()?;
        self.chan_mut(slot)?;
        // A fragment match is what sends the real index to the device.
        let candidate = self.live_recs(slot).any(|r| r.hash.0[..2] == hash.0[..2]);
        if !candidate {
            return Ok(false);
        }
        self.read_attempt()?;
        Ok(self.live_recs(slot).any(|r| r.hash == *hash))
    }

    fn append(
        &mut self,
        slot: Slot,
        hash: PacketHash,
        payload: &[u8],
        path: &Path,
        now: Millis,
    ) -> Result<u32, StoreError> {
        self.check_ready()?;
        let epoch = self.chan_mut(slot)?.epoch;
        if payload.len() > MAX_PAYLOAD {
            return Err(StoreError::TooLong);
        }
        if self.live_recs(slot).any(|r| r.hash == hash) {
            return Err(StoreError::Duplicate);
        }
        let index = self
            .chan(slot)
            .and_then(|c| c.newest.checked_add(1))
            .ok_or(StoreError::IndexExhausted)?;
        let cost = RECORD_OVERHEAD + path.bytes().len() as u32 + payload.len() as u32;
        debug_assert!(path.bytes().len() as u32 <= MAX_PATH_BYTES);
        let now_s = u32::try_from(now / 1000).unwrap_or(u32::MAX);
        if self.time_ceiling < self.restart || now_s >= self.time_ceiling {
            self.raise_ceilings(true, None)?;
        }
        // Whole seconds, as the block store keeps them.
        let arrival = Millis::from(now_s.min(self.time_ceiling)) * 1000;
        self.place(
            cost,
            Some(Rec {
                slot,
                epoch,
                index,
                hash,
                arrival,
                payload: payload.to_vec(),
            }),
            None,
        )?;
        self.chan_mut(slot)?.newest = index;
        Ok(index)
    }

    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError> {
        self.check_ready()?;
        self.chan_mut(slot)?;
        if !self.live_recs(slot).any(|r| r.hash.0[..2] == prefix.0[..2]) {
            return Ok(None);
        }
        self.read_attempt()?;
        let Some(r) = self.live_recs(slot).find(|r| r.hash.prefix() == *prefix) else {
            return Ok(None);
        };
        let Some(out) = buf.get_mut(..r.payload.len()) else {
            return Err(StoreError::TooLong);
        };
        out.copy_from_slice(&r.payload);
        Ok(Some(r.payload.len()))
    }

    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError> {
        self.check_ready()?;
        self.chan_mut(slot)?;
        let max = max.min(MAX_LIST) as usize;
        let (out, more) = {
            let mut it = self.live_recs(slot).filter(|r| r.index > since);
            let out: Vec<(u32, Prefix)> = it
                .by_ref()
                .take(max)
                .map(|r| (r.index, r.hash.prefix()))
                .collect();
            (out, it.next().is_some())
        };
        if !out.is_empty() {
            self.read_attempt()?;
        }
        Ok((out, more))
    }

    fn newest_index(&self, slot: Slot) -> u32 {
        self.chan(slot).map_or(0, |c| c.newest)
    }

    fn held(&self, slot: Slot) -> u32 {
        self.live_recs(slot).count() as u32
    }

    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        self.live_recs(slot).next().map(|r| r.arrival)
    }

    fn fingerprint(&self, slot: Slot) -> u32 {
        self.live_recs(slot).fold(0, |a, r| a ^ hash_word(&r.hash))
    }

    fn is_full(&self, slot: Slot) -> bool {
        self.chan(slot).is_some_and(|c| c.full)
    }

    fn usage_permille(&self) -> u16 {
        let used = self.live.len() as u64 + self.lost as u64;
        (used * 1000 / self.block_count as u64).min(1000) as u16
    }

    fn drain_evictions(&mut self) -> Vec<Dropped> {
        core::mem::take(&mut self.dropped)
    }

    fn send_ceiling(&self, slot: Slot) -> u32 {
        self.chan(slot).map_or(0, |c| c.ceiling)
    }

    fn restart_point(&self) -> u32 {
        self.restart
    }

    fn time_ceiling(&self) -> u32 {
        self.time_ceiling
    }

    fn raise_ceilings(&mut self, time: bool, slot: Option<Slot>) -> Result<Raised, StoreError> {
        self.check_ready()?;
        let send = match slot {
            Some(slot) => Some(
                self.chan_mut(slot)?
                    .ceiling
                    .checked_add(SEND_RESERVE)
                    .ok_or(StoreError::CounterExhausted)?,
            ),
            None => None,
        };
        let time = time || self.time_ceiling < self.restart;
        let new_time = if time {
            self.time_ceiling
                .max(self.restart)
                .checked_add(TIME_RESERVE_S)
                .ok_or(StoreError::CounterExhausted)?
        } else {
            self.time_ceiling
        };
        if !time && send.is_none() {
            return Ok(Raised {
                time: new_time,
                send: None,
            });
        }
        // Two checkpoints, one after the other; ceilings move only once both
        // are durable.
        let cost = checkpoint_bytes(self.chans.len() as u32);
        self.place(cost, None, Some(new_time))?;
        self.place(cost, None, Some(new_time))?;
        self.time_ceiling = new_time;
        if let (Some(slot), Some(v)) = (slot, send) {
            self.chan_mut(slot)?.ceiling = v;
        }
        Ok(Raised {
            time: new_time,
            send,
        })
    }

    fn fault(&self) -> Option<Fault> {
        self.fault
    }

    fn recover(&mut self) -> Result<Recovery, StoreError> {
        if self.fault.is_none() {
            return Ok(Recovery::Intact);
        }
        // A retry carries running time on unchanged.
        if self.log_lost || self.head_lost {
            return Ok(self.new_log());
        }
        // Retired blocks are tried again at a start.
        if self.fail_writes_all || self.fail_writes_next > 0 || self.fail_reads_all {
            // Probe: consume one scripted failure per attempt.
            if !self.write_attempt() || !self.read_once() {
                return Err(match self.fault {
                    Some(Fault::Read) => StoreError::Read,
                    _ => StoreError::Write,
                });
            }
        }
        self.lost = 0;
        for s in &mut self.live {
            s.retired = false;
        }
        self.fault = None;
        Ok(Recovery::Intact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Slot = 0;
    const B: Slot = 1;

    fn h(n: u16) -> PacketHash {
        let b = n.to_be_bytes();
        PacketHash([b[0], b[1], b[0] ^ 1, b[1] ^ 2, b[0], 0, 0, 1])
    }

    fn word(n: u16) -> u32 {
        let b = n.to_be_bytes();
        u32::from_le_bytes([b[0], b[1], b[0] ^ 1, b[1] ^ 2])
    }

    fn p() -> Path {
        Path::empty(2)
    }

    /// 20 blocks of 4096 bytes: reserve 2, one 150-byte payload packet costs
    /// 177 bytes, so about 20 per segment.
    fn store() -> MemStore {
        let mut s = MemStore::new(20, 4096).unwrap();
        s.add_channel(A, StoreEpoch(1)).unwrap();
        s
    }

    fn put(s: &mut MemStore, slot: Slot, n: u16) -> Result<u32, StoreError> {
        s.append(slot, h(n), &[n as u8; 150], &p(), n as Millis * 1000)
    }

    fn fill_until_eviction(s: &mut MemStore, slot: Slot, start: u16) -> u16 {
        let mut n = start;
        loop {
            put(s, slot, n).unwrap();
            if !s.drain_evictions().is_empty() || s.is_full(slot) {
                return n;
            }
            n += 1;
        }
    }

    #[test]
    fn first_packet_is_index_one_and_listed_with_more() {
        let mut s = store();
        assert_eq!(s.newest_index(A), 0);
        for n in 1..=40 {
            assert_eq!(put(&mut s, A, n), Ok(n as u32));
        }
        let (list, more) = s.list_since(A, 0, 32).unwrap();
        assert_eq!(list.len(), 32);
        assert_eq!(list[0], (1, h(1).prefix()));
        assert!(more);
        let (list, more) = s.list_since(A, 32, 32).unwrap();
        assert_eq!(list.len(), 8);
        assert!(!more);
        assert_eq!(s.list_since(A, 0, 255).unwrap().0.len(), 32);
        let (list, more) = s.list_since(A, 0, 0).unwrap();
        assert!(list.is_empty() && more);
        assert_eq!(s.list_since(A, u32::MAX, 32), Ok((Vec::new(), false)));
    }

    #[test]
    fn reads_distinguish_not_held_from_failure() {
        let mut s = store();
        put(&mut s, A, 1).unwrap();
        assert_eq!(s.contains(A, &h(1)), Ok(true));
        assert_eq!(s.contains(A, &h(2)), Ok(false));
        let mut buf = [0u8; 200];
        assert_eq!(s.get_by_prefix(A, &h(1).prefix(), &mut buf), Ok(Some(150)));
        assert_eq!(buf[0], 1);
        assert_eq!(s.get_by_prefix(A, &h(2).prefix(), &mut buf), Ok(None));
        assert_eq!(
            s.get_by_prefix(A, &h(1).prefix(), &mut buf[..10]),
            Err(StoreError::TooLong)
        );
        // One failed read is retried and succeeds.
        s.fail_next_reads(1);
        assert_eq!(s.contains(A, &h(1)), Ok(true));
        assert_eq!(s.fault(), None);
        // Two failures are an error, never "not held", and fault the store.
        s.fail_next_reads(2);
        assert_eq!(s.contains(A, &h(1)), Err(StoreError::Read));
        assert_eq!(s.fault(), Some(Fault::Read));
        assert_eq!(s.contains(A, &h(1)), Err(StoreError::Stuck));
        assert_eq!(s.list_since(A, 0, 8), Err(StoreError::Stuck));
        assert_eq!(s.recover(), Ok(Recovery::Intact));
        assert_eq!(s.fault(), None);
        assert_eq!(s.contains(A, &h(1)), Ok(true));
    }

    #[test]
    fn list_and_get_report_read_failures() {
        let mut s = store();
        put(&mut s, A, 1).unwrap();
        s.set_fail_reads(true);
        assert_eq!(s.list_since(A, 0, 8), Err(StoreError::Read));
        s.set_fail_reads(false);
        s.recover().unwrap();
        s.set_fail_reads(true);
        let mut buf = [0u8; 200];
        assert_eq!(
            s.get_by_prefix(A, &h(1).prefix(), &mut buf),
            Err(StoreError::Read)
        );
    }

    #[test]
    fn eviction_is_whole_segments_oldest_first_across_channels() {
        let mut s = store();
        s.add_channel(B, StoreEpoch(9)).unwrap();
        // Interleave so the oldest segment holds both channels.
        let mut n = 1u16;
        while s.live_segments() < 2 {
            put(&mut s, if n.is_multiple_of(2) { A } else { B }, n).unwrap();
            n += 1;
        }
        let first_seg_count = s.held(A) + s.held(B) - 1;
        let (ha, hb) = (s.held(A), s.held(B));
        assert!(!s.is_full(A) && !s.is_full(B));
        let mut dropped = Vec::new();
        while dropped.is_empty() {
            put(&mut s, A, n).unwrap();
            n += 1;
            dropped = s.drain_evictions();
        }
        // The first segment held first_seg_count packets of both channels.
        let da = dropped.iter().filter(|d| d.slot == A).count() as u32;
        let db = dropped.iter().filter(|d| d.slot == B).count() as u32;
        assert!(da > 0 && db > 0);
        assert_eq!(da + db, first_seg_count);
        // Oldest first: the indices dropped start at 1 for each channel.
        assert_eq!(dropped.iter().find(|d| d.slot == A).unwrap().index, 1);
        assert_eq!(dropped.iter().find(|d| d.slot == B).unwrap().index, 1);
        assert!(s.is_full(A) && s.is_full(B));
        assert!(s.held(B) < hb && s.held(A) + da >= ha);
        // Counters follow the eviction for both channels.
        assert_eq!(s.newest_index(B), hb);
        assert_eq!(s.oldest_arrival(B).is_some(), s.held(B) > 0);
    }

    #[test]
    fn fingerprint_and_oldest_follow_eviction() {
        let mut s = store();
        let mut all = Vec::new();
        let mut n = 1u16;
        let mut dropped = Vec::new();
        while dropped.is_empty() {
            put(&mut s, A, n).unwrap();
            all.push(n);
            n += 1;
            dropped = s.drain_evictions();
        }
        let gone = dropped.len();
        let kept = &all[gone..];
        assert_eq!(s.held(A), kept.len() as u32);
        assert_eq!(s.fingerprint(A), kept.iter().fold(0, |a, &k| a ^ word(k)));
        assert_eq!(s.oldest_arrival(A), Some(kept[0] as Millis * 1000));
        assert_eq!(s.newest_index(A), all.len() as u32);
        let (list, _) = s.list_since(A, 0, 32).unwrap();
        assert_eq!(list[0].0, gone as u32 + 1);
        assert_eq!(s.contains(A, &h(all[0])), Ok(false));
        assert_eq!(s.contains(A, &h(kept[0])), Ok(true));
        // Dropped hashes match what was evicted.
        assert_eq!(dropped[0].hash, h(all[0]));
        assert_eq!(dropped[0].epoch, StoreEpoch(1));
    }

    #[test]
    fn reserve_stays_free_and_store_owns_eviction() {
        let mut s = store();
        assert_eq!(s.reserve(), 2);
        for n in 1..=2000 {
            put(&mut s, A, n).unwrap();
            assert!(s.free_blocks() >= s.reserve());
            assert!(s.live_segments() <= 20 - 2);
        }
        assert!(s.is_full(A));
        assert_eq!(s.fault(), None);
        // 5% of 100 blocks is 5.
        assert_eq!(MemStore::new(100, 4096).unwrap().reserve(), 5);
        assert_eq!(MemStore::new(4, 4096).err(), Some(StoreError::Geometry));
        assert_eq!(MemStore::new(20, 100).err(), Some(StoreError::Geometry));
    }

    #[test]
    fn append_takes_the_path_into_the_cost() {
        let mut s = store();
        let long = Path::from_wire(0x40 | 3, &[1, 2, 3, 4, 5, 6]).unwrap();
        // 4096 - 16 - 35 = 4045 usable per segment, less the start's time
        // raise (two 35-byte checkpoints) in the first.
        assert_eq!(checkpoint_bytes(1), 35);
        let per_short = (4045 - 70) / (RECORD_OVERHEAD + 100);
        let per_long = (4045 - 70) / (RECORD_OVERHEAD + 6 + 100);
        assert!(per_long < per_short);
        let mut k = 0u16;
        while s.live_segments() < 2 {
            s.append(A, h(k), &[0; 100], &long, 0).unwrap();
            k += 1;
        }
        assert_eq!(k as u32 - 1, per_long);
    }

    #[test]
    fn failed_write_retries_once_in_a_fresh_segment() {
        let mut s = store();
        put(&mut s, A, 1).unwrap();
        let fp = s.fingerprint(A);
        s.fail_next_writes(1);
        // First attempt fails, the retry in a fresh segment succeeds.
        assert_eq!(put(&mut s, A, 2), Ok(2));
        assert_eq!(s.fault(), None);
        assert_eq!(s.live_segments(), 2);
        assert_eq!(s.fingerprint(A), fp ^ word(2));
        // Two failures fault the store, the packet is not held, state unchanged.
        s.fail_next_writes(2);
        assert_eq!(put(&mut s, A, 3), Err(StoreError::Write));
        assert_eq!(s.fault(), Some(Fault::Write));
        assert_eq!(s.held(A), 2);
        assert_eq!(s.newest_index(A), 2);
        assert_eq!(s.fingerprint(A), fp ^ word(2));
        assert_eq!(put(&mut s, A, 3), Err(StoreError::Stuck));
        assert_eq!(s.raise_send_ceiling(A), Err(StoreError::Stuck));
        // Retries while writes still fail keep it stuck, then it clears with
        // the same epoch and contents.
        s.set_fail_writes(true);
        assert_eq!(s.recover(), Err(StoreError::Write));
        assert_eq!(s.fault(), Some(Fault::Write));
        s.set_fail_writes(false);
        assert_eq!(s.recover(), Ok(Recovery::Intact));
        assert_eq!(s.epoch(A), Some(StoreEpoch(1)));
        assert_eq!(s.held(A), 2);
        assert_eq!(put(&mut s, A, 3), Ok(3));
    }

    #[test]
    fn lost_log_makes_a_new_log_and_needs_new_epochs() {
        let mut s = store();
        s.add_channel(B, StoreEpoch(2)).unwrap();
        put(&mut s, A, 1).unwrap();
        s.lose_log();
        assert_eq!(s.fault(), Some(Fault::Corrupt));
        assert_eq!(put(&mut s, A, 2), Err(StoreError::Stuck));
        assert_eq!(s.recover(), Ok(Recovery::NewLog(alloc::vec![A, B])));
        assert_eq!(s.fault(), None);
        assert_eq!(s.epoch(A), None);
        assert_eq!(put(&mut s, A, 2), Err(StoreError::UnknownChannel));
        s.add_channel(A, StoreEpoch(77)).unwrap();
        assert_eq!(put(&mut s, A, 2), Ok(1));
    }

    #[test]
    fn epoch_reset_restarts_indices_and_kills_old_records() {
        let mut s = store();
        put(&mut s, A, 1).unwrap();
        put(&mut s, A, 2).unwrap();
        s.raise_send_ceiling(A).unwrap();
        assert_eq!(s.reset_epoch(A, StoreEpoch(1)), Err(StoreError::EpochInUse));
        s.reset_epoch(A, StoreEpoch(5)).unwrap();
        assert_eq!(s.epoch(A), Some(StoreEpoch(5)));
        assert_eq!(s.held(A), 0);
        assert_eq!(s.fingerprint(A), 0);
        assert_eq!(s.oldest_arrival(A), None);
        assert_eq!(s.newest_index(A), 0);
        assert_eq!(s.send_ceiling(A), 0);
        assert_eq!(s.contains(A, &h(1)), Ok(false));
        assert_eq!(put(&mut s, A, 1), Ok(1));
        // Dead space still counts: the old records leave only by eviction.
        // An epoch carried by a live record of the slot cannot be reused.
        assert_eq!(s.reset_epoch(A, StoreEpoch(1)), Err(StoreError::EpochInUse));
        s.remove_channel(A).unwrap();
        assert_eq!(s.add_channel(A, StoreEpoch(5)), Err(StoreError::EpochInUse));
        assert_eq!(s.add_channel(A, StoreEpoch(6)), Ok(()));
    }

    #[test]
    fn full_flag_resets_with_the_epoch() {
        let mut s = store();
        fill_until_eviction(&mut s, A, 1);
        assert!(s.is_full(A));
        s.reset_epoch(A, StoreEpoch(2)).unwrap();
        assert!(!s.is_full(A));
    }

    #[test]
    fn send_ceiling_is_raised_by_the_reserve_and_saved_before_use() {
        let mut s = store();
        assert_eq!(s.send_ceiling(A), 0);
        assert_eq!(s.raise_send_ceiling(A), Ok(256));
        assert_eq!(s.send_ceiling(A), 256);
        assert_eq!(s.raise_send_ceiling(A), Ok(512));
        // A failed raise, even after the first checkpoint, leaves it unchanged.
        s.fail_next_writes(1);
        let r = s.raise_send_ceiling(A);
        assert_eq!(r, Ok(768)); // retried in a fresh segment
        s.fail_next_writes(2);
        assert_eq!(s.raise_send_ceiling(A), Err(StoreError::Write));
        assert_eq!(s.send_ceiling(A), 768);
        assert_eq!(s.fault(), Some(Fault::Write));
        s.recover().unwrap();
        // The ceiling survives an intact recovery.
        assert_eq!(s.send_ceiling(A), 768);
        assert_eq!(s.raise_send_ceiling(A), Ok(1024));
    }

    #[test]
    fn checkpoint_size_is_24_plus_11n() {
        assert_eq!(checkpoint_bytes(0), 24);
        assert_eq!(checkpoint_bytes(MAX_CHANNELS as u32), 123);
    }

    #[test]
    fn time_ceiling_is_raised_ahead_of_use_and_shared_with_the_counter() {
        let mut s = store();
        // A new log: nothing found, so R is START_SKIP and the start's raise
        // is due before any time is reported.
        assert_eq!(s.restart_point(), START_SKIP_S);
        assert!(s.time_ceiling() < s.restart_point());
        assert_eq!(s.raise_time_ceiling(), Ok(START_SKIP_S + TIME_RESERVE_S));
        assert_eq!(s.time_ceiling(), START_SKIP_S + TIME_RESERVE_S);
        assert_eq!(
            s.raise_time_ceiling(),
            Ok(START_SKIP_S + 2 * TIME_RESERVE_S)
        );
        // A shared raise moves both in one pair of checkpoints.
        let r = s.raise_ceilings(true, Some(A)).unwrap();
        assert_eq!(r.time, START_SKIP_S + 3 * TIME_RESERVE_S);
        assert_eq!(r.send, Some(SEND_RESERVE));
        // A counter raise alone leaves the time ceiling.
        assert_eq!(s.raise_send_ceiling(A), Ok(2 * SEND_RESERVE));
        assert_eq!(s.time_ceiling(), START_SKIP_S + 3 * TIME_RESERVE_S);
        // A failed raise moves nothing.
        s.fail_next_writes(2);
        assert_eq!(s.raise_ceilings(true, Some(A)), Err(StoreError::Write));
        assert_eq!(s.time_ceiling(), START_SKIP_S + 3 * TIME_RESERVE_S);
        assert_eq!(s.send_ceiling(A), 2 * SEND_RESERVE);
    }

    #[test]
    fn the_start_raise_comes_with_the_first_counter_raise_or_append() {
        let mut s = store();
        assert_eq!(s.raise_send_ceiling(A), Ok(SEND_RESERVE));
        assert_eq!(s.time_ceiling(), START_SKIP_S + TIME_RESERVE_S);
        let c = s.time_ceiling();
        s.restart();
        assert_eq!(s.restart_point(), c + START_SKIP_S);
        assert_eq!(s.time_ceiling(), c);
        // An append at a start raises first; its arrival time is under the
        // new ceiling.
        put(&mut s, A, 1).unwrap();
        assert_eq!(s.time_ceiling(), c + START_SKIP_S + TIME_RESERVE_S);
        // An append whose time reaches the ceiling raises again.
        let ceiling = s.time_ceiling();
        s.append(A, h(2), &[0; 10], &p(), Millis::from(ceiling) * 1000)
            .unwrap();
        assert_eq!(s.time_ceiling(), ceiling + TIME_RESERVE_S);
    }

    #[test]
    fn restart_point_is_above_every_durable_ceiling() {
        let mut s = store();
        let mut highest = 0;
        for round in 0..20u32 {
            assert!(s.restart_point() > highest, "round {round}");
            for _ in 0..(round % 3) {
                highest = s.raise_time_ceiling().unwrap();
            }
            assert_eq!(s.restart(), Recovery::Intact);
        }
        // A start that raised nothing leaves R where it was.
        let r = s.restart_point();
        s.restart();
        assert_eq!(s.restart_point(), r);
    }

    #[test]
    fn retry_carries_running_time_on() {
        let mut s = store();
        let c = s.raise_time_ceiling().unwrap();
        let r = s.restart_point();
        s.fail_next_writes(2);
        assert!(put(&mut s, A, 1).is_err());
        assert_eq!(s.recover(), Ok(Recovery::Intact));
        assert_eq!((s.restart_point(), s.time_ceiling()), (r, c));
    }

    #[test]
    fn attack_lost_head_is_a_new_log_resuming_from_what_remains() {
        // #121: the head segment, holding the newest packets and both copies
        // of the newest ceilings, is lost. The log is unrecoverable: every
        // channel needs a new epoch, so no lost packet is reported held and
        // no counter repeats under an epoch.
        let mut s = store();
        s.add_channel(B, StoreEpoch(2)).unwrap();
        let mut n = 1;
        while s.live_segments() < 3 {
            put(&mut s, A, n).unwrap();
            n += 1;
        }
        let before_head = s.live.iter().rev().nth(1).unwrap().time_ceiling;
        s.raise_ceilings(true, Some(A)).unwrap();
        s.lose_head();
        assert_eq!(s.fault(), Some(Fault::Corrupt));
        assert_eq!(put(&mut s, A, 999), Err(StoreError::Stuck));
        assert_eq!(s.restart(), Recovery::NewLog(alloc::vec![A, B]));
        assert_eq!(s.epoch(A), None);
        assert_eq!(s.held(A), 0);
        // Running time resumes from the highest ceiling left; every epoch
        // is new, so requests recorded before name an old one.
        assert_eq!(s.restart_point(), before_head + START_SKIP_S);
        s.add_channel(A, StoreEpoch(3)).unwrap();
        assert_eq!(s.send_ceiling(A), 0);
        assert_eq!(put(&mut s, A, 1), Ok(1));
    }

    #[test]
    fn lost_head_found_by_a_retry_is_a_new_log_too() {
        let mut s = store();
        put(&mut s, A, 1).unwrap();
        let c = s.time_ceiling();
        s.lose_head();
        assert_eq!(s.recover(), Ok(Recovery::NewLog(alloc::vec![A])));
        assert_eq!(s.time_ceiling(), c);
    }

    #[test]
    fn checkpoints_use_log_space() {
        let mut s = store();
        let before = s.live_segments();
        for _ in 0..40 {
            s.raise_send_ceiling(A).unwrap();
        }
        assert!(s.live_segments() > before);
    }

    #[test]
    fn counter_exhaustion_is_an_error() {
        let mut s = store();
        s.chan_mut(A).unwrap().ceiling = u32::MAX - 10;
        assert_eq!(s.raise_send_ceiling(A), Err(StoreError::CounterExhausted));
        assert_eq!(s.send_ceiling(A), u32::MAX - 10);
    }

    #[test]
    fn duplicate_oversize_and_channel_errors() {
        let mut s = store();
        put(&mut s, A, 1).unwrap();
        assert_eq!(put(&mut s, A, 1), Err(StoreError::Duplicate));
        let big = alloc::vec![0u8; MAX_PAYLOAD + 1];
        assert_eq!(s.append(A, h(2), &big, &p(), 0), Err(StoreError::TooLong));
        let ok = alloc::vec![0u8; MAX_PAYLOAD];
        assert_eq!(s.append(A, h(2), &ok, &p(), 0), Ok(2));
        assert_eq!(put(&mut s, 5, 3), Err(StoreError::UnknownChannel));
        assert_eq!(
            s.add_channel(A, StoreEpoch(3)),
            Err(StoreError::ChannelLimit)
        );
        for slot in 1..9u8 {
            s.add_channel(slot, StoreEpoch(slot as u16 + 10)).unwrap();
        }
        assert_eq!(
            s.add_channel(9, StoreEpoch(40)),
            Err(StoreError::ChannelLimit)
        );
        assert_eq!(s.remove_channel(9), Err(StoreError::UnknownChannel));
    }

    #[test]
    fn index_exhaustion_is_an_error_not_a_wrap() {
        let mut s = store();
        s.set_newest_index(A, u32::MAX - 1).unwrap();
        assert_eq!(put(&mut s, A, 1), Ok(u32::MAX));
        assert_eq!(put(&mut s, A, 2), Err(StoreError::IndexExhausted));
        assert_eq!(s.held(A), 1);
        assert_eq!(s.set_newest_index(A, 5), Err(StoreError::Duplicate));
    }

    #[test]
    fn full_and_cannot_evict_is_stuck() {
        // Repeated erase failures retire blocks until too few remain.
        let mut s = MemStore::new(8, 4096).unwrap();
        s.add_channel(A, StoreEpoch(1)).unwrap();
        put(&mut s, A, 1).unwrap();
        s.set_fail_writes(true);
        assert_eq!(put(&mut s, A, 2), Err(StoreError::Write));
        assert_eq!(s.fault(), Some(Fault::Write));
        assert_eq!(s.held(A), 1);
    }

    #[test]
    fn usage_permille_tracks_blocks() {
        let mut s = store();
        assert_eq!(s.usage_permille(), 0);
        put(&mut s, A, 1).unwrap();
        assert_eq!(s.usage_permille(), 50);
    }
}

//! The depot store over a block device: the log of docs/depot-store.md.
//!
//! [`BlockStore`] implements [`Store`] on a [`Storage`], the synchronous block
//! device of the design document ("Platform interface"). The same code and
//! format run on the host (a preallocated file), NOR flash and a microSD file;
//! the platform supplies only the device.
//!
//! Layout: the device is a ring of equal segments, one per block. A segment
//! is a header, then records (packet, checkpoint, successor mark) written one
//! program at a time and synced, then a mark slot at its end. Eviction is by
//! whole segment. Every record carries a CRC bound to the store ID and the
//! segment sequence, so data left by an earlier use of a block never
//! validates and the core never needs to know what an erased block reads as.
//!
//! Durability and ordering (the point of this file):
//!
//! - An append is one `prog` of one record and then `sync`. `Ok` is returned
//!   only after the sync, so a prefix is never queued for a record a power
//!   cut can take back.
//! - A new segment is erased, given a header and a first checkpoint, and
//!   synced; only then is the predecessor's mark written and synced; only then
//!   is anything in it relied on.
//! - A ceiling raise is two checkpoints carrying the new ceiling, each synced,
//!   one after the other. Values above the old ceiling are used only after
//!   `raise_ceilings` returns `Ok`. On microSD the raise is first written to
//!   the keyed record through [`CeilingCopies`].
//! - Eviction is logical in RAM first. The evicted block is not reused until a
//!   checkpoint carrying the advanced tail sequence is durable, so a power cut
//!   in between loses nothing.
//! - A start writes nothing until it must; its first write is a resume
//!   checkpoint, placed past anything a torn append can have touched.
//!
//! Recovery ([`BlockStore::open`] and `recover`) classifies every state the
//! writes above can leave. What it cannot classify (a lost head or middle
//! segment, a damaged durable record) makes a new log, which the caller sees
//! as [`Recovery::NewLog`] and answers with new epochs for every channel.
//!
//! Randomness is injected for the store ID of a new log. Nothing here reads a
//! clock; running time arrives through `append`.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use rand_core::RngCore;

use super::store::{
    Dropped, Fault, MAX_CHANNELS, MAX_LIST, MAX_PAYLOAD, MIN_SEGMENT_BYTES, RECORD_OVERHEAD,
    Raised, Recovery, SEND_RESERVE, START_SKIP_S, Slot, Store, StoreError, TIME_RESERVE_S,
    checkpoint_bytes,
};
use crate::channel::MIN_PAYLOAD;
use crate::time::Millis;
use crate::types::{PacketHash, Path, Prefix, StoreEpoch};

#[cfg(test)]
pub(crate) mod sim;
#[cfg(test)]
mod tests;

/// Largest record, bytes before padding (depot-store.md, Appends).
pub const MAX_APPEND: u32 = 1024;

const MAGIC: [u8; 4] = *b"MKST";
const FORMAT_VERSION: u8 = 1;
const HEADER_LEN: u32 = 20;
const MARK_LEN: u32 = 15;
const MARK_SLOT: u32 = 16;
const KIND_PACKET: u8 = 1;
const KIND_CHECKPOINT: u8 = 2;
const KIND_MARK: u8 = 3;
const MAX_BLOCK: u32 = 1 << 20;
const MAX_PROG: u32 = 4096;

/// Most `skips` a segment holds. A resume that would add another opens a new
/// segment instead, so the list never grows past one allocation of this size.
const MAX_SKIPS: usize = 4;

/// Capacity a list grows to when full: `len` plus a quarter, plus 4.
const fn room(len: usize) -> usize {
    len + len / 4 + 4
}

/// Most capacity a list keeps: `len` plus a half, plus 4. Above it `trim`
/// gives capacity back; below it nothing is reallocated.
const fn max_cap(len: usize) -> usize {
    len + len / 2 + 4
}

/// Makes space for one push without the allocator's doubling.
fn grow_for<T>(q: &mut VecDeque<T>) {
    if q.len() == q.capacity() {
        q.reserve_exact(room(q.len()) - q.len());
    }
}

/// Gives back capacity above `max_cap(len)`, down to `room(len)`.
fn trim<T>(q: &mut VecDeque<T>) {
    if q.capacity() > max_cap(q.len()) {
        q.shrink_to(room(q.len()));
    }
}

/// A worst-case bound on the RAM index for a device of this geometry and a
/// depot of at most `max_channels` channels (1 to 9, 0 meaning 9), in bytes
/// of live allocation. Allocator overhead and the transient of a growing
/// list (its old and new allocation, when the platform cannot resize in
/// place) are excluded. It holds for a store whose packet payloads are at
/// least [`MIN_PAYLOAD`] bytes, which is what `channel::admit` lets in, and
/// whose logs this version wrote.
///
/// Per segment: the most packet records it holds, each the smallest
/// admissible record (`RECORD_OVERHEAD` plus `MIN_PAYLOAD`, empty path)
/// padded to the program unit, take 2 bytes in a channel's ring; per-channel
/// segment counts (16 bytes) number at most one per record and one per
/// channel. Each segment also has a `Seg` entry, at most `MAX_SKIPS` skips
/// and at most `2 * max_channels - 1` epoch pairs (a new epoch opens a
/// segment once `max_channels` pairs are in the head, and at most
/// `max_channels` live channels add one pair each). Lists keep at most
/// `max_cap(len)` capacity. 0 for a geometry the store would refuse.
pub fn index_bound(g: Geometry, max_channels: usize) -> u64 {
    let Ok(lay) = Lay::new(g) else {
        return 0;
    };
    let m = clamp_channels(max_channels) as u64;
    let min_record = lay.pad(RECORD_OVERHEAD + MIN_PAYLOAD as u32);
    let per_seg = u64::from((lay.limit - lay.hdr) / min_record);
    let blocks = u64::from(g.block_count);
    let cap = |n: u64| n + n / 2 + 4 * m;
    let frags = cap(blocks * per_seg) * size_of::<u16>() as u64;
    let counts = cap(blocks * per_seg.min(m)) * size_of::<SegCount>() as u64;
    let segs = (blocks + blocks / 2 + 4) * size_of::<Seg>() as u64;
    let epochs = per_seg.min(2 * m - 1) * size_of::<(Slot, StoreEpoch)>() as u64;
    let skips = per_seg.min(MAX_SKIPS as u64) * size_of::<(u32, u32)>() as u64;
    frags + counts + segs + blocks * (epochs + skips)
}

fn clamp_channels(n: usize) -> usize {
    if n == 0 {
        MAX_CHANNELS
    } else {
        n.min(MAX_CHANNELS)
    }
}

/// A device failure. Detail goes to the platform's log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StorageError;

/// The device's shape (depot-store.md, Platform interface).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Geometry {
    /// Segment size: a power of two, 4 KB to 1 MB, a multiple of the erase unit.
    pub block_size: u32,
    pub block_count: u32,
    /// Program unit: a power of two, 1 to 4096.
    pub prog_size: u32,
}

/// The synchronous block device the log lives on.
pub trait Storage {
    fn geometry(&self) -> Geometry;
    fn read(&mut self, block: u32, off: u32, buf: &mut [u8]) -> Result<(), StorageError>;
    /// Whether a range can be programmed without an erase: on NOR flash,
    /// whether it reads as erased; on a file, always true.
    fn blank(&mut self, block: u32, off: u32, len: u32) -> Result<bool, StorageError>;
    /// Writes a range whose offset and length are multiples of `prog_size`,
    /// only where `blank` would say true. A torn `prog` may damage only the
    /// range written.
    fn prog(&mut self, block: u32, off: u32, data: &[u8]) -> Result<(), StorageError>;
    /// Makes the whole block programmable. What it reads afterwards is
    /// unspecified.
    fn erase(&mut self, block: u32) -> Result<(), StorageError>;
    /// Returns once everything programmed before it is durable.
    fn sync(&mut self) -> Result<(), StorageError>;
}

/// The keyed-record copies of ceilings that a microSD depot keeps because a
/// card may lose a run of trailing synced records (depot-store.md, Writing;
/// spec issue 155). The platform implements this over the depot-channel keyed
/// records in internal flash. Not used on NOR flash or the host.
pub trait CeilingCopies {
    /// The highest time ceiling saved, in seconds; 0 if none.
    fn time(&mut self) -> u32;
    /// The highest send ceiling saved for the channel's epoch; 0 if none.
    fn send(&mut self, slot: Slot, epoch: StoreEpoch) -> u32;
    /// Saves a raise durably: the time ceiling, and the channel's send
    /// ceiling if one is raised. Returns only once durable.
    fn save(
        &mut self,
        time: u32,
        send: Option<(Slot, StoreEpoch, u32)>,
    ) -> Result<(), StorageError>;
}

// ----- CRC-32 (IEEE 802.3, as zlib computes it) -----

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

pub(crate) fn crc_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// CRC-32 of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    crc_update(0, data)
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn hash_word(hash: &[u8; 8]) -> u32 {
    u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]])
}

// ----- geometry -----

#[derive(Clone, Copy, Debug)]
struct Lay {
    block_size: u32,
    block_count: u32,
    prog: u32,
    /// Bytes the header takes, padded to the program unit.
    hdr: u32,
    /// Bytes of the mark slot.
    mark: u32,
    max_append: u32,
    /// Records end before this offset (the mark slot starts here).
    limit: u32,
}

impl Lay {
    fn new(g: Geometry) -> Result<Self, StoreError> {
        let ok = g.block_size.is_power_of_two()
            && (MIN_SEGMENT_BYTES..=MAX_BLOCK).contains(&g.block_size)
            && g.prog_size.is_power_of_two()
            && g.prog_size <= MAX_PROG
            && g.prog_size >= 1;
        if !ok {
            return Err(StoreError::Geometry);
        }
        let mut lay = Self {
            block_size: g.block_size,
            block_count: g.block_count,
            prog: g.prog_size,
            hdr: 0,
            mark: 0,
            max_append: 0,
            limit: 0,
        };
        lay.hdr = lay.pad(HEADER_LEN);
        lay.mark = lay.pad(MARK_SLOT);
        lay.max_append = lay.pad(MAX_APPEND);
        lay.limit = g.block_size - lay.mark;
        let need = lay.hdr + 4 * lay.pad(checkpoint_bytes(MAX_CHANNELS as u32)) + lay.max_append;
        if lay.limit < need || g.block_count < lay.reserve() + 3 {
            return Err(StoreError::Geometry);
        }
        Ok(lay)
    }

    fn pad(&self, n: u32) -> u32 {
        n.div_ceil(self.prog) * self.prog
    }

    /// Blocks kept out of the live log (5%, at least 2).
    fn reserve(&self) -> u32 {
        (self.block_count / 20).max(2)
    }
}

// ----- record encoding -----

fn frame(id: u32, seq: u32, kind: u8, body: &[u8]) -> Vec<u8> {
    let len = 3 + body.len() + 4;
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&(len as u16).to_le_bytes());
    v.push(kind);
    v.extend_from_slice(body);
    let mut c = crc_update(0, &id.to_le_bytes());
    c = crc_update(c, &seq.to_le_bytes());
    c = crc_update(c, &v);
    v.extend_from_slice(&c.to_le_bytes());
    v
}

fn record_ok(id: u32, seq: u32, rec: &[u8]) -> bool {
    let n = rec.len();
    let mut c = crc_update(0, &id.to_le_bytes());
    c = crc_update(c, &seq.to_le_bytes());
    c = crc_update(c, &rec[..n - 4]);
    c == le32(rec, n - 4)
}

fn header_bytes(lay: &Lay, id: u32, seq: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN as usize);
    h.extend_from_slice(&MAGIC);
    h.push(FORMAT_VERSION);
    h.push(lay.block_size.trailing_zeros() as u8);
    h.push(lay.prog.trailing_zeros() as u8);
    h.push(0);
    h.extend_from_slice(&id.to_le_bytes());
    h.extend_from_slice(&seq.to_le_bytes());
    let c = crc32(&h);
    h.extend_from_slice(&c.to_le_bytes());
    h
}

/// `(store id, sequence)` if the bytes are a valid header for this geometry.
fn parse_header(lay: &Lay, b: &[u8]) -> Option<(u32, u32)> {
    if b.len() < HEADER_LEN as usize || b[..4] != MAGIC || b[4] != FORMAT_VERSION {
        return None;
    }
    if u32::from(b[5]) != lay.block_size.trailing_zeros()
        || u32::from(b[6]) != lay.prog.trailing_zeros()
        || b[7] != 0
        || crc32(&b[..16]) != le32(b, 16)
    {
        return None;
    }
    Some((le32(b, 8), le32(b, 12)))
}

#[derive(Clone, Copy, Debug)]
struct CpChan {
    slot: Slot,
    epoch: u16,
    newest: u32,
    ceiling: u32,
}

#[derive(Clone, Debug)]
struct Cp {
    running: u32,
    time_ceiling: u32,
    tail: u32,
    gap: u32,
    chans: Vec<CpChan>,
}

fn encode_cp(id: u32, seq: u32, cp: &Cp) -> Vec<u8> {
    let mut body = Vec::with_capacity(17 + 11 * cp.chans.len());
    body.push(cp.chans.len() as u8);
    body.extend_from_slice(&cp.running.to_le_bytes());
    body.extend_from_slice(&cp.time_ceiling.to_le_bytes());
    body.extend_from_slice(&cp.tail.to_le_bytes());
    body.extend_from_slice(&cp.gap.to_le_bytes());
    for c in &cp.chans {
        body.push(c.slot);
        body.extend_from_slice(&c.epoch.to_le_bytes());
        body.extend_from_slice(&c.newest.to_le_bytes());
        body.extend_from_slice(&c.ceiling.to_le_bytes());
    }
    frame(id, seq, KIND_CHECKPOINT, &body)
}

fn decode_cp(rec: &[u8]) -> Cp {
    let n = rec[3] as usize;
    let mut chans = Vec::with_capacity(n);
    for i in 0..n {
        let o = 20 + 11 * i;
        chans.push(CpChan {
            slot: rec[o],
            epoch: le16(rec, o + 1),
            newest: le32(rec, o + 3),
            ceiling: le32(rec, o + 7),
        });
    }
    Cp {
        running: le32(rec, 4),
        time_ceiling: le32(rec, 8),
        tail: le32(rec, 12),
        gap: le32(rec, 16),
        chans,
    }
}

struct PktBody<'a> {
    slot: Slot,
    epoch: StoreEpoch,
    index: u32,
    arrival: u32,
    hash: PacketHash,
    path: &'a Path,
    payload: &'a [u8],
}

fn encode_packet(id: u32, seq: u32, p: &PktBody<'_>) -> Vec<u8> {
    let mut body = Vec::with_capacity(24 + p.path.bytes().len() + p.payload.len());
    body.push(p.slot);
    body.extend_from_slice(&p.epoch.0.to_le_bytes());
    body.extend_from_slice(&p.index.to_le_bytes());
    body.extend_from_slice(&p.arrival.to_le_bytes());
    body.extend_from_slice(&p.hash.0);
    body.push(p.path.path_len_byte());
    body.extend_from_slice(p.path.bytes());
    body.extend_from_slice(p.payload);
    frame(id, seq, KIND_PACKET, &body)
}

/// A decoded packet record, borrowing its bytes.
struct Pkt<'a> {
    slot: Slot,
    epoch: StoreEpoch,
    index: u32,
    arrival: u32,
    hash: [u8; 8],
    payload: &'a [u8],
}

fn decode_pkt(rec: &[u8]) -> Pkt<'_> {
    let path = path_bytes(rec[22]);
    let mut hash = [0u8; 8];
    hash.copy_from_slice(&rec[14..22]);
    Pkt {
        slot: rec[3],
        epoch: StoreEpoch(le16(rec, 4)),
        index: le32(rec, 6),
        arrival: le32(rec, 10),
        hash,
        payload: &rec[23 + path..rec.len() - 4],
    }
}

/// Path bytes for a MeshCore `path_len` byte, or `usize::MAX` if invalid.
fn path_bytes(path_len: u8) -> usize {
    let hs = (path_len >> 6) as usize + 1;
    if hs == 4 {
        return usize::MAX;
    }
    (path_len & 0x3f) as usize * hs
}

fn encode_mark(id: u32, seq: u32, succ_seq: u32, succ_block: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&succ_seq.to_le_bytes());
    body.extend_from_slice(&succ_block.to_le_bytes());
    frame(id, seq, KIND_MARK, &body)
}

// ----- reading records -----

/// Why a read of the log did not return a record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rd {
    /// The device failed twice.
    Io,
    /// A record that should be valid failed its checks.
    Bad,
}

fn read2<S: Storage>(dev: &mut S, block: u32, off: u32, buf: &mut [u8]) -> Result<(), Rd> {
    if dev.read(block, off, buf).is_ok() {
        return Ok(());
    }
    dev.read(block, off, buf).map_err(|_| Rd::Io)
}

/// The valid record at `off`, if any. `Err` only for device failures.
fn parse_at<S: Storage>(
    dev: &mut S,
    lay: &Lay,
    id: u32,
    seq: u32,
    block: u32,
    off: u32,
) -> Result<Option<Vec<u8>>, Rd> {
    if !off.is_multiple_of(lay.prog) || off + 7 > lay.limit {
        return Ok(None);
    }
    let mut h = [0u8; 3];
    read2(dev, block, off, &mut h)?;
    let len = u32::from(u16::from_le_bytes([h[0], h[1]]));
    let kind = h[2];
    let min = match kind {
        KIND_PACKET => RECORD_OVERHEAD,
        KIND_CHECKPOINT => checkpoint_bytes(0),
        _ => return Ok(None),
    };
    if len < min || len > MAX_APPEND || off + lay.pad(len) > lay.limit {
        return Ok(None);
    }
    let mut rec = vec![0u8; len as usize];
    read2(dev, block, off, &mut rec)?;
    if !record_ok(id, seq, &rec) {
        return Ok(None);
    }
    let shaped = match kind {
        KIND_CHECKPOINT => {
            let n = (len - 24) % 11 == 0 && rec[3] as u32 == (len - 24) / 11;
            n && rec[3] as usize <= MAX_CHANNELS
        }
        _ => {
            let p = path_bytes(rec[22]);
            p != usize::MAX && len as usize >= 27 + p
        }
    };
    Ok(shaped.then_some(rec))
}

/// `(successor sequence, successor block)` of a valid mark in the segment's
/// mark slot, `None` if the slot holds none.
fn read_mark<S: Storage>(
    dev: &mut S,
    lay: &Lay,
    id: u32,
    seq: u32,
    block: u32,
) -> Result<Option<(u32, u32)>, Rd> {
    let mut b = [0u8; MARK_LEN as usize];
    read2(dev, block, lay.limit, &mut b)?;
    if u16::from_le_bytes([b[0], b[1]]) != MARK_LEN as u16 || b[2] != KIND_MARK {
        return Ok(None);
    }
    if !record_ok(id, seq, &b) {
        return Ok(None);
    }
    Ok(Some((le32(&b, 3), le32(&b, 7))))
}

/// What the mark slot of a segment holds.
fn mark_state<S: Storage>(
    dev: &mut S,
    lay: &Lay,
    id: u32,
    seq: u32,
    block: u32,
) -> Result<MarkState, Rd> {
    if let Some((s, b)) = read_mark(dev, lay, id, seq, block)? {
        return Ok(MarkState::Valid(s, b));
    }
    match dev.blank(block, lay.limit, lay.mark) {
        Ok(true) => Ok(MarkState::Blank),
        Ok(false) => Ok(MarkState::Junk),
        Err(_) => match dev.blank(block, lay.limit, lay.mark) {
            Ok(true) => Ok(MarkState::Blank),
            Ok(false) => Ok(MarkState::Junk),
            Err(_) => Err(Rd::Io),
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MarkState {
    Valid(u32, u32),
    Blank,
    Junk,
}

/// A segment as the RAM index knows it.
#[derive(Clone, Debug)]
struct Seg {
    block: u32,
    seq: u32,
    /// Offset past the last valid record (the next write, for the head).
    used: u32,
    /// Retired by a failed write: nothing more is written to it.
    retired: bool,
    /// `(from, to)`: a torn tail at `from`, the next record at `to`.
    skips: Vec<(u32, u32)>,
    /// Distinct `(slot, epoch)` of its packet records, live or dead.
    epochs: Vec<(Slot, StoreEpoch)>,
}

impl Seg {
    fn note_epoch(&mut self, slot: Slot, epoch: StoreEpoch) {
        if !self.epochs.contains(&(slot, epoch)) {
            self.epochs.reserve_exact(1);
            self.epochs.push((slot, epoch));
        }
    }
}

/// Visits the records of a segment up to `end`, following `skips`.
/// `Err(Rd::Bad)` if a record in the durable range fails after a re-read.
fn walk_seg<S: Storage>(
    dev: &mut S,
    lay: &Lay,
    id: u32,
    seg: &Seg,
    f: &mut dyn FnMut(u32, &[u8]),
) -> Result<(), Rd> {
    let mut off = lay.hdr;
    while off < seg.used {
        if let Some(&(_, to)) = seg.skips.iter().find(|s| s.0 == off) {
            off = to;
            continue;
        }
        let mut rec = parse_at(dev, lay, id, seg.seq, seg.block, off)?;
        if rec.is_none() {
            rec = parse_at(dev, lay, id, seg.seq, seg.block, off)?;
        }
        let Some(rec) = rec else {
            return Err(Rd::Bad);
        };
        f(off, &rec);
        off += lay.pad(rec.len() as u32);
    }
    Ok(())
}

/// What recovery's walk of one segment found.
struct Scan {
    end: u32,
    skips: Vec<(u32, u32)>,
}

/// Recovery's walk: records from the first, and at an invalid one a scan of
/// every program unit to the end for a valid record (depot-store.md,
/// Recovery step 4). `Err(Walk::Lost)` is an unrecoverable log, `Err(Walk::Io)`
/// a device failure.
fn scan_seg<S: Storage>(
    dev: &mut S,
    lay: &Lay,
    id: u32,
    seq: u32,
    block: u32,
    stop: Option<u32>,
    f: &mut dyn FnMut(u32, &[u8]),
) -> Result<Scan, Walk> {
    let mut off = lay.hdr;
    let mut skips = Vec::new();
    loop {
        if stop == Some(off) {
            // A retired segment ends where the next one's gap from says.
            // Anything past it is a write whose sync failed: it was repeated
            // in the next segment and never relied on here.
            return Ok(Scan { end: off, skips });
        }
        match parse_at(dev, lay, id, seq, block, off).map_err(|_| Walk::Io)? {
            Some(rec) => {
                f(off, &rec);
                off += lay.pad(rec.len() as u32);
            }
            None => {
                let e = off;
                let mut x = e + lay.prog;
                let mut found = None;
                while x + 7 <= lay.limit {
                    if let Some(rec) =
                        parse_at(dev, lay, id, seq, block, x).map_err(|_| Walk::Io)?
                    {
                        found = Some((x, rec));
                        break;
                    }
                    x += lay.prog;
                }
                match found {
                    None => return Ok(Scan { end: e, skips }),
                    Some((x, rec)) => {
                        if rec[2] == KIND_CHECKPOINT && le32(&rec, 16) == e {
                            skips.push((e, x));
                            off = x;
                        } else {
                            return Err(Walk::Lost);
                        }
                    }
                }
            }
        }
    }
}

/// How writing a segment's first records failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Wf {
    /// The erase or program failed: the block is retired.
    Block,
    /// The sync failed: the program may still reach the medium.
    Sync,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Walk {
    Io,
    Lost,
}

// ----- RAM index -----

#[derive(Clone, Copy, Debug)]
struct SegCount {
    seq: u32,
    n: u32,
    /// Arrival running time, seconds, of the channel's first record here.
    first_arrival: u32,
    /// XOR of the first four hash bytes of this channel's records here, so
    /// eviction updates the fingerprint without reading the segment.
    fp: u32,
}

#[derive(Clone, Debug)]
struct Chan {
    slot: Slot,
    epoch: StoreEpoch,
    newest: u32,
    ceiling: u32,
    /// Bytes 0-1 of each held hash in arrival order; position j is arrival
    /// index `newest + 1 - held + j`.
    frags: VecDeque<u16>,
    counts: VecDeque<SegCount>,
    fp: u32,
    /// Arrival index of the newest held record (0 if none).
    last_held: u32,
}

impl Chan {
    fn new(slot: Slot, epoch: StoreEpoch) -> Self {
        Self {
            slot,
            epoch,
            newest: 0,
            ceiling: 0,
            frags: VecDeque::new(),
            counts: VecDeque::new(),
            fp: 0,
            last_held: 0,
        }
    }

    fn held(&self) -> u32 {
        self.frags.len() as u32
    }

    /// Arrival index of the oldest held record. Safe at index `u32::MAX`;
    /// with nothing held it is one past the newest, saturating.
    fn oldest(&self) -> u32 {
        (self.newest - self.held()).saturating_add(1)
    }

    fn push(&mut self, seq: u32, hash: &[u8; 8], arrival: u32, index: u32) {
        self.last_held = index;
        grow_for(&mut self.frags);
        self.frags.push_back(u16::from_le_bytes([hash[0], hash[1]]));
        self.fp ^= hash_word(hash);
        let w = hash_word(hash);
        match self.counts.back_mut() {
            Some(c) if c.seq == seq => {
                c.n += 1;
                c.fp ^= w;
            }
            _ => {
                grow_for(&mut self.counts);
                self.counts.push_back(SegCount {
                    seq,
                    n: 1,
                    first_arrival: arrival,
                    fp: w,
                });
            }
        }
    }
}

fn frag_of(hash: &[u8]) -> u16 {
    u16::from_le_bytes([hash[0], hash[1]])
}

/// What recovery found at the head's predecessor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pred {
    Marked,
    Blank,
    Bad,
}

/// What to write next.
enum Wr<'a> {
    Packet(&'a PktBody<'a>),
    /// A checkpoint carrying these ceilings.
    Checkpoint {
        time: u32,
        send: Option<(Slot, u32)>,
    },
}

/// The depot store over a [`Storage`].
pub struct BlockStore<S: Storage, R: RngCore> {
    dev: S,
    rng: R,
    lay: Lay,
    copies: Option<Box<dyn CeilingCopies>>,
    store_id: u32,
    /// The live log, oldest (tail) first.
    segs: VecDeque<Seg>,
    /// Evicted but not yet covered by a durable checkpoint: not reused yet.
    pending_free: Vec<u32>,
    max_channels: usize,
    /// Blocks retired since the last start.
    bad: Vec<u32>,
    chans: Vec<Chan>,
    dropped: Vec<Dropped>,
    fault: Option<Fault>,
    time_ceiling: u32,
    restart: u32,
    last_now_s: u32,
    /// Set by recovery: the end of the head's valid records. The next write
    /// is a resume checkpoint.
    resume: Option<u32>,
    pred: Pred,
    /// An open's sync failed: its header may still reach the medium and
    /// supersede the head, so nothing more goes in the head until an open
    /// succeeds.
    open_due: bool,
}

enum Found {
    Intact,
    NewLog,
}

impl<S: Storage, R: RngCore> BlockStore<S, R> {
    /// Starts the store: runs recovery and makes a new log if the device
    /// holds none. `copies` is `Some` on microSD.
    pub fn open(
        dev: S,
        rng: R,
        copies: Option<Box<dyn CeilingCopies>>,
    ) -> Result<(Self, Recovery), StoreError> {
        let lay = Lay::new(dev.geometry())?;
        let mut s = Self {
            dev,
            rng,
            lay,
            copies,
            store_id: 0,
            segs: VecDeque::new(),
            pending_free: Vec::new(),
            max_channels: MAX_CHANNELS,
            bad: Vec::new(),
            chans: Vec::new(),
            dropped: Vec::new(),
            fault: None,
            time_ceiling: 0,
            restart: START_SKIP_S,
            last_now_s: 0,
            resume: None,
            pred: Pred::Marked,
            open_due: false,
        };
        let r = s.run_recovery(true)?;
        Ok((s, r))
    }

    /// Limits the channels this store provisions (1 to 9, 0 meaning 9), as
    /// `index_bound` assumes. Call before provisioning. A limit below the
    /// channels the store already holds is `ChannelLimit`.
    pub fn set_max_channels(&mut self, n: usize) -> Result<(), StoreError> {
        let n = clamp_channels(n);
        if self.chans.len() > n {
            return Err(StoreError::ChannelLimit);
        }
        self.max_channels = n;
        Ok(())
    }

    /// Opens a new segment first if the head already holds `max_channels`
    /// epoch pairs, so a segment's pairs stay within `index_bound`.
    fn rotate_for_epoch(&mut self) -> Result<(), StoreError> {
        if self.head().epochs.len() >= self.max_channels {
            self.open_segment()?;
        }
        Ok(())
    }

    /// Gives the device back, as after a power cut.
    pub fn into_device(self) -> S {
        self.dev
    }

    pub fn device(&self) -> &S {
        &self.dev
    }

    pub fn device_mut(&mut self) -> &mut S {
        &mut self.dev
    }

    /// Segments in the live log.
    pub fn live_segments(&self) -> u32 {
        self.segs.len() as u32
    }

    pub fn reserve(&self) -> u32 {
        self.lay.reserve()
    }

    /// Provisioned slots, lowest first.
    pub fn slots(&self) -> Vec<Slot> {
        self.chans.iter().map(|c| c.slot).collect()
    }

    // ----- recovery -----

    fn run_recovery(&mut self, start: bool) -> Result<Recovery, StoreError> {
        let prior: Vec<Slot> = self.chans.iter().map(|c| c.slot).collect();
        let (found, hint) = match self.recover_log(start) {
            Ok(r) => r,
            Err(e) => {
                self.fault = Some(match e {
                    StoreError::Read => Fault::Read,
                    StoreError::Write => Fault::Write,
                    _ => Fault::Corrupt,
                });
                return Err(e);
            }
        };
        self.fault = None;
        match found {
            Found::Intact => Ok(Recovery::Intact),
            Found::NewLog => {
                let mut slots = prior;
                for s in hint {
                    if !slots.contains(&s) {
                        slots.push(s);
                    }
                }
                slots.sort_unstable();
                Ok(Recovery::NewLog(slots))
            }
        }
    }

    /// Recovery steps 1 to 5 of depot-store.md. On an unrecoverable log
    /// makes a new one.
    fn recover_log(&mut self, start: bool) -> Result<(Found, Vec<Slot>), StoreError> {
        let lay = self.lay;
        self.pending_free.clear();
        self.bad.clear();
        self.dropped.clear();
        // 1. Headers.
        let mut hdrs: Vec<(u32, u32, u32)> = Vec::new();
        for b in 0..lay.block_count {
            let mut buf = [0u8; HEADER_LEN as usize];
            read2(&mut self.dev, b, 0, &mut buf).map_err(|_| StoreError::Read)?;
            if let Some((id, seq)) = parse_header(&lay, &buf) {
                hdrs.push((b, id, seq));
            }
        }
        // Valid headers with a valid first checkpoint.
        let mut cands: Vec<(u32, u32, u32, Cp)> = Vec::new();
        for &(b, id, seq) in &hdrs {
            let first =
                parse_at(&mut self.dev, &lay, id, seq, b, lay.hdr).map_err(|_| StoreError::Read)?;
            if let Some(rec) = first
                && rec[2] == KIND_CHECKPOINT
            {
                cands.push((b, id, seq, decode_cp(&rec)));
            }
        }
        // Newest first; blocks were pushed in order, so the block breaks ties
        // as a stable sort would.
        crate::sort::heap_by_key(&mut cands, |c| (core::cmp::Reverse(c.2), c.0));
        let hint: Vec<Slot> = cands
            .first()
            .map(|c| c.3.chans.iter().map(|x| x.slot).collect())
            .unwrap_or_default();
        match self.classify(&cands, start) {
            Ok(()) => Ok((Found::Intact, hint)),
            Err(Lost::Io) => Err(StoreError::Read),
            Err(Lost::Log) => {
                let mut floor = self.salvage_time(&hdrs)?;
                if !start {
                    floor = floor.max(self.time_ceiling);
                }
                let max_seq = hdrs.iter().map(|h| h.2).max().unwrap_or(0);
                let after = hdrs.iter().find(|h| h.2 == max_seq).map_or(0, |h| h.0 + 1);
                self.new_log(max_seq, after, floor, start)?;
                Ok((Found::NewLog, hint))
            }
        }
    }

    /// The highest time ceiling any valid segment's checkpoints carry.
    fn salvage_time(&mut self, hdrs: &[(u32, u32, u32)]) -> Result<u32, StoreError> {
        let lay = self.lay;
        let mut best = 0u32;
        for &(b, id, seq) in hdrs {
            let mut off = lay.hdr;
            while let Some(rec) =
                parse_at(&mut self.dev, &lay, id, seq, b, off).map_err(|_| StoreError::Read)?
            {
                if rec[2] == KIND_CHECKPOINT {
                    best = best.max(le32(&rec, 8)).max(le32(&rec, 4));
                }
                off += lay.pad(rec.len() as u32);
            }
        }
        if let Some(c) = self.copies.as_mut() {
            best = best.max(c.time());
        }
        Ok(best)
    }

    /// Steps 2 to 5 for a head candidate list. Fills the RAM state.
    fn classify(&mut self, cands: &[(u32, u32, u32, Cp)], start: bool) -> Result<(), Lost> {
        let lay = self.lay;
        let Some(head) = cands.first() else {
            return Err(Lost::Log);
        };
        let (hb, id, hseq) = (head.0, head.1, head.2);
        // 2. A valid mark in the head: its successor was lost.
        let head_mark = mark_state(&mut self.dev, &lay, id, hseq, hb).map_err(|_| Lost::Io)?;
        if matches!(head_mark, MarkState::Valid(..)) {
            return Err(Lost::Log);
        }
        // The head's records, for the newest checkpoint and the end.
        let mut last_cp = head.3.clone();
        let hscan = scan_seg(&mut self.dev, &lay, id, hseq, hb, None, &mut |_, rec| {
            if rec[2] == KIND_CHECKPOINT {
                last_cp = decode_cp(rec);
            }
        })
        .map_err(Lost::from)?;
        // 3. The live run T..head, each sequence exactly once.
        let tail = last_cp.tail;
        if tail > hseq {
            return Err(Lost::Log);
        }
        let mut run: Vec<&(u32, u32, u32, Cp)> = Vec::new();
        for s in tail..=hseq {
            let mut it = cands.iter().filter(|c| c.1 == id && c.2 == s);
            let (Some(c), None) = (it.next(), it.next()) else {
                return Err(Lost::Log);
            };
            run.push(c);
        }
        // Provisioned channels come from the newest checkpoint.
        let mut chans: Vec<Chan> = last_cp
            .chans
            .iter()
            .map(|c| {
                let mut ch = Chan::new(c.slot, StoreEpoch(c.epoch));
                ch.newest = c.newest;
                ch.ceiling = c.ceiling;
                ch
            })
            .collect();
        let mut time = last_cp.time_ceiling.max(head.3.time_ceiling);
        // 4. Records of every live segment.
        let mut segs: VecDeque<Seg> = VecDeque::new();
        let mut prev_end: Option<u32> = None;
        let mut bad_index = false;
        for (i, c) in run.iter().enumerate() {
            let (b, seq, first_gap) = (c.0, c.2, c.3.gap);
            let stop = run.get(i + 1).map(|n| n.3.gap);
            let mut seg = Seg {
                block: b,
                seq,
                used: 0,
                retired: false,
                skips: Vec::new(),
                epochs: Vec::new(),
            };
            let mut cps: Vec<Cp> = Vec::new();
            let mut pkts: Vec<(Slot, StoreEpoch, u32, [u8; 8], u32)> = Vec::new();
            let scan = scan_seg(&mut self.dev, &lay, id, seq, b, stop, &mut |_, rec| {
                if rec[2] == KIND_CHECKPOINT {
                    cps.push(decode_cp(rec));
                } else {
                    let p = decode_pkt(rec);
                    pkts.push((p.slot, p.epoch, p.index, p.hash, p.arrival));
                }
            })
            .map_err(Lost::from)?;
            seg.used = scan.end;
            seg.skips = scan.skips;
            if let Some(e) = prev_end
                && e != first_gap
            {
                return Err(Lost::Log);
            }
            prev_end = Some(scan.end);
            for cp in &cps {
                time = time.max(cp.time_ceiling);
                for cc in &cp.chans {
                    if let Some(ch) = chans
                        .iter_mut()
                        .find(|c| c.slot == cc.slot && c.epoch.0 == cc.epoch)
                    {
                        ch.newest = ch.newest.max(cc.newest);
                        ch.ceiling = ch.ceiling.max(cc.ceiling);
                    }
                }
            }
            for (slot, epoch, index, hash, arrival) in pkts {
                seg.note_epoch(slot, epoch);
                if let Some(ch) = chans
                    .iter_mut()
                    .find(|c| c.slot == slot && c.epoch == epoch)
                {
                    if ch.frags.is_empty() {
                        // The first held record sets the run; everything
                        // before it was evicted.
                    } else if ch.last_held + 1 != index {
                        bad_index = true;
                    }
                    ch.push(seq, &hash, arrival, index);
                }
            }
            grow_for(&mut segs);
            segs.push_back(seg);
        }
        if bad_index {
            return Err(Lost::Log);
        }
        for ch in &mut chans {
            // A record newer than every checkpoint's count raises it; the
            // run must end at the newest index.
            let last = ch.last_held;
            ch.newest = ch.newest.max(last);
            if ch.held() > 0 && last != ch.newest {
                return Err(Lost::Log);
            }
        }
        // Keyed copies, on microSD.
        if let Some(cp) = self.copies.as_mut() {
            time = time.max(cp.time());
            for ch in &mut chans {
                ch.ceiling = ch.ceiling.max(cp.send(ch.slot, ch.epoch));
            }
        }
        // The head's predecessor must carry a mark that names the head.
        let pred = if run.len() >= 2 {
            let p = &run[run.len() - 2];
            match mark_state(&mut self.dev, &lay, id, p.2, p.0).map_err(|_| Lost::Io)? {
                MarkState::Valid(s, b) if s == hseq && b == hb => Pred::Marked,
                MarkState::Valid(..) => return Err(Lost::Log),
                MarkState::Blank => Pred::Blank,
                MarkState::Junk => Pred::Bad,
            }
        } else {
            Pred::Marked
        };
        // 5. Commit.
        self.store_id = id;
        self.segs = segs;
        self.chans = chans;
        if start {
            self.time_ceiling = time;
            self.restart = time.saturating_add(START_SKIP_S);
        } else {
            self.time_ceiling = self.time_ceiling.max(time);
        }
        self.resume = Some(hscan.end);
        self.pred = pred;
        self.open_due = false;
        Ok(())
    }

    /// Creates a new log: a new store ID and a first segment. Every channel
    /// is gone.
    fn new_log(
        &mut self,
        max_seq: u32,
        after: u32,
        floor: u32,
        start: bool,
    ) -> Result<(), StoreError> {
        let lay = self.lay;
        let id = self.rng.next_u32();
        let seq = max_seq.saturating_add(1);
        let mut last = Err(StoreError::Write);
        let mut k = 0;
        let mut again = false;
        while k < lay.block_count {
            let b = (after + k) % lay.block_count;
            if self.bad.contains(&b) {
                k += 1;
                continue;
            }
            let cp = Cp {
                running: floor,
                time_ceiling: floor,
                tail: seq,
                gap: 0,
                chans: Vec::new(),
            };
            match self.write_first(b, id, seq, &cp) {
                Ok(()) => {
                    last = Ok(());
                    self.store_id = id;
                    self.segs.clear();
                    grow_for(&mut self.segs);
                    grow_for(&mut self.segs);
                    self.segs.push_back(Seg {
                        block: b,
                        seq,
                        used: lay.hdr + lay.pad(checkpoint_bytes(0)),
                        retired: false,
                        skips: Vec::new(),
                        epochs: Vec::new(),
                    });
                    break;
                }
                Err(Wf::Block) => {
                    self.bad.push(b);
                    k += 1;
                }
                // The header may still become durable: this sequence goes
                // in this block or nowhere, never in two.
                Err(Wf::Sync) if !again => again = true,
                Err(Wf::Sync) => break,
            }
        }
        last?;
        self.chans.clear();
        self.resume = None;
        self.pred = Pred::Marked;
        self.open_due = false;
        if start {
            self.time_ceiling = floor;
            self.restart = floor.saturating_add(START_SKIP_S);
        } else {
            self.time_ceiling = self.time_ceiling.max(floor);
        }
        self.last_now_s = self.last_now_s.max(floor.min(self.time_ceiling));
        Ok(())
    }

    /// Erases a block and writes a segment header and its first checkpoint,
    /// then syncs.
    fn write_first(&mut self, block: u32, id: u32, seq: u32, cp: &Cp) -> Result<(), Wf> {
        let lay = self.lay;
        self.dev.erase(block).map_err(|_| Wf::Block)?;
        let mut buf = header_bytes(&lay, id, seq);
        buf.resize(lay.hdr as usize, 0xff);
        let rec = encode_cp(id, seq, cp);
        let padded = lay.pad(rec.len() as u32) as usize;
        buf.extend_from_slice(&rec);
        buf.resize(lay.hdr as usize + padded, 0xff);
        self.dev.prog(block, 0, &buf).map_err(|_| Wf::Block)?;
        self.dev.sync().map_err(|_| Wf::Sync)?;
        Ok(())
    }

    // ----- block bookkeeping -----

    fn head(&self) -> &Seg {
        // A store always has a head once opened.
        self.segs.back().expect("a log has a head")
    }

    fn head_mut(&mut self) -> &mut Seg {
        self.segs.back_mut().expect("a log has a head")
    }

    fn free_for_reserve(&self) -> u32 {
        self.lay
            .block_count
            .saturating_sub(self.segs.len() as u32 + self.bad.len() as u32)
    }

    fn usable_blocks(&self) -> u32 {
        let retired_live = self.segs.iter().filter(|s| s.retired).count() as u32;
        self.lay
            .block_count
            .saturating_sub(self.bad.len() as u32 + retired_live)
    }

    /// The next free block in ring order after the head's, skipping blocks
    /// evicted but not yet covered by a durable checkpoint.
    fn pick_free(&self) -> Option<u32> {
        let n = self.lay.block_count;
        let mut used = vec![false; n as usize];
        for s in &self.segs {
            used[s.block as usize] = true;
        }
        for &b in self.bad.iter().chain(self.pending_free.iter()) {
            used[b as usize] = true;
        }
        let from = self.head().block;
        (1..=n).map(|k| (from + k) % n).find(|&b| !used[b as usize])
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        if self.fault.is_some() {
            Err(StoreError::Stuck)
        } else {
            Ok(())
        }
    }

    // ----- writing -----

    fn chan_idx(&self, slot: Slot) -> Result<usize, StoreError> {
        self.chans
            .iter()
            .position(|c| c.slot == slot)
            .ok_or(StoreError::UnknownChannel)
    }

    /// A checkpoint of the current state, with the ceilings of a raise.
    fn make_cp(&self, time: u32, send: Option<(Slot, u32)>, gap: u32) -> Cp {
        let mut chans: Vec<CpChan> = self
            .chans
            .iter()
            .map(|c| CpChan {
                slot: c.slot,
                epoch: c.epoch.0,
                newest: c.newest,
                ceiling: match send {
                    Some((s, v)) if s == c.slot => v,
                    _ => c.ceiling,
                },
            })
            .collect();
        crate::sort::insertion_by_key(&mut chans, |c| c.slot);
        Cp {
            running: self.last_now_s.min(time),
            time_ceiling: time,
            tail: self.segs.front().map_or(0, |s| s.seq),
            gap,
            chans,
        }
    }

    /// Evicts the tail segment in RAM: every record in it stops being held.
    /// The block is reused only after a checkpoint carrying the new tail is
    /// durable.
    fn evict_tail(&mut self) -> Result<(), StoreError> {
        let Some(seg) = self.segs.front().cloned() else {
            return Ok(());
        };
        let lay = self.lay;
        let id = self.store_id;
        let mut drops: Vec<Dropped> = Vec::new();
        let chans = &self.chans;
        let r = walk_seg(&mut self.dev, &lay, id, &seg, &mut |_, rec| {
            if rec[2] == KIND_PACKET {
                let p = decode_pkt(rec);
                if chans.iter().any(|c| c.slot == p.slot && c.epoch == p.epoch) {
                    drops.push(Dropped {
                        slot: p.slot,
                        epoch: p.epoch,
                        index: p.index,
                        hash: PacketHash(p.hash),
                    });
                }
            }
        });
        match r {
            Ok(()) => {}
            // A damaged record in the segment that is about to go is just
            // evicted: its records after the damage are not reported in `drain_evictions`, but the counts and the fingerprint stay exact.
            Err(Rd::Bad) => {}
            Err(Rd::Io) => {
                self.fault = Some(Fault::Read);
                return Err(StoreError::Read);
            }
        }
        self.segs.pop_front();
        trim(&mut self.segs);
        for c in &mut self.chans {
            if c.counts.front().is_some_and(|k| k.seq == seg.seq)
                && let Some(k) = c.counts.pop_front()
            {
                c.frags.drain(..(k.n as usize).min(c.frags.len()));
                trim(&mut c.frags);
                trim(&mut c.counts);
                c.fp ^= k.fp;
            }
        }
        self.dropped.extend(drops);
        if seg.retired {
            self.bad.push(seg.block);
        } else {
            self.pending_free.push(seg.block);
        }
        Ok(())
    }

    /// Opens a new head segment: evicts to keep the reserve free, erases,
    /// writes a header and a first checkpoint, syncs, then marks the old head
    /// and syncs. If the mark cannot be written, opens one more segment so
    /// the new head's predecessor carries it.
    fn open_segment(&mut self) -> Result<(), StoreError> {
        for _ in 0..2 {
            self.open_one()?;
            if self.mark_predecessor() {
                self.pred = Pred::Marked;
                self.resume = None;
                return Ok(());
            }
        }
        self.fault = Some(Fault::Write);
        Err(StoreError::Write)
    }

    fn open_one(&mut self) -> Result<(), StoreError> {
        while self.free_for_reserve().saturating_sub(1) < self.lay.reserve() {
            if self.segs.len() <= 1 {
                self.fault = Some(Fault::Full);
                return Err(StoreError::Full);
            }
            self.evict_tail()?;
        }
        let Some(block) = self.pick_free() else {
            self.fault = Some(Fault::Full);
            return Err(StoreError::Full);
        };
        let (seq, gap) = {
            let h = self.head();
            (h.seq + 1, h.used)
        };
        let time = self.time_ceiling;
        let cp = self.make_cp(time, None, gap);
        match self.write_first(block, self.store_id, seq, &cp) {
            Ok(()) => {}
            Err(Wf::Block) => {
                self.bad.push(block);
                return Err(StoreError::Write);
            }
            // The header may still become durable, so the block stays free
            // and the next try at this sequence picks it again: one sequence
            // is never written to two blocks.
            Err(Wf::Sync) => {
                self.open_due = true;
                return Err(StoreError::Write);
            }
        }
        self.open_due = false;
        let lay = self.lay;
        self.segs.push_back(Seg {
            block,
            seq,
            used: lay.hdr + lay.pad(checkpoint_bytes(self.chans.len() as u32)),
            retired: false,
            skips: Vec::new(),
            epochs: Vec::new(),
        });
        self.pending_free.clear();
        Ok(())
    }

    /// Writes the successor mark in the segment before the head.
    fn mark_predecessor(&mut self) -> bool {
        let n = self.segs.len();
        if n < 2 {
            return true;
        }
        let (p, h) = (self.segs[n - 2].clone(), self.segs[n - 1].clone());
        let lay = self.lay;
        let mut rec = encode_mark(self.store_id, p.seq, h.seq, h.block);
        rec.resize(lay.mark as usize, 0xff);
        self.dev.prog(p.block, lay.limit, &rec).is_ok() && self.dev.sync().is_ok()
    }

    /// At a start whose head's predecessor carries no valid mark, the first
    /// write puts one there; if that cannot be done, one more segment is
    /// opened.
    fn settle_mark(&mut self) -> Result<(), StoreError> {
        match self.pred {
            Pred::Marked => Ok(()),
            Pred::Blank => {
                if self.mark_predecessor() {
                    self.pred = Pred::Marked;
                    Ok(())
                } else {
                    self.pred = Pred::Bad;
                    self.settle_mark()
                }
            }
            Pred::Bad => {
                self.open_segment()?;
                Ok(())
            }
        }
    }

    /// Where the resume checkpoint goes: the head's offset `e`, or past
    /// anything a torn append can have touched. `None` if the head cannot
    /// hold it and one more append.
    fn resume_offset(&mut self, e: u32, cp_len: u32) -> Option<u32> {
        let lay = self.lay;
        let block = self.head().block;
        let span = lay.max_append.min(lay.limit - e);
        let mut at = e;
        if self.dev.blank(block, e, span).unwrap_or(false) {
            // Free: write in place.
        } else {
            at = lay.pad(e + lay.max_append);
            while at + cp_len + lay.max_append <= lay.limit {
                if self.dev.blank(block, at, cp_len).unwrap_or(false) {
                    break;
                }
                at += lay.prog;
            }
        }
        (at + cp_len + lay.max_append <= lay.limit).then_some(at)
    }

    /// Places one record in the head or a fresh segment, durable on `Ok`.
    /// A failed write retires the head and is repeated once in a fresh
    /// segment; a second failure faults the store. Returns the sequence of the
    /// segment it landed in.
    fn place(&mut self, w: &Wr<'_>) -> Result<u32, StoreError> {
        self.settle_mark()?;
        if self.resume.is_some() && matches!(w, Wr::Packet(_)) {
            // After a retry that kept running time, the first write is still
            // a resume checkpoint.
            self.checkpoint()?;
        }
        let lay = self.lay;
        for attempt in 0..2 {
            // Where the record goes in the head, and the gap a checkpoint
            // carries.
            let mut at = self.head().used;
            let mut gap = 0;
            let mut resumed = false;
            let mut fresh = self.head().retired || self.open_due;
            if let (Some(e), Wr::Checkpoint { .. }, false) = (self.resume, w, fresh) {
                let len = lay.pad(checkpoint_bytes(self.chans.len() as u32));
                match self.resume_offset(e, len) {
                    Some(x) if x == e || self.head().skips.len() < MAX_SKIPS => {
                        at = x;
                        gap = e;
                        resumed = true;
                    }
                    _ => fresh = true,
                }
            }
            if !fresh {
                let len = lay.pad(self.record_len(w));
                fresh = at + len > lay.limit;
            }
            if fresh {
                match self.open_segment() {
                    Ok(()) => {}
                    Err(StoreError::Full) => return Err(StoreError::Full),
                    Err(e) => {
                        if self.fault.is_some()
                            || attempt == 1
                            || self.usable_blocks() < self.lay.reserve() + 2
                        {
                            self.fault.get_or_insert(Fault::Write);
                            return Err(e);
                        }
                        continue;
                    }
                }
                at = self.head().used;
                gap = 0;
                resumed = false;
            }
            let (block, seq) = (self.head().block, self.head().seq);
            let mut rec = self.encode(w, seq, gap);
            let len = lay.pad(rec.len() as u32);
            rec.resize(len as usize, 0xff);
            if self.dev.prog(block, at, &rec).is_ok() && self.dev.sync().is_ok() {
                let e = self.resume;
                let head = self.head_mut();
                if resumed
                    && let Some(e) = e
                    && at != e
                {
                    head.skips.push((e, at));
                }
                head.used = at + len;
                if resumed {
                    self.resume = None;
                }
                if let Wr::Checkpoint { .. } = w {
                    // The tail sequence is durable: evicted blocks are free.
                    self.pending_free.clear();
                }
                return Ok(seq);
            }
            self.head_mut().retired = true;
            if attempt == 1 || self.usable_blocks() < self.lay.reserve() + 2 {
                self.fault = Some(Fault::Write);
                return Err(StoreError::Write);
            }
        }
        self.fault = Some(Fault::Write);
        Err(StoreError::Write)
    }

    fn record_len(&self, w: &Wr<'_>) -> u32 {
        match w {
            Wr::Packet(p) => RECORD_OVERHEAD + p.path.bytes().len() as u32 + p.payload.len() as u32,
            Wr::Checkpoint { .. } => checkpoint_bytes(self.chans.len() as u32),
        }
    }

    fn encode(&self, w: &Wr<'_>, seq: u32, gap: u32) -> Vec<u8> {
        match w {
            Wr::Packet(p) => encode_packet(self.store_id, seq, p),
            Wr::Checkpoint { time, send } => {
                encode_cp(self.store_id, seq, &self.make_cp(*time, *send, gap))
            }
        }
    }

    /// A checkpoint of the current state, durable on `Ok`.
    fn checkpoint(&mut self) -> Result<(), StoreError> {
        let t = self.time_ceiling;
        self.place(&Wr::Checkpoint {
            time: t,
            send: None,
        })?;
        Ok(())
    }

    // ----- reading -----

    fn seg_by_seq(&self, seq: u32) -> Option<&Seg> {
        let tail = self.segs.front()?.seq;
        self.segs.get(seq.checked_sub(tail)? as usize)
    }

    /// Reads `n` packet records of a channel from position `j0`, in arrival
    /// order. Damage handling: a record in the tail segment that fails after
    /// a re-read is evicted and the read ends there; any other damage faults
    /// the store as corrupt.
    fn read_run(&mut self, ci: usize, j0: u32, n: u32) -> Result<Vec<Held>, StoreError> {
        let lay = self.lay;
        let id = self.store_id;
        let (slot, epoch, oldest) = {
            let c = &self.chans[ci];
            (c.slot, c.epoch, c.oldest())
        };
        // The segment holding position j0, and records to skip inside it.
        let mut acc = 0u32;
        let mut start = None;
        for k in &self.chans[ci].counts {
            if j0 < acc + k.n {
                start = Some((k.seq, j0 - acc));
                break;
            }
            acc += k.n;
        }
        let Some((first_seq, mut skip)) = start else {
            return Ok(Vec::new());
        };
        let ks: Vec<(u32, u32)> = self.chans[ci]
            .counts
            .iter()
            .filter(|k| k.seq >= first_seq)
            .map(|k| (k.seq, k.n))
            .collect();
        let mut out: Vec<Held> = Vec::new();
        for (seq, _) in ks {
            if out.len() as u32 >= n {
                break;
            }
            let Some(seg) = self.seg_by_seq(seq).cloned() else {
                return Err(self.corrupt());
            };
            let want = n - out.len() as u32;
            let mut got: Vec<Held> = Vec::new();
            let mut seen = 0u32;
            let r = walk_seg(&mut self.dev, &lay, id, &seg, &mut |_, rec| {
                if rec[2] != KIND_PACKET || got.len() as u32 >= want {
                    return;
                }
                let p = decode_pkt(rec);
                if p.slot == slot && p.epoch == epoch {
                    if seen >= skip {
                        got.push((p.index, p.hash, p.payload.to_vec()));
                    }
                    seen += 1;
                }
            });
            skip = 0;
            match r {
                Ok(()) => {}
                Err(Rd::Io) => {
                    self.fault = Some(Fault::Read);
                    return Err(StoreError::Read);
                }
                Err(Rd::Bad) => {
                    if self.segs.len() > 1 && self.segs.front().is_some_and(|s| s.seq == seq) {
                        self.evict_tail()?;
                        self.checkpoint()?;
                        return Ok(Vec::new());
                    }
                    return Err(self.corrupt());
                }
            }
            out.extend(got);
        }
        debug_assert!(out.first().is_none_or(|o| o.0 >= oldest));
        Ok(out)
    }

    fn corrupt(&mut self) -> StoreError {
        self.fault = Some(Fault::Corrupt);
        StoreError::Corrupt
    }

    fn candidates(&self, ci: usize, frag: u16) -> Vec<u32> {
        self.chans[ci]
            .frags
            .iter()
            .enumerate()
            .filter(|(_, f)| **f == frag)
            .map(|(j, _)| j as u32)
            .collect()
    }
}

/// A record read back: arrival index, hash, canonical payload.
type Held = (u32, [u8; 8], Vec<u8>);

/// Why classification stopped.
enum Lost {
    /// A device failure.
    Io,
    /// The log is unrecoverable: make a new one.
    Log,
}

impl From<Walk> for Lost {
    fn from(w: Walk) -> Self {
        match w {
            Walk::Io => Lost::Io,
            Walk::Lost => Lost::Log,
        }
    }
}

impl<S: Storage, R: RngCore> Store for BlockStore<S, R> {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.check_ready()?;
        if self.chans.iter().any(|c| c.slot == slot) || self.chans.len() >= self.max_channels {
            return Err(StoreError::ChannelLimit);
        }
        if self.segs.iter().any(|s| s.epochs.contains(&(slot, epoch))) {
            return Err(StoreError::EpochInUse);
        }
        self.rotate_for_epoch()?;
        self.chans.push(Chan::new(slot, epoch));
        if let Err(e) = self.checkpoint() {
            self.chans.retain(|c| c.slot != slot);
            return Err(e);
        }
        Ok(())
    }

    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.check_ready()?;
        let i = self.chan_idx(slot)?;
        let c = self.chans.remove(i);
        if let Err(e) = self.checkpoint() {
            self.chans.insert(i, c);
            return Err(e);
        }
        Ok(())
    }

    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.check_ready()?;
        let i = self.chan_idx(slot)?;
        let carried = self.segs.iter().any(|s| s.epochs.contains(&(slot, epoch)));
        if self.chans[i].epoch == epoch || carried {
            return Err(StoreError::EpochInUse);
        }
        self.rotate_for_epoch()?;
        let old = core::mem::replace(&mut self.chans[i], Chan::new(slot, epoch));
        if let Err(e) = self.checkpoint() {
            self.chans[i] = old;
            return Err(e);
        }
        Ok(())
    }

    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        self.chans.iter().find(|c| c.slot == slot).map(|c| c.epoch)
    }

    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        self.check_ready()?;
        let ci = self.chan_idx(slot)?;
        for j in self.candidates(ci, frag_of(&hash.0)) {
            let r = self.read_run(ci, j, 1)?;
            match r.first() {
                Some(p) if p.1 == hash.0 => return Ok(true),
                Some(_) => {}
                // The tail went while reading: positions shifted; look again.
                None => return self.contains(slot, hash),
            }
        }
        Ok(false)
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
        let ci = self.chan_idx(slot)?;
        if payload.len() > MAX_PAYLOAD {
            return Err(StoreError::TooLong);
        }
        if self.contains(slot, &hash)? {
            return Err(StoreError::Duplicate);
        }
        let ci = self.chan_idx(slot).unwrap_or(ci);
        let index = self.chans[ci]
            .newest
            .checked_add(1)
            .ok_or(StoreError::IndexExhausted)?;
        let now_s = u32::try_from(now / 1000).unwrap_or(u32::MAX);
        if self.time_ceiling < self.restart || now_s >= self.time_ceiling {
            self.raise_ceilings(true, None)?;
        }
        let arrival = now_s.min(self.time_ceiling);
        let epoch = self.chans[ci].epoch;
        let body = PktBody {
            slot,
            epoch,
            index,
            arrival,
            hash,
            path,
            payload,
        };
        let seq = self.place(&Wr::Packet(&body))?;
        self.last_now_s = self.last_now_s.max(arrival);
        let ci = self.chan_idx(slot)?;
        let c = &mut self.chans[ci];
        c.newest = index;
        c.push(seq, &hash.0, arrival, index);
        self.head_mut().note_epoch(slot, epoch);
        Ok(index)
    }

    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError> {
        self.check_ready()?;
        let ci = self.chan_idx(slot)?;
        for j in self.candidates(ci, frag_of(&prefix.0)) {
            let r = self.read_run(ci, j, 1)?;
            match r.first() {
                Some(p) if p.1[..4] == prefix.0 => {
                    let Some(out) = buf.get_mut(..p.2.len()) else {
                        return Err(StoreError::TooLong);
                    };
                    out.copy_from_slice(&p.2);
                    return Ok(Some(p.2.len()));
                }
                Some(_) => {}
                None => return self.get_by_prefix(slot, prefix, buf),
            }
        }
        Ok(None)
    }

    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError> {
        self.check_ready()?;
        let ci = self.chan_idx(slot)?;
        let max = u32::from(max.min(MAX_LIST));
        let c = &self.chans[ci];
        let held = c.held();
        let oldest = c.oldest();
        let Some(first) = since.checked_add(1) else {
            return Ok((Vec::new(), false));
        };
        let j0 = first.saturating_sub(oldest);
        if j0 >= held {
            return Ok((Vec::new(), false));
        }
        let n = max.min(held - j0);
        if n == 0 {
            return Ok((Vec::new(), true));
        }
        let run = self.read_run(ci, j0, n)?;
        if run.is_empty() {
            // The tail went while reading; the positions moved.
            return self.list_since(slot, since, max as u8);
        }
        let more = j0 + (run.len() as u32) < held;
        let out = run
            .iter()
            .map(|(i, h, _)| (*i, PacketHash(*h).prefix()))
            .collect();
        Ok((out, more))
    }

    fn newest_index(&self, slot: Slot) -> u32 {
        self.chans
            .iter()
            .find(|c| c.slot == slot)
            .map_or(0, |c| c.newest)
    }

    fn held(&self, slot: Slot) -> u32 {
        self.chans
            .iter()
            .find(|c| c.slot == slot)
            .map_or(0, |c| c.held())
    }

    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        self.chans
            .iter()
            .find(|c| c.slot == slot)
            .and_then(|c| c.counts.front())
            .map(|k| Millis::from(k.first_arrival) * 1000)
    }

    fn fingerprint(&self, slot: Slot) -> u32 {
        self.chans
            .iter()
            .find(|c| c.slot == slot)
            .map_or(0, |c| c.fp)
    }

    fn is_full(&self, slot: Slot) -> bool {
        // Held indices are one contiguous run ending at the newest, so some
        // were evicted exactly when fewer are held than were assigned.
        self.chans
            .iter()
            .find(|c| c.slot == slot)
            .is_some_and(|c| c.newest > c.held())
    }

    fn usage_permille(&self) -> u16 {
        let used = self.segs.len() as u64 + self.bad.len() as u64;
        (used * 1000 / u64::from(self.lay.block_count)).min(1000) as u16
    }

    fn drain_evictions(&mut self) -> Vec<Dropped> {
        core::mem::take(&mut self.dropped)
    }

    fn send_ceiling(&self, slot: Slot) -> u32 {
        self.chans
            .iter()
            .find(|c| c.slot == slot)
            .map_or(0, |c| c.ceiling)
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
            Some(slot) => {
                let c = &self.chans[self.chan_idx(slot)?];
                Some((
                    slot,
                    c.epoch,
                    c.ceiling
                        .checked_add(SEND_RESERVE)
                        .ok_or(StoreError::CounterExhausted)?,
                ))
            }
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
        // On microSD the keyed record first, so a card that loses trailing
        // synced records cannot take a ceiling back.
        if let Some(copies) = self.copies.as_mut()
            && copies.save(new_time, send).is_err()
        {
            self.fault = Some(Fault::Write);
            return Err(StoreError::Write);
        }
        // Two checkpoints, one after the other; ceilings move only once both
        // are durable.
        let ov = send.map(|(s, _, v)| (s, v));
        self.place(&Wr::Checkpoint {
            time: new_time,
            send: ov,
        })?;
        self.place(&Wr::Checkpoint {
            time: new_time,
            send: ov,
        })?;
        self.time_ceiling = new_time;
        if let Some((s, _, v)) = send {
            let ci = self.chan_idx(s)?;
            self.chans[ci].ceiling = v;
        }
        Ok(Raised {
            time: new_time,
            send: send.map(|(_, _, v)| v),
        })
    }

    fn fault(&self) -> Option<Fault> {
        self.fault
    }

    fn recover(&mut self) -> Result<Recovery, StoreError> {
        if self.fault.is_none() {
            return Ok(Recovery::Intact);
        }
        self.run_recovery(false)
    }
}

//! File-backed depot store: the log of docs/depot-store.md on one
//! preallocated file that stands in for a block device.
//!
//! The format is the one the firmware uses (segment headers, packet and
//! checkpoint records, CRCs bound to store ID and segment sequence), so a
//! store copied off a card reads here. Every append is one write followed by
//! `sync`; recovery classifies a torn tail (discarded in the same epoch)
//! apart from damage to a durable record (a new log, so every channel needs a
//! new epoch).
//!
//! Channel slots, epochs, arrival indices, send ceilings and the time
//! ceiling are recovered from the log itself: the newest checkpoint lists the
//! channels. A store opened with a keyed record (`FileStore::open_keyed`)
//! also keeps the file of `crate::keyed` beside the log: the epochs of every
//! channel (current and the last 16), the newest send ceilings and the time
//! ceiling. It is written, durable, before the log change it covers; recovery
//! takes the larger ceiling, remembers every epoch (so a lost or rolled-back
//! log never lets one be drawn again) and still lists a channel whose log
//! records are gone. A store opened without one behaves as before.
//!
//! Each segment ends in a mark slot. Once a new segment is opened and synced,
//! the old head gets a successor mark naming it, and nothing in the new
//! segment is relied on before that mark is durable. A valid mark in the
//! head at recovery means its successor was lost: the log is unrecoverable.
//!
//! A packet record holds the packet's content hash and its canonical
//! payload, with the outer MAC field zeroed (ADR 0032), as the depot machine
//! passes them; this store never computes either. Format version 1 has these
//! meanings. A log written when records held the MeshCore packet hash and the
//! payload as heard must be wiped, not reused.
//!
//! Randomness is injected: the store ID of a new log comes from the caller's
//! `ids` function. Times are the depot's running time; the log keeps whole
//! seconds, so arrival times are truncated to a second.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path as FsPath;

use crate::keyed::{KeyedFile, KeyedRecord};

use meshkeep_core::depot::store::{
    Dropped, Fault, MAX_CHANNELS, MAX_LIST, MAX_PAYLOAD, MIN_SEGMENT_BYTES, Raised, Recovery,
    SEND_RESERVE, START_SKIP_S, Slot, Store, StoreError, TIME_RESERVE_S,
};
use meshkeep_core::{Millis, PacketHash, Path, Prefix, StoreEpoch};

const MAGIC: &[u8; 4] = b"MKST";
const FORMAT_VERSION: u8 = 1;
const HEADER_BYTES: u32 = 20;
/// Largest record, before rounding up to the program unit.
const MAX_APPEND: u32 = 1024;
const KIND_PACKET: u8 = 1;
const KIND_CHECKPOINT: u8 = 2;
const KIND_MARK: u8 = 3;
/// Framing bytes: length (2), kind (1) and CRC (4).
const FRAME: usize = 7;
const PACKET_FIXED: usize = 20;
/// Checkpoint body before the channels: n (1), running time (4), time
/// ceiling (4), tail sequence (4), gap from (4).
const CHECKPOINT_FIXED: usize = 17;
const CHANNEL_BYTES: usize = 11;
/// Successor mark body: successor sequence (4), successor block (4).
const MARK_BODY: usize = 8;
/// Mark slot bytes before rounding up to the program unit.
const MARK_SLOT: u32 = 16;

// ---------------------------------------------------------------------------
// Device

/// Block device the log sits on: byte addressed, synchronous.
pub trait Device {
    fn read(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<()>;
    fn write(&mut self, pos: u64, data: &[u8]) -> io::Result<()>;
    /// Returns once everything written so far is durable.
    fn sync(&mut self) -> io::Result<()>;
}

/// One preallocated file, read and written by offset.
pub struct FileDevice {
    file: File,
}

impl FileDevice {
    /// Opens or creates the file and extends it with zeros to `len` bytes.
    pub fn open(path: &FsPath, len: u64) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        if file.metadata()?.len() < len {
            file.set_len(len)?;
        }
        Ok(Self { file })
    }
}

impl Device for FileDevice {
    fn read(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, pos)
    }

    fn write(&mut self, pos: u64, data: &[u8]) -> io::Result<()> {
        self.file.write_all_at(data, pos)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}

/// A device in RAM that logs every write, for tests that cut power at each
/// write boundary.
#[derive(Clone, Default)]
pub struct MemDevice {
    pub data: Vec<u8>,
    /// Every write since creation: position and bytes.
    pub writes: Vec<(u64, Vec<u8>)>,
}

impl MemDevice {
    pub fn new(len: usize) -> Self {
        Self {
            data: vec![0; len],
            writes: Vec::new(),
        }
    }

    pub fn from_image(data: Vec<u8>) -> Self {
        Self {
            data,
            writes: Vec::new(),
        }
    }
}

impl Device for MemDevice {
    fn read(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<()> {
        let pos = pos as usize;
        let src = self
            .data
            .get(pos..pos + buf.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write(&mut self, pos: u64, data: &[u8]) -> io::Result<()> {
        let at = pos as usize;
        let dst = self
            .data
            .get_mut(at..at + data.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        dst.copy_from_slice(data);
        self.writes.push((pos, data.to_vec()));
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Geometry

/// Size of the file and of its segments.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// Segment size: a power of two, at least 4096.
    pub block_size: u32,
    pub block_count: u32,
    /// Program unit: a power of two, 1 to 4096, at most `block_size / 16`.
    pub prog_size: u32,
}

impl Config {
    /// The host default: 64 KB segments, 4096-byte program unit.
    pub fn host(block_count: u32) -> Self {
        Self {
            block_size: 65536,
            block_count,
            prog_size: 4096,
        }
    }

    fn reserve(&self) -> u32 {
        (self.block_count / 20).max(2)
    }

    fn validate(&self) -> Result<(), StoreError> {
        let ok = self.block_size.is_power_of_two()
            && self.block_size >= MIN_SEGMENT_BYTES
            && self.prog_size.is_power_of_two()
            && self.prog_size <= 4096
            && self.prog_size <= self.block_size / 16
            && self.block_count >= self.reserve() + 3;
        if ok {
            Ok(())
        } else {
            Err(StoreError::Geometry)
        }
    }

    fn file_len(&self) -> u64 {
        self.block_size as u64 * self.block_count as u64
    }
}

// ---------------------------------------------------------------------------
// Format

const fn crc_table() -> [u32; 256] {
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
}

static CRC_TABLE: [u32; 256] = crc_table();

/// CRC-32 (IEEE 802.3, as zlib) over the concatenation of `parts`.
pub(crate) fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = !0u32;
    for part in parts {
        for &b in *part {
            c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
    }
    !c
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn hash_word(hash: &PacketHash) -> u32 {
    le32(&hash.0)
}

/// A framed record: length, kind, body, CRC bound to store ID and sequence.
fn frame(store_id: u32, seq: u32, kind: u8, body: &[u8]) -> Vec<u8> {
    let len = FRAME + body.len();
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&(len as u16).to_le_bytes());
    v.push(kind);
    v.extend_from_slice(body);
    let crc = crc32(&[&store_id.to_le_bytes(), &seq.to_le_bytes(), &v]);
    v.extend_from_slice(&crc.to_le_bytes());
    v
}

/// One packet record as the index holds it.
#[derive(Clone, Copy)]
struct Ent {
    slot: Slot,
    epoch: u16,
    index: u32,
    arrival_s: u32,
    hash: PacketHash,
    /// Offset of the record in its segment, and its unpadded length.
    off: u32,
    len: u32,
}

struct CpChan {
    slot: Slot,
    epoch: u16,
    newest: u32,
    ceiling: u32,
}

struct Cp {
    time: u32,
    ceiling: u32,
    tail: u32,
    gap: u32,
    chans: Vec<CpChan>,
}

enum Item {
    Packet(Ent),
    Checkpoint(Cp),
    /// A successor mark: the next segment's sequence and block.
    Mark(u32, u32),
}

/// Reads and checks the record at `off`; `None` is "not a valid record".
fn read_item(buf: &[u8], off: usize, store_id: u32, seq: u32) -> Option<(Item, usize)> {
    let len = le16(buf.get(off..off + 2)?) as usize;
    if !(FRAME..=MAX_APPEND as usize).contains(&len) {
        return None;
    }
    let rec = buf.get(off..off + len)?;
    let kind = rec[2];
    if !(KIND_PACKET..=KIND_MARK).contains(&kind) {
        return None;
    }
    let crc = le32(&rec[len - 4..]);
    if crc32(&[&store_id.to_le_bytes(), &seq.to_le_bytes(), &rec[..len - 4]]) != crc {
        return None;
    }
    let body = &rec[3..len - 4];
    let item = if kind == KIND_MARK {
        if body.len() != MARK_BODY {
            return None;
        }
        Item::Mark(le32(&body[0..4]), le32(&body[4..8]))
    } else if kind == KIND_PACKET {
        if body.len() < PACKET_FIXED {
            return None;
        }
        let path_len = body[19];
        let hash_size = (path_len >> 6) as usize + 1;
        if hash_size == 4 || body.len() < PACKET_FIXED + (path_len & 63) as usize * hash_size {
            return None;
        }
        let mut h = [0u8; 8];
        h.copy_from_slice(&body[11..19]);
        Item::Packet(Ent {
            slot: body[0],
            epoch: le16(&body[1..3]),
            index: le32(&body[3..7]),
            arrival_s: le32(&body[7..11]),
            hash: PacketHash(h),
            off: off as u32,
            len: len as u32,
        })
    } else {
        if body.len() < CHECKPOINT_FIXED {
            return None;
        }
        let n = body[0] as usize;
        if body.len() != CHECKPOINT_FIXED + CHANNEL_BYTES * n {
            return None;
        }
        let chans = (0..n)
            .map(|i| {
                let c = &body[CHECKPOINT_FIXED + CHANNEL_BYTES * i..];
                CpChan {
                    slot: c[0],
                    epoch: le16(&c[1..3]),
                    newest: le32(&c[3..7]),
                    ceiling: le32(&c[7..11]),
                }
            })
            .collect();
        Item::Checkpoint(Cp {
            time: le32(&body[1..5]),
            ceiling: le32(&body[5..9]),
            tail: le32(&body[9..13]),
            gap: le32(&body[13..17]),
            chans,
        })
    };
    Some((item, len))
}

struct Walk {
    cps: Vec<Cp>,
    ents: Vec<Ent>,
    /// Offset just past the last valid record.
    end: u32,
    /// False when a durable record was damaged.
    ok: bool,
}

// ---------------------------------------------------------------------------
// State

struct Seg {
    block: u32,
    seq: u32,
    /// Offset just past the last valid record: where the next one goes.
    used: u32,
    /// A write failed here: nothing more is appended.
    sealed: bool,
    recs: Vec<Ent>,
}

struct Chan {
    slot: Slot,
    epoch: u16,
    newest: u32,
    ceiling: u32,
    full: bool,
    held: u32,
    fp: u32,
}

struct State {
    store_id: u32,
    live: VecDeque<Seg>,
    chans: Vec<Chan>,
    last_now_s: u32,
    /// Highest time ceiling in any checkpoint of the live log.
    time_ceiling: u32,
    /// The head's predecessor has no valid successor mark.
    need_mark: bool,
}

enum Loaded {
    Intact(State),
    /// No usable log. `slots` are the channels the newest checkpoint listed.
    NewLog {
        slots: Vec<Slot>,
        max_seq: u32,
    },
}

enum Payload<'a> {
    /// A packet body.
    Packet(&'a [u8]),
    /// A checkpoint, with one channel's send ceiling and the time ceiling
    /// replaced by raised values.
    Checkpoint {
        send: Option<(Slot, u32)>,
        time: Option<u32>,
    },
}

fn round_up(n: u32, unit: u32) -> u32 {
    n.div_ceil(unit) * unit
}

/// The file-backed store. See the module documentation.
pub struct FileStore<D: Device = FileDevice> {
    dev: D,
    cfg: Config,
    reserve: u32,
    header_len: u32,
    /// Mark slot bytes at the end of every segment.
    mark_len: u32,
    ids: Box<dyn FnMut() -> u32>,
    store_id: u32,
    live: VecDeque<Seg>,
    chans: Vec<Chan>,
    /// Blocks that failed a write or erase, until the next recovery.
    retired: Vec<u32>,
    /// Blocks evicted but not yet released by a durable checkpoint.
    pending_free: Vec<u32>,
    dropped: Vec<Dropped>,
    fault: Option<Fault>,
    /// A checkpoint has been written since the start.
    resumed: bool,
    /// The head's predecessor still needs its successor mark.
    need_mark: bool,
    last_now_s: u32,
    /// The newest durable time ceiling, in seconds.
    time_ceiling: u32,
    /// This start's restart point.
    restart: u32,
    /// The keyed record, when the store has one, with the copy last known to
    /// be on disk (or ahead of memory, never behind).
    keyed: Option<(KeyedFile, KeyedRecord)>,
    fail_writes_all: bool,
    fail_writes_next: u32,
    fail_reads_all: bool,
    fail_reads_next: u32,
    fail_syncs_next: u32,
    fail_writes_skip: u32,
    fail_syncs_skip: u32,
}

impl FileStore<FileDevice> {
    /// Opens the store file, creating and sizing it if needed, and recovers.
    /// `ids` supplies the store ID of any new log. The returned `Recovery` is
    /// `NewLog` when the file held no usable log: every channel is then gone
    /// and must be provisioned again with a new epoch.
    pub fn open(
        path: &FsPath,
        cfg: Config,
        ids: Box<dyn FnMut() -> u32>,
    ) -> io::Result<(Self, Recovery)> {
        cfg.validate()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad store geometry"))?;
        let dev = FileDevice::open(path, cfg.file_len())?;
        Self::open_device(dev, cfg, ids)
            .map_err(|e| io::Error::other(format!("store recovery failed: {e:?}")))
    }
}

impl FileStore<FileDevice> {
    /// As [`Self::open`], with the keyed record at `keyed`. A keyed record
    /// that is damaged or newer than this build fails the open and is left
    /// alone.
    pub fn open_keyed(
        path: &FsPath,
        keyed: &FsPath,
        cfg: Config,
        ids: Box<dyn FnMut() -> u32>,
    ) -> io::Result<(Self, Recovery)> {
        cfg.validate()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad store geometry"))?;
        let k = KeyedFile::open(keyed)?;
        let dev = FileDevice::open(path, cfg.file_len())?;
        Self::open_device_keyed(dev, cfg, ids, Some(k))
            .map_err(|e| io::Error::other(format!("store recovery failed: {e:?}")))
    }
}

impl<D: Device> FileStore<D> {
    pub fn open_device(
        dev: D,
        cfg: Config,
        ids: Box<dyn FnMut() -> u32>,
    ) -> Result<(Self, Recovery), StoreError> {
        Self::open_device_keyed(dev, cfg, ids, None)
    }

    pub fn open_device_keyed(
        dev: D,
        cfg: Config,
        ids: Box<dyn FnMut() -> u32>,
        keyed: Option<(KeyedFile, KeyedRecord)>,
    ) -> Result<(Self, Recovery), StoreError> {
        cfg.validate()?;
        let mut s = Self {
            dev,
            cfg,
            reserve: cfg.reserve(),
            header_len: round_up(HEADER_BYTES, cfg.prog_size),
            mark_len: round_up(MARK_SLOT, cfg.prog_size),
            ids,
            store_id: 0,
            live: VecDeque::new(),
            chans: Vec::new(),
            retired: Vec::new(),
            pending_free: Vec::new(),
            dropped: Vec::new(),
            fault: None,
            resumed: false,
            need_mark: false,
            last_now_s: 0,
            time_ceiling: 0,
            restart: 0,
            keyed: None,
            fail_writes_all: false,
            fail_writes_next: 0,
            fail_reads_all: false,
            fail_reads_next: 0,
            fail_syncs_next: 0,
            fail_writes_skip: 0,
            fail_syncs_skip: 0,
        };
        s.keyed = keyed;
        let rec = s.reload(true)?;
        Ok((s, rec))
    }

    /// The keyed record as last written, if the store has one.
    pub fn keyed_record(&self) -> Option<&KeyedRecord> {
        self.keyed.as_ref().map(|k| &k.1)
    }

    /// Test hook on the keyed file's next write.
    pub fn keyed_file_mut(&mut self) -> Option<&mut KeyedFile> {
        self.keyed.as_mut().map(|k| &mut k.0)
    }

    /// Applies `f` to a copy of the keyed record and writes it durably. The
    /// copy replaces the held one only when it is, or may be, on disk, so
    /// the held record is never behind the file. Without a keyed record this
    /// does nothing. A failed write is [`StoreError::Write`] and leaves the
    /// log untouched.
    fn commit_keyed(&mut self, f: impl FnOnce(&mut KeyedRecord)) -> Result<(), StoreError> {
        let Some((file, held)) = self.keyed.as_mut() else {
            return Ok(());
        };
        let mut next = held.clone();
        f(&mut next);
        if next == *held {
            return Ok(());
        }
        let Ok(bytes) = next.encode() else {
            self.fault = Some(Fault::Write);
            return Err(StoreError::Write);
        };
        match file.write(&bytes) {
            Ok(()) => {
                *held = next;
                Ok(())
            }
            Err(e) => {
                if e.replaced {
                    *held = next;
                }
                // The store is stuck until recovery succeeds, which retries.
                self.fault = Some(Fault::Write);
                Err(StoreError::Write)
            }
        }
    }

    /// Folds the keyed record into what recovery found. `new_log`: the log
    /// has no channels, so every remembered current epoch is retired.
    /// Otherwise a channel the log lacks is retired, one the log lists with
    /// an epoch the record has retired (a log rolled back) is dropped so a
    /// new epoch is drawn, and the larger send ceiling wins. Returns the
    /// slots the record knows.
    ///
    /// Adopting a log epoch the record has never seen, at the log's own
    /// ceiling, is safe only because the record is written before the log
    /// and so never falls behind it: it can only be unknown when the record
    /// was lost.
    fn reconcile_keyed(&mut self, new_log: bool) -> Vec<Slot> {
        let Some((_, rec)) = self.keyed.as_mut() else {
            return Vec::new();
        };
        let mut stale = Vec::new();
        if new_log {
            for k in &mut rec.chans {
                k.retire();
            }
        } else {
            for k in &mut rec.chans {
                if !self.chans.iter().any(|c| c.slot == k.slot) {
                    k.retire();
                }
            }
            for c in &mut self.chans {
                let k = rec.chans.iter_mut().find(|k| k.slot == c.slot);
                match k {
                    None => rec.raise_send(c.slot, c.epoch, c.ceiling),
                    Some(k) if k.epoch == Some(c.epoch) => {
                        c.ceiling = c.ceiling.max(k.send);
                        k.send = c.ceiling;
                    }
                    Some(k) if k.earlier.contains(&c.epoch) => {
                        k.retire();
                        stale.push(c.slot);
                    }
                    Some(_) => rec.raise_send(c.slot, c.epoch, c.ceiling),
                }
            }
            self.chans.retain(|c| !stale.contains(&c.slot));
        }
        rec.chans.iter().map(|k| k.slot).collect()
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    pub fn into_device(self) -> D {
        self.dev
    }

    /// While set, every device write fails.
    pub fn set_fail_writes(&mut self, fail: bool) {
        self.fail_writes_all = fail;
    }

    /// The next `n` device writes fail.
    pub fn fail_next_writes(&mut self, n: u32) {
        self.fail_writes_next = n;
    }

    /// The next `n` syncs fail after their data was written.
    pub fn fail_next_syncs(&mut self, n: u32) {
        self.fail_syncs_next = n;
    }

    /// After `skip` more syncs, the next `n` fail.
    pub fn fail_syncs_after(&mut self, skip: u32, n: u32) {
        self.fail_syncs_skip = skip;
        self.fail_syncs_next = n;
    }

    /// After `skip` more device writes, the next `n` fail.
    pub fn fail_writes_after(&mut self, skip: u32, n: u32) {
        self.fail_writes_skip = skip;
        self.fail_writes_next = n;
    }

    pub fn set_fail_reads(&mut self, fail: bool) {
        self.fail_reads_all = fail;
    }

    /// The next `n` device reads fail.
    pub fn fail_next_reads(&mut self, n: u32) {
        self.fail_reads_next = n;
    }

    pub fn reserve(&self) -> u32 {
        self.reserve
    }

    /// Segments in the live log.
    pub fn live_segments(&self) -> u32 {
        self.live.len() as u32
    }

    /// Block and offset where the next record goes.
    pub fn head_position(&self) -> Option<(u32, u32)> {
        self.live.back().map(|s| (s.block, s.used))
    }

    /// Byte position in the file of a block offset.
    pub fn file_pos(&self, block: u32, off: u32) -> u64 {
        block as u64 * self.cfg.block_size as u64 + off as u64
    }

    // -- device access ------------------------------------------------------

    fn dev_write(&mut self, block: u32, off: u32, data: &[u8]) -> bool {
        if self.fail_writes_all {
            return false;
        }
        if self.fail_writes_skip > 0 {
            self.fail_writes_skip -= 1;
        } else if self.fail_writes_next > 0 {
            self.fail_writes_next -= 1;
            return false;
        }
        let pos = self.file_pos(block, off);
        self.dev.write(pos, data).is_ok()
    }

    fn dev_sync(&mut self) -> bool {
        if self.fail_syncs_skip > 0 {
            self.fail_syncs_skip -= 1;
        } else if self.fail_syncs_next > 0 {
            self.fail_syncs_next -= 1;
            return false;
        }
        self.dev.sync().is_ok()
    }

    fn read_once(&mut self, block: u32, off: u32, buf: &mut [u8]) -> bool {
        if self.fail_reads_all {
            return false;
        }
        if self.fail_reads_next > 0 {
            self.fail_reads_next -= 1;
            return false;
        }
        let pos = self.file_pos(block, off);
        self.dev.read(pos, buf).is_ok()
    }

    /// A device read, retried once.
    fn read_retry(&mut self, block: u32, off: u32, buf: &mut [u8]) -> Result<(), StoreError> {
        if self.read_once(block, off, buf) || self.read_once(block, off, buf) {
            Ok(())
        } else {
            Err(StoreError::Read)
        }
    }

    fn read_block(&mut self, block: u32) -> Result<Vec<u8>, StoreError> {
        let mut buf = vec![0u8; self.cfg.block_size as usize];
        self.read_retry(block, 0, &mut buf)?;
        Ok(buf)
    }

    // -- recovery -----------------------------------------------------------

    fn parse_header(&self, h: &[u8]) -> Option<(u32, u32)> {
        if &h[0..4] != MAGIC
            || h[4] != FORMAT_VERSION
            || h[5] != self.cfg.block_size.trailing_zeros() as u8
            || h[6] != self.cfg.prog_size.trailing_zeros() as u8
            || h[7] != 0
            || crc32(&[&h[..16]]) != le32(&h[16..20])
        {
            return None;
        }
        Some((le32(&h[8..12]), le32(&h[12..16])))
    }

    fn header_bytes(&self, store_id: u32, seq: u32) -> Vec<u8> {
        let mut h = Vec::with_capacity(self.header_len as usize);
        h.extend_from_slice(MAGIC);
        h.push(FORMAT_VERSION);
        h.push(self.cfg.block_size.trailing_zeros() as u8);
        h.push(self.cfg.prog_size.trailing_zeros() as u8);
        h.push(0);
        h.extend_from_slice(&store_id.to_le_bytes());
        h.extend_from_slice(&seq.to_le_bytes());
        let crc = crc32(&[&h]);
        h.extend_from_slice(&crc.to_le_bytes());
        h.resize(self.header_len as usize, 0xFF);
        h
    }

    /// Walks the records of a segment (depot-store.md, Recovery step 3).
    /// `stop` is the next segment's gap from: a segment before the head ends
    /// there, and anything past it is a write whose sync failed, repeated in
    /// the next segment and never relied on here.
    fn walk(&self, buf: &[u8], store_id: u32, seq: u32, stop: Option<u32>) -> Walk {
        let prog = self.cfg.prog_size as usize;
        // Records end before the mark slot, which is read on its own.
        let size = buf.len().saturating_sub(self.mark_len as usize);
        let mut w = Walk {
            cps: Vec::new(),
            ents: Vec::new(),
            end: self.header_len,
            ok: true,
        };
        let mut off = self.header_len as usize;
        let mut first = true;
        'walk: loop {
            if !first && stop == Some(off as u32) {
                return w;
            }
            if off < size
                && let Some((item, len)) = read_item(buf, off, store_id, seq)
            {
                match item {
                    Item::Packet(e) if !first => w.ents.push(e),
                    Item::Checkpoint(c) => w.cps.push(c),
                    Item::Packet(_) | Item::Mark(..) => {
                        // A segment starts with a checkpoint, and a mark
                        // belongs only in the mark slot.
                        w.ok = false;
                        return w;
                    }
                }
                first = false;
                off += round_up(len as u32, self.cfg.prog_size) as usize;
                w.end = off as u32;
                continue;
            }
            if first {
                w.ok = false;
                return w;
            }
            // Invalid at `off`: look past it for a resume checkpoint whose
            // gap names this offset; any other valid record means a durable
            // record was damaged.
            let e = off;
            let mut o = e + prog;
            while o < size {
                if let Some((item, len)) = read_item(&buf[..size], o, store_id, seq) {
                    match item {
                        Item::Checkpoint(c) if c.gap as usize == e => {
                            w.cps.push(c);
                            off = o + round_up(len as u32, self.cfg.prog_size) as usize;
                            w.end = off as u32;
                            continue 'walk;
                        }
                        _ => {
                            w.ok = false;
                            return w;
                        }
                    }
                }
                o += prog;
            }
            w.end = e as u32;
            return w;
        }
    }

    /// Reads the successor mark in a segment's mark slot, if it is valid
    /// and names the next sequence.
    fn read_mark(&mut self, block: u32, sid: u32, seq: u32) -> Result<Option<u32>, StoreError> {
        let mut buf = vec![0u8; self.mark_len as usize];
        self.read_retry(block, self.cfg.block_size - self.mark_len, &mut buf)?;
        Ok(match read_item(&buf, 0, sid, seq) {
            Some((Item::Mark(next, b), _)) if Some(next) == seq.checked_add(1) => Some(b),
            _ => None,
        })
    }

    /// Recovery. `at_start` sets the restart point from what is found; a
    /// `STUCK` retry carries running time on.
    fn reload(&mut self, at_start: bool) -> Result<Recovery, StoreError> {
        let rec = match self.load()? {
            Loaded::Intact(mut st) => {
                self.store_id = st.store_id;
                self.live = st.live;
                self.chans = st.chans;
                self.retired.clear();
                self.pending_free.clear();
                self.resumed = false;
                self.need_mark = st.need_mark;
                self.reconcile_keyed(false);
                if let Some((_, k)) = self.keyed.as_mut() {
                    st.time_ceiling = st.time_ceiling.max(k.time);
                    k.raise_time(st.time_ceiling);
                }
                self.set_time(at_start, st.time_ceiling, st.last_now_s);
                Recovery::Intact
            }
            Loaded::NewLog { slots, max_seq } => {
                let (mut ceiling, last) = self.scan_time()?;
                let mut slots = slots;
                for s in self.reconcile_keyed(true) {
                    if !slots.contains(&s) {
                        slots.push(s);
                    }
                }
                if let Some((_, k)) = self.keyed.as_mut() {
                    ceiling = ceiling.max(k.time);
                    k.raise_time(ceiling);
                }
                self.set_time(at_start, ceiling, last);
                self.create_log(max_seq)?;
                Recovery::NewLog(slots)
            }
        };
        Ok(rec)
    }

    fn set_time(&mut self, at_start: bool, found: u32, last_now_s: u32) {
        if at_start {
            self.time_ceiling = found;
            self.restart = found.saturating_add(START_SKIP_S);
            self.last_now_s = last_now_s.min(found);
        } else {
            self.time_ceiling = self.time_ceiling.max(found);
        }
    }

    /// For a new log: the highest time ceiling in any valid checkpoint on
    /// the device, or else the highest running time in any valid record.
    fn scan_time(&mut self) -> Result<(u32, u32), StoreError> {
        let mut ceiling = 0;
        let mut last = 0;
        let mut hb = [0u8; HEADER_BYTES as usize];
        for b in 0..self.cfg.block_count {
            self.read_retry(b, 0, &mut hb)?;
            let Some((sid, seq)) = self.parse_header(&hb) else {
                continue;
            };
            let buf = self.read_block(b)?;
            let w = self.walk(&buf, sid, seq, None);
            for c in &w.cps {
                ceiling = ceiling.max(c.ceiling);
                last = last.max(c.time);
            }
            for e in &w.ents {
                last = last.max(e.arrival_s);
            }
        }
        if ceiling == 0 {
            ceiling = last;
        }
        Ok((ceiling, last))
    }

    fn load(&mut self) -> Result<Loaded, StoreError> {
        let count = self.cfg.block_count;
        let mut headers: Vec<(u32, u32, u32)> = Vec::new(); // seq, block, store id
        let mut max_seq = 0;
        let mut hb = [0u8; HEADER_BYTES as usize];
        for b in 0..count {
            self.read_retry(b, 0, &mut hb)?;
            if let Some((sid, seq)) = self.parse_header(&hb) {
                headers.push((seq, b, sid));
                // A sequence at the top of the range cannot be followed; it
                // is not counted, so a new log still gets a valid sequence.
                if seq != u32::MAX {
                    max_seq = max_seq.max(seq);
                }
            }
        }
        headers.sort_unstable_by_key(|h| std::cmp::Reverse(h.0));
        let new_log = |slots, max_seq| Ok(Loaded::NewLog { slots, max_seq });
        let slots_of = |w: &Walk| -> Vec<Slot> {
            w.cps
                .last()
                .map(|c| c.chans.iter().map(|c| c.slot).collect())
                .unwrap_or_default()
        };

        // Head: the highest sequence whose first record is a valid checkpoint.
        let mut found = None;
        for &(seq, block, sid) in &headers {
            let buf = self.read_block(block)?;
            if let Some((Item::Checkpoint(_), _)) =
                read_item(&buf, self.header_len as usize, sid, seq)
            {
                found = Some((seq, block, sid, buf));
                break;
            }
        }
        let Some((head_seq, head_block, sid, head_buf)) = found else {
            return new_log(Vec::new(), max_seq);
        };
        let head_walk = self.walk(&head_buf, sid, head_seq, None);
        drop(head_buf);
        // A valid mark in the head: its successor was opened and relied on,
        // and has been lost.
        if self.read_mark(head_block, sid, head_seq)?.is_some() {
            return new_log(slots_of(&head_walk), max_seq);
        }
        if !head_walk.ok {
            return new_log(slots_of(&head_walk), max_seq);
        }
        let Some(last_cp) = head_walk.cps.last() else {
            return new_log(Vec::new(), max_seq);
        };
        let tail = last_cp.tail;
        let slots = slots_of(&head_walk);
        if tail == 0 || tail > head_seq {
            return new_log(slots, max_seq);
        }

        // Every sequence from the tail to the head, exactly once.
        let mut run: Vec<(u32, u32)> = headers
            .iter()
            .filter(|h| h.2 == sid && h.0 >= tail && h.0 <= head_seq)
            .map(|h| (h.0, h.1))
            .collect();
        run.sort_unstable();
        let want = (head_seq - tail) as usize + 1;
        if run.len() != want
            || run
                .iter()
                .enumerate()
                .any(|(i, &(seq, _))| seq != tail + i as u32)
        {
            return new_log(slots, max_seq);
        }

        let newest_cp = head_walk.cps.last().expect("checked above");
        let mut chans: Vec<Chan> = newest_cp
            .chans
            .iter()
            .map(|c| Chan {
                slot: c.slot,
                epoch: c.epoch,
                newest: c.newest,
                ceiling: 0,
                full: false,
                held: 0,
                fp: 0,
            })
            .collect();
        let mut last_now_s = newest_cp.time;
        let mut time_ceiling = 0u32;

        let mut live = VecDeque::new();
        let mut prev_end: Option<u32> = None;
        let mut head_walk = Some(head_walk);
        let head_gap = head_walk
            .as_ref()
            .and_then(|w| w.cps.first())
            .map(|c| c.gap);
        let mut next_buf: Option<Vec<u8>> = None;
        for (i, &(seq, block)) in run.iter().enumerate() {
            let w = if seq == head_seq {
                head_walk.take().expect("head walked once")
            } else {
                let buf = match next_buf.take() {
                    Some(b) => b,
                    None => self.read_block(block)?,
                };
                // The next segment's gap from, where this one ends.
                let (nseq, nblock) = run[i + 1];
                let stop = if nseq == head_seq {
                    head_gap
                } else {
                    let nb = self.read_block(nblock)?;
                    let gap = match read_item(&nb, self.header_len as usize, sid, nseq) {
                        Some((Item::Checkpoint(c), _)) => Some(c.gap),
                        _ => None,
                    };
                    next_buf = Some(nb);
                    gap
                };
                let w = self.walk(&buf, sid, seq, stop);
                if !w.ok {
                    return new_log(slots, max_seq);
                }
                w
            };
            let Some(first) = w.cps.first() else {
                return new_log(slots, max_seq);
            };
            if let Some(end) = prev_end
                && end != first.gap
            {
                return new_log(slots, max_seq);
            }
            for cp in &w.cps {
                time_ceiling = time_ceiling.max(cp.ceiling);
                last_now_s = last_now_s.max(cp.time);
                for c in &cp.chans {
                    if let Some(ch) = chans
                        .iter_mut()
                        .find(|ch| ch.slot == c.slot && ch.epoch == c.epoch)
                    {
                        ch.ceiling = ch.ceiling.max(c.ceiling);
                    }
                }
            }
            for e in &w.ents {
                last_now_s = last_now_s.max(e.arrival_s);
                if let Some(ch) = chans
                    .iter_mut()
                    .find(|ch| ch.slot == e.slot && ch.epoch == e.epoch)
                {
                    ch.newest = ch.newest.max(e.index);
                    ch.held += 1;
                    ch.fp ^= hash_word(&e.hash);
                }
            }
            prev_end = Some(w.end);
            live.push_back(Seg {
                block,
                seq,
                used: w.end,
                sealed: false,
                recs: w.ents,
            });
        }
        debug_assert_eq!(live.back().map(|s| s.block), Some(head_block));

        // Marked predecessor: if power was cut between opening the head and
        // marking the segment before it, the first write marks it.
        let need_mark = match run.len().checked_sub(2).map(|i| run[i]) {
            Some((seq, block)) => self.read_mark(block, sid, seq)?.is_none(),
            None => false,
        };

        // FULL: the channel lost records to eviction. Its held indices are
        // one run ending at the newest, so it did exactly when fewer are held
        // than were assigned.
        for ch in &mut chans {
            ch.full = ch.newest > ch.held;
        }

        Ok(Loaded::Intact(State {
            store_id: sid,
            live,
            chans,
            last_now_s,
            time_ceiling,
            need_mark,
        }))
    }

    /// Starts a new log in block 0: new store ID, sequence above any found,
    /// no channels. Its checkpoint carries the time ceiling already set.
    fn create_log(&mut self, max_seq: u32) -> Result<(), StoreError> {
        let sid = (self.ids)();
        let seq = max_seq.checked_add(1).ok_or(StoreError::Geometry)?;
        self.store_id = sid;
        self.chans.clear();
        self.live.clear();
        self.retired.clear();
        self.pending_free.clear();
        self.resumed = true;
        self.need_mark = false;
        if !self.write_segment(0, sid, seq, seq, 0) {
            self.fault = Some(Fault::Write);
            return Err(StoreError::Write);
        }
        self.live.push_back(Seg {
            block: 0,
            seq,
            used: self.header_len + self.cp_padded(),
            sealed: false,
            recs: Vec::new(),
        });
        Ok(())
    }

    // -- writing ------------------------------------------------------------

    fn cp_len(&self) -> u32 {
        (FRAME + CHECKPOINT_FIXED + CHANNEL_BYTES * self.chans.len()) as u32
    }

    fn cp_padded(&self) -> u32 {
        round_up(self.cp_len(), self.cfg.prog_size)
    }

    fn cp_body(
        &self,
        tail: u32,
        gap: u32,
        over: Option<(Slot, u32)>,
        time: Option<u32>,
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(CHECKPOINT_FIXED + CHANNEL_BYTES * self.chans.len());
        b.push(self.chans.len() as u8);
        b.extend_from_slice(&self.last_now_s.to_le_bytes());
        b.extend_from_slice(&time.unwrap_or(self.time_ceiling).to_le_bytes());
        b.extend_from_slice(&tail.to_le_bytes());
        b.extend_from_slice(&gap.to_le_bytes());
        for c in &self.chans {
            let ceiling = match over {
                Some((slot, v)) if slot == c.slot => v,
                _ => c.ceiling,
            };
            b.push(c.slot);
            b.extend_from_slice(&c.epoch.to_le_bytes());
            b.extend_from_slice(&c.newest.to_le_bytes());
            b.extend_from_slice(&ceiling.to_le_bytes());
        }
        b
    }

    /// Writes a segment header and its first checkpoint, then syncs.
    fn write_segment(&mut self, block: u32, sid: u32, seq: u32, tail: u32, gap: u32) -> bool {
        let header = self.header_bytes(sid, seq);
        let mut cp = frame(
            sid,
            seq,
            KIND_CHECKPOINT,
            &self.cp_body(tail, gap, None, None),
        );
        cp.resize(self.cp_padded() as usize, 0xFF);
        let hl = self.header_len;
        self.dev_write(block, 0, &header) && self.dev_write(block, hl, &cp) && self.dev_sync()
    }

    /// Writes one record at the head and syncs. Returns its offset.
    fn emit(&mut self, kind: u8, body: &[u8]) -> Option<u32> {
        let head = self.live.back()?;
        let (block, seq, off) = (head.block, head.seq, head.used);
        let mut rec = frame(self.store_id, seq, kind, body);
        rec.resize(
            round_up(rec.len() as u32, self.cfg.prog_size) as usize,
            0xFF,
        );
        if !self.dev_write(block, off, &rec) || !self.dev_sync() {
            return None;
        }
        self.live.back_mut()?.used += rec.len() as u32;
        Some(off)
    }

    /// Writes the successor mark into `block`'s mark slot (segment `seq`),
    /// naming `next` in `next_block`, then syncs.
    fn write_mark(&mut self, block: u32, seq: u32, next: u32, next_block: u32) -> bool {
        let mut body = [0u8; MARK_BODY];
        body[..4].copy_from_slice(&next.to_le_bytes());
        body[4..].copy_from_slice(&next_block.to_le_bytes());
        let mut rec = frame(self.store_id, seq, KIND_MARK, &body);
        rec.resize(self.mark_len as usize, 0xFF);
        let off = self.cfg.block_size - self.mark_len;
        self.dev_write(block, off, &rec) && self.dev_sync()
    }

    /// Bytes records may use in a segment, before its mark slot.
    fn room(&self) -> u32 {
        self.cfg.block_size - self.mark_len
    }

    /// At a start whose head's predecessor lacks its mark, the first write
    /// marks it; if that fails, one more segment is opened, so the new head's
    /// predecessor carries the mark instead.
    fn ensure_marked(&mut self) -> Result<(), StoreError> {
        if !self.need_mark {
            return Ok(());
        }
        let n = self.live.len();
        if n >= 2 {
            let (pb, ps) = (self.live[n - 2].block, self.live[n - 2].seq);
            let (hb, hs) = (self.live[n - 1].block, self.live[n - 1].seq);
            if !self.write_mark(pb, ps, hs, hb) {
                if !self.retired.contains(&pb) {
                    self.retired.push(pb);
                }
                if let Err(e) = self.begin_segment() {
                    if self.fault.is_none() {
                        self.fault = Some(if e == StoreError::Full {
                            Fault::Full
                        } else {
                            Fault::Write
                        });
                    }
                    return Err(e);
                }
            }
        }
        self.need_mark = false;
        Ok(())
    }

    fn free_blocks(&self) -> u32 {
        let dead = self
            .retired
            .iter()
            .filter(|b| !self.live.iter().any(|s| s.block == **b))
            .count() as u32;
        self.cfg
            .block_count
            .saturating_sub(self.live.len() as u32 + dead)
    }

    fn usable_blocks(&self) -> u32 {
        self.cfg
            .block_count
            .saturating_sub(self.retired.len() as u32)
    }

    /// The next free block in ring order after the head, skipping blocks
    /// evicted but not yet released by a durable checkpoint.
    fn pick_block(&self) -> Option<u32> {
        let from = self.live.back().map_or(0, |s| s.block);
        (1..=self.cfg.block_count)
            .map(|i| (from + i) % self.cfg.block_count)
            .find(|b| {
                !self.live.iter().any(|s| s.block == *b)
                    && !self.retired.contains(b)
                    && !self.pending_free.contains(b)
            })
    }

    /// Evicts the tail segment: every record in it stops being held and
    /// a channel that loses one becomes `FULL`.
    fn evict_tail(&mut self) {
        let Some(seg) = self.live.pop_front() else {
            return;
        };
        if !self.retired.contains(&seg.block) {
            self.pending_free.push(seg.block);
        }
        for e in &seg.recs {
            if let Some(c) = self
                .chans
                .iter_mut()
                .find(|c| c.slot == e.slot && c.epoch == e.epoch)
            {
                c.held = c.held.saturating_sub(1);
                c.fp ^= hash_word(&e.hash);
                c.full = true;
                self.dropped.push(Dropped {
                    slot: e.slot,
                    epoch: StoreEpoch(e.epoch),
                    index: e.index,
                    hash: e.hash,
                });
            }
        }
    }

    /// Opens a new head segment, evicting first so the reserve stays free,
    /// then marks the old head. A mark that fails opens one more segment, so
    /// the head's predecessor always carries a mark before anything in the
    /// head is relied on.
    fn begin_segment(&mut self) -> Result<(), StoreError> {
        for _ in 0..3 {
            let prev = self.live.back().map(|s| (s.block, s.seq));
            self.open_segment()?;
            let Some((pb, ps)) = prev else {
                return Ok(());
            };
            let Some((hb, hs)) = self.live.back().map(|s| (s.block, s.seq)) else {
                return Err(StoreError::Write);
            };
            if self.write_mark(pb, ps, hs, hb) {
                self.need_mark = false;
                return Ok(());
            }
            self.need_mark = true;
            if !self.retired.contains(&pb) {
                self.retired.push(pb);
            }
            // The new head holds nothing yet; leave it and open another.
            if let Some(h) = self.live.back_mut() {
                h.sealed = true;
            }
        }
        Err(StoreError::Write)
    }

    /// Opens a new head segment: header and first checkpoint, synced.
    fn open_segment(&mut self) -> Result<(), StoreError> {
        let block = loop {
            let pick = self.pick_block();
            if self.free_blocks().saturating_sub(1) >= self.reserve
                && let Some(b) = pick
            {
                break b;
            }
            if self.live.len() <= 1 {
                return Err(StoreError::Full);
            }
            self.evict_tail();
        };
        let (seq, gap) = match self.live.back() {
            Some(s) => (s.seq.checked_add(1).ok_or(StoreError::Full)?, s.used),
            None => (1, 0),
        };
        let tail = self.live.front().map_or(seq, |s| s.seq);
        let sid = self.store_id;
        if !self.write_segment(block, sid, seq, tail, gap) {
            // Whatever landed must not read as a segment, or its sequence
            // would repeat when the next attempt reuses it.
            let zeros = vec![0u8; self.header_len as usize];
            if !(self.dev_write(block, 0, &zeros) && self.dev_sync()) {
                self.fault = Some(Fault::Write);
            }
            self.retired.push(block);
            return Err(StoreError::Write);
        }
        self.live.push_back(Seg {
            block,
            seq,
            used: self.header_len + self.cp_padded(),
            sealed: false,
            recs: Vec::new(),
        });
        // The checkpoint just written carries the new tail.
        self.pending_free.clear();
        self.resumed = true;
        Ok(())
    }

    /// A write or sync failed at the head's end. The record may have landed
    /// in whole or part, so it is blanked: the next segment's gap names this
    /// offset as the end of the head's records. If even that fails, the store
    /// faults and recovery decides what is on the device.
    fn seal_head(&mut self) -> bool {
        let Some(h) = self.live.back_mut() else {
            return false;
        };
        h.sealed = true;
        let (b, used) = (h.block, h.used);
        if !self.retired.contains(&b) {
            self.retired.push(b);
        }
        let zeros = vec![0u8; self.cfg.prog_size as usize];
        self.dev_write(b, used, &zeros) && self.dev_sync()
    }

    /// Writes a record at the head, in a fresh segment if it does not fit.
    /// A failed write retires the head and is repeated once in a fresh
    /// segment; a second failure faults the store. Returns the offset.
    fn place(&mut self, p: Payload) -> Result<u32, StoreError> {
        self.ensure_marked()?;
        for attempt in 0..2 {
            let cp_cost = self.cp_padded();
            let (kind, need) = match &p {
                Payload::Packet(b) => (
                    KIND_PACKET,
                    round_up((FRAME + b.len()) as u32, self.cfg.prog_size),
                ),
                Payload::Checkpoint { .. } => (KIND_CHECKPOINT, cp_cost),
            };
            // After a start the first write is a resume checkpoint; the head
            // must hold it and the record that follows.
            let resume_first = !self.resumed && kind == KIND_PACKET;
            let total = if resume_first { cp_cost + need } else { need };
            let room = self.room();
            let fits = self
                .live
                .back()
                .is_some_and(|s| !s.sealed && s.used + total <= room);
            if !fits {
                match self.begin_segment() {
                    Ok(()) => {}
                    Err(StoreError::Full) => {
                        self.fault = Some(Fault::Full);
                        return Err(StoreError::Full);
                    }
                    Err(_) => {
                        if self.fault.is_some() {
                            return Err(StoreError::Write);
                        }
                        if attempt == 1 || self.usable_blocks() < self.reserve + 2 {
                            self.fault = Some(Fault::Write);
                            return Err(StoreError::Write);
                        }
                        continue;
                    }
                }
            }
            let tail = self.live.front().map_or(0, |s| s.seq);
            let mut done = true;
            if !self.resumed && kind == KIND_PACKET {
                let gap = self.live.back().map_or(0, |s| s.used);
                let body = self.cp_body(tail, gap, None, None);
                done = self.emit(KIND_CHECKPOINT, &body).is_some();
                if done {
                    self.resumed = true;
                }
            }
            let off = if !done {
                None
            } else {
                match &p {
                    Payload::Packet(b) => self.emit(KIND_PACKET, b),
                    Payload::Checkpoint { send, time } => {
                        let gap = if self.resumed {
                            0
                        } else {
                            self.live.back().map_or(0, |s| s.used)
                        };
                        let body = self.cp_body(tail, gap, *send, *time);
                        let off = self.emit(KIND_CHECKPOINT, &body);
                        if off.is_some() {
                            self.resumed = true;
                        }
                        off
                    }
                }
            };
            if let Some(off) = off {
                return Ok(off);
            }
            if !self.seal_head() {
                self.fault = Some(Fault::Write);
                return Err(StoreError::Write);
            }
            if attempt == 1 || self.usable_blocks() < self.reserve + 2 {
                self.fault = Some(Fault::Write);
                return Err(StoreError::Write);
            }
        }
        self.fault = Some(Fault::Write);
        Err(StoreError::Write)
    }

    // -- helpers ------------------------------------------------------------

    fn check_ready(&self) -> Result<(), StoreError> {
        if self.fault.is_some() {
            Err(StoreError::Stuck)
        } else {
            Ok(())
        }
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

    fn live_ents(&self, slot: Slot) -> impl Iterator<Item = (&Seg, &Ent)> + '_ {
        let epoch = self.chan(slot).map(|c| c.epoch);
        self.live
            .iter()
            .flat_map(|s| s.recs.iter().map(move |e| (s, e)))
            .filter(move |(_, e)| e.slot == slot && Some(e.epoch) == epoch)
    }

    /// An epoch the keyed record says the channel used before.
    fn remembered(&self, slot: Slot, epoch: StoreEpoch) -> bool {
        self.keyed
            .as_ref()
            .is_some_and(|k| k.1.remembers(slot, epoch.0))
    }

    fn carried(&self, slot: Slot, epoch: StoreEpoch) -> bool {
        self.live
            .iter()
            .flat_map(|s| s.recs.iter())
            .any(|e| e.slot == slot && e.epoch == epoch.0)
    }

    /// Writes a checkpoint for a provisioning change; undoes `undo` if the
    /// write fails.
    fn checkpoint_or_undo(&mut self, undo: impl FnOnce(&mut Self)) -> Result<(), StoreError> {
        match self.place(Payload::Checkpoint {
            send: None,
            time: None,
        }) {
            Ok(_) => Ok(()),
            Err(e) => {
                undo(self);
                Err(e)
            }
        }
    }

    /// Reads and checks a packet record; on a damaged record, `Ok(None)`.
    fn read_record(
        &mut self,
        block: u32,
        seq: u32,
        e: &Ent,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let mut buf = vec![0u8; e.len as usize];
        for _ in 0..2 {
            self.read_retry(block, e.off, &mut buf)?;
            if let Some((Item::Packet(_), _)) = read_item(&buf, 0, self.store_id, seq) {
                return Ok(Some(buf));
            }
        }
        Ok(None)
    }
}

impl<D: Device> Store for FileStore<D> {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.check_ready()?;
        if self.chan(slot).is_some() || self.chans.len() >= MAX_CHANNELS {
            return Err(StoreError::ChannelLimit);
        }
        if self.carried(slot, epoch) || self.remembered(slot, epoch) {
            return Err(StoreError::EpochInUse);
        }
        self.commit_keyed(|k| k.set_epoch(slot, epoch.0))?;
        self.chans.push(Chan {
            slot,
            epoch: epoch.0,
            newest: 0,
            ceiling: 0,
            full: false,
            held: 0,
            fp: 0,
        });
        self.checkpoint_or_undo(|s| {
            s.chans.pop();
        })
    }

    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.check_ready()?;
        let at = self
            .chans
            .iter()
            .position(|c| c.slot == slot)
            .ok_or(StoreError::UnknownChannel)?;
        let before = self.keyed.as_ref().map(|k| k.1.clone());
        if let Err(e) = self.commit_keyed(|k| k.remove(slot)) {
            // The channel stays live: keep its entry and earlier epochs, even
            // if the file already lost them.
            if let (Some(b), Some(k)) = (before, self.keyed.as_mut()) {
                k.1 = b;
            }
            return Err(e);
        }
        let removed = self.chans.remove(at);
        self.checkpoint_or_undo(|s| {
            s.chans.insert(at, removed);
            // Put the record back as it was; a failure here is harmless, as
            // recovery rebuilds an entry for any channel the log lists.
            if let Some(b) = before {
                let _ = s.commit_keyed(|k| *k = b);
            }
        })
    }

    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.check_ready()?;
        let carried = self.carried(slot, epoch);
        let at = self
            .chans
            .iter()
            .position(|c| c.slot == slot)
            .ok_or(StoreError::UnknownChannel)?;
        if self.chans[at].epoch == epoch.0 || carried || self.remembered(slot, epoch) {
            return Err(StoreError::EpochInUse);
        }
        self.commit_keyed(|k| k.set_epoch(slot, epoch.0))?;
        let old = std::mem::replace(
            &mut self.chans[at],
            Chan {
                slot,
                epoch: epoch.0,
                newest: 0,
                ceiling: 0,
                full: false,
                held: 0,
                fp: 0,
            },
        );
        self.checkpoint_or_undo(|s| s.chans[at] = old)
    }

    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        self.chan(slot).map(|c| StoreEpoch(c.epoch))
    }

    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        self.check_ready()?;
        self.chan_mut(slot)?;
        // The index holds full hashes, so no read is needed.
        Ok(self.live_ents(slot).any(|(_, e)| e.hash == *hash))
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
        if self.live_ents(slot).any(|(_, e)| e.hash == hash) {
            return Err(StoreError::Duplicate);
        }
        let index = self
            .chan(slot)
            .and_then(|c| c.newest.checked_add(1))
            .ok_or(StoreError::IndexExhausted)?;
        // No running time above the durable ceiling is used: the start's
        // raise, or a raise once `now` reaches the ceiling, comes first.
        let now_s = u32::try_from(now / 1000).unwrap_or(u32::MAX);
        if self.time_ceiling < self.restart || now_s >= self.time_ceiling {
            self.raise_ceilings(true, None)?;
        }
        let now_s = now_s.min(self.time_ceiling);
        self.last_now_s = self.last_now_s.max(now_s);
        let mut body = Vec::with_capacity(PACKET_FIXED + path.bytes().len() + payload.len());
        body.push(slot);
        body.extend_from_slice(&epoch.to_le_bytes());
        body.extend_from_slice(&index.to_le_bytes());
        body.extend_from_slice(&now_s.to_le_bytes());
        body.extend_from_slice(&hash.0);
        body.push(path.path_len_byte());
        body.extend_from_slice(path.bytes());
        body.extend_from_slice(payload);
        if FRAME + body.len() > MAX_APPEND as usize {
            return Err(StoreError::TooLong);
        }
        let off = self.place(Payload::Packet(&body))?;
        if let Some(head) = self.live.back_mut() {
            head.recs.push(Ent {
                slot,
                epoch,
                index,
                arrival_s: now_s,
                hash,
                off,
                len: (FRAME + body.len()) as u32,
            });
        }
        let c = self.chan_mut(slot)?;
        c.newest = index;
        c.held += 1;
        c.fp ^= hash_word(&hash);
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
        let found = self
            .live_ents(slot)
            .find(|(_, e)| e.hash.prefix() == *prefix)
            .map(|(s, e)| (s.block, s.seq, *e));
        let Some((block, seq, e)) = found else {
            return Ok(None);
        };
        let rec = match self.read_record(block, seq, &e) {
            Ok(r) => r,
            Err(err) => {
                self.fault = Some(Fault::Read);
                return Err(err);
            }
        };
        let Some(rec) = rec else {
            // Damaged after a retried read. In the tail segment the record
            // is about to be evicted anyway.
            if self.live.len() > 1 && self.live.front().is_some_and(|s| s.seq == seq) {
                self.evict_tail();
                return Ok(None);
            }
            self.fault = Some(Fault::Corrupt);
            return Err(StoreError::Corrupt);
        };
        let body = &rec[3..rec.len() - 4];
        let path_len = body[19];
        let p = (path_len & 63) as usize * ((path_len >> 6) as usize + 1);
        let payload = &body[PACKET_FIXED + p..];
        let Some(out) = buf.get_mut(..payload.len()) else {
            return Err(StoreError::TooLong);
        };
        out.copy_from_slice(payload);
        Ok(Some(payload.len()))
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
        let mut it = self.live_ents(slot).filter(|(_, e)| e.index > since);
        let out: Vec<(u32, Prefix)> = it
            .by_ref()
            .take(max)
            .map(|(_, e)| (e.index, e.hash.prefix()))
            .collect();
        let more = it.next().is_some();
        Ok((out, more))
    }

    fn newest_index(&self, slot: Slot) -> u32 {
        self.chan(slot).map_or(0, |c| c.newest)
    }

    fn held(&self, slot: Slot) -> u32 {
        self.chan(slot).map_or(0, |c| c.held)
    }

    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        self.live_ents(slot)
            .next()
            .map(|(_, e)| e.arrival_s as Millis * 1000)
    }

    fn fingerprint(&self, slot: Slot) -> u32 {
        self.chan(slot).map_or(0, |c| c.fp)
    }

    fn is_full(&self, slot: Slot) -> bool {
        self.chan(slot).is_some_and(|c| c.full)
    }

    fn usage_permille(&self) -> u16 {
        let dead = self
            .retired
            .iter()
            .filter(|b| !self.live.iter().any(|s| s.block == **b))
            .count() as u64;
        let used = self.live.len() as u64 + dead;
        (used * 1000 / self.cfg.block_count as u64).min(1000) as u16
    }

    fn drain_evictions(&mut self) -> Vec<Dropped> {
        std::mem::take(&mut self.dropped)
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
            Some(slot) => Some((
                slot,
                self.chan_mut(slot)?
                    .ceiling
                    .checked_add(SEND_RESERVE)
                    .ok_or(StoreError::CounterExhausted)?,
            )),
            None => None,
        };
        let time = time || self.time_ceiling < self.restart;
        let new_time = if time {
            Some(
                self.time_ceiling
                    .max(self.restart)
                    .checked_add(TIME_RESERVE_S)
                    .ok_or(StoreError::CounterExhausted)?,
            )
        } else {
            None
        };
        if new_time.is_none() && send.is_none() {
            return Ok(Raised {
                time: self.time_ceiling,
                send: None,
            });
        }
        // The keyed record first, so a card that loses the checkpoints
        // cannot lose the ceilings.
        let epoch = match slot {
            Some(s) => Some(self.chan_mut(s)?.epoch),
            None => None,
        };
        self.commit_keyed(|k| {
            if let Some(t) = new_time {
                k.raise_time(t);
            }
            if let (Some((s, v)), Some(e)) = (send, epoch) {
                k.raise_send(s, e, v);
            }
        })?;
        // Two checkpoints carrying the new ceilings, one after the other;
        // they are used only once both are durable.
        let p = || Payload::Checkpoint {
            send,
            time: new_time,
        };
        self.place(p())?;
        self.place(p())?;
        if let Some(t) = new_time {
            self.time_ceiling = t;
        }
        if let Some((slot, v)) = send {
            self.chan_mut(slot)?.ceiling = v;
        }
        Ok(Raised {
            time: self.time_ceiling,
            send: send.map(|s| s.1),
        })
    }

    fn fault(&self) -> Option<Fault> {
        self.fault
    }

    fn recover(&mut self) -> Result<Recovery, StoreError> {
        if self.fault.is_none() {
            return Ok(Recovery::Intact);
        }
        let rec = self.reload(false).inspect_err(|e| {
            self.fault = Some(match e {
                StoreError::Read => Fault::Read,
                _ => Fault::Write,
            });
        })?;
        self.fault = None;
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[b"1234", b"56789"]), 0xCBF4_3926);
    }

    #[test]
    fn geometry_is_validated() {
        let ok = Config {
            block_size: 4096,
            block_count: 8,
            prog_size: 64,
        };
        assert!(ok.validate().is_ok());
        assert!(
            Config {
                block_size: 3000,
                ..ok
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                block_size: 2048,
                ..ok
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                prog_size: 4096,
                ..ok
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                prog_size: 48,
                ..ok
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                block_count: 4,
                ..ok
            }
            .validate()
            .is_err()
        );
    }
}

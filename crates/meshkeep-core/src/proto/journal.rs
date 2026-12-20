//! The event journal (meshkeep-spec `docs/companion-protocol.md`, "Journal
//! format").
//!
//! Sans-IO over a two-file [`JournalStore`]. Each file holds up to half the
//! journal size and starts with a 16-byte header: magic `MKJ`, version 1,
//! journal ID, first sequence in the file, and a CRC-32 of the first 12
//! bytes. Records follow: length (2), sequence (4), event bytes, and a CRC-32
//! over the journal ID and the record up to its CRC. Appends are one store
//! write, durable on return; rotation resets the older file, writes its
//! header and appends the record there. Opening validates both headers and
//! every record, or starts a new journal with a new random ID and sequences
//! from 0.

#![allow(clippy::result_unit_err)]

use alloc::vec;
use alloc::vec::Vec;

use rand_core::RngCore;

use crate::depot::blockstore::{crc_update, crc32};

/// Header magic.
pub const MAGIC: [u8; 3] = *b"MKJ";
/// Header format version.
pub const VERSION: u8 = 1;
/// Bytes in a file header: magic (3), version (1), journal ID (4), first
/// sequence (4), CRC-32 (4).
pub const HEADER_LEN: u32 = 16;
/// Record bytes besides the event: length (2), sequence (4), CRC-32 (4).
pub const RECORD_OVERHEAD: u32 = 10;
/// Largest event the journal holds, `MK_RECORD_MAX`.
pub const MAX_EVENT: usize = super::MAX_TRANSFER as usize;
/// Largest record: a maximum-size event with its framing.
pub const MAX_RECORD: u32 = MAX_EVENT as u32 + RECORD_OVERHEAD;
/// Smallest journal size: two files, each able to hold its header and one
/// largest record.
pub const MIN_SIZE: u32 = 2 * (HEADER_LEN + MAX_RECORD);

/// The two files the journal runs over. File numbers are 0 and 1.
#[allow(clippy::len_without_is_empty)]
pub trait JournalStore {
    /// Bytes in `file`, or 0 if the file does not exist.
    fn len(&mut self, file: u8) -> Result<u32, ()>;
    /// Fills `buf` with bytes at `off` in `file`. Fails on an I/O error or a
    /// short read.
    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()>;
    /// Appends `bytes` to `file`, durable before returning `Ok`. On `Err`
    /// the file should be left unchanged; the journal checks file lengths
    /// before a retry and repairs or rotates a file whose length moved, so
    /// a platform that cannot roll back a failed write must still make the
    /// failure visible rather than corrupt the journal silently.
    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()>;
    /// Removes `file`, durable before returning `Ok`. On `Err` the file is
    /// left unchanged.
    fn reset(&mut self, file: u8) -> Result<(), ()>;
}

#[derive(Clone, Copy, Debug, Default)]
struct FileMeta {
    /// Durable bytes in the file, header included.
    len: u32,
    /// Header's first sequence in the file.
    first: u32,
    /// Records currently in the file.
    count: u32,
}

#[derive(Clone, Copy, Debug)]
struct Hint {
    /// Sequence the hinted position holds, if the file has not ended.
    seq: u32,
    file: u8,
    /// Offset just past the last record read.
    off: u32,
}

/// The event journal. See the module documentation and
/// `docs/companion-protocol.md`, "Journal format".
#[derive(Clone, Debug)]
pub struct Journal {
    id: u32,
    file_cap: u32,
    /// File receiving the next record. The other is the older file.
    cur: u8,
    files: [FileMeta; 2],
    next_seq: u32,
    hint: Option<Hint>,
    fault: bool,
    /// The last store write failed: check the files' lengths before the
    /// next append in case a failed write left some bytes behind.
    check_files: bool,
    /// A file was reset and its header write has not succeeded yet. The file
    /// stays bad until the header lands, even if its length is 0.
    unheaded: [bool; 2],
}

pub(super) fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub(super) fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(super) fn header_bytes(id: u32, first: u32) -> [u8; HEADER_LEN as usize] {
    let mut h = [0u8; HEADER_LEN as usize];
    h[..3].copy_from_slice(&MAGIC);
    h[3] = VERSION;
    h[4..8].copy_from_slice(&id.to_le_bytes());
    h[8..12].copy_from_slice(&first.to_le_bytes());
    let c = crc32(&h[..12]);
    h[12..16].copy_from_slice(&c.to_le_bytes());
    h
}

pub(super) fn parse_header(h: &[u8; HEADER_LEN as usize]) -> Option<(u32, u32)> {
    if h[..3] != MAGIC || h[3] != VERSION || crc32(&h[..12]) != le32(h, 12) {
        return None;
    }
    Some((le32(h, 4), le32(h, 8)))
}

pub(super) fn encode_record(id: u32, seq: u32, event: &[u8]) -> Vec<u8> {
    let total = event.len() + RECORD_OVERHEAD as usize;
    let mut rec = Vec::with_capacity(total);
    rec.extend_from_slice(&(total as u16).to_le_bytes());
    rec.extend_from_slice(&seq.to_le_bytes());
    rec.extend_from_slice(event);
    let mut c = crc_update(0, &id.to_le_bytes());
    c = crc_update(c, &rec);
    rec.extend_from_slice(&c.to_le_bytes());
    rec
}

/// CRC-32 of a record's bytes before its CRC (bytes 0 to L - 4), bound to
/// the journal ID.
fn record_crc_prefix(id: u32, rec_prefix: &[u8]) -> u32 {
    let mut c = crc_update(0, &id.to_le_bytes());
    c = crc_update(c, rec_prefix);
    c
}

fn in_file(meta: &FileMeta, seq: u32) -> bool {
    meta.count > 0 && seq.wrapping_sub(meta.first) < meta.count
}

impl Journal {
    /// Opens the journal on `store`. A valid pair of files is recovered as
    /// it is; anything else (missing or mismatched headers, bad record CRC,
    /// a torn tail, nonconsecutive sequences) starts a new journal with a
    /// new ID drawn from `rng` and sequences from 0. A `size_bytes` smaller
    /// than [`MIN_SIZE`] is refused.
    pub fn open<S: JournalStore + ?Sized>(
        store: &mut S,
        size_bytes: u32,
        rng: &mut impl RngCore,
    ) -> Result<Self, ()> {
        if size_bytes < MIN_SIZE {
            return Err(());
        }
        let file_cap = size_bytes / 2;
        let (recovered, old_ids) = Self::recover(store, file_cap)?;
        if let Some(j) = recovered {
            return Ok(j);
        }
        let mut id = rng.next_u32();
        while id == 0 || old_ids.contains(&Some(id)) {
            id = rng.next_u32();
        }
        Self::create(store, file_cap, id)
    }

    /// Resets both files and writes new headers for journal `id`.
    fn create<S: JournalStore + ?Sized>(store: &mut S, file_cap: u32, id: u32) -> Result<Self, ()> {
        let hdr = header_bytes(id, 0);
        for file in 0..2u8 {
            store.reset(file)?;
        }
        store.append(0, &hdr)?;
        store.append(1, &hdr)?;
        Ok(Self {
            id,
            file_cap,
            cur: 0,
            files: [
                FileMeta {
                    len: HEADER_LEN,
                    first: 0,
                    count: 0,
                },
                FileMeta {
                    len: HEADER_LEN,
                    first: 0,
                    count: 0,
                },
            ],
            next_seq: 0,
            hint: None,
            fault: false,
            check_files: false,
            unheaded: [false, false],
        })
    }

    /// Starts a new journal with `id`: both files are reset, sequences
    /// restart at 0. `id` must be non-zero and differ from the current ID.
    /// On failure the journal is unusable until a later restart succeeds.
    pub fn restart<S: JournalStore + ?Sized>(&mut self, store: &mut S, id: u32) -> Result<(), ()> {
        match Self::create(store, self.file_cap, id) {
            Ok(j) => {
                *self = j;
                Ok(())
            }
            Err(()) => {
                self.fault = true;
                Err(())
            }
        }
    }

    fn recover<S: JournalStore + ?Sized>(
        store: &mut S,
        file_cap: u32,
    ) -> Result<(Option<Self>, [Option<u32>; 2]), ()> {
        let mut old_ids = [None; 2];
        let len0 = store.len(0)?;
        let len1 = store.len(1)?;
        if len0 > file_cap || len1 > file_cap {
            return Ok((None, old_ids));
        }
        let parsed0 = if len0 >= HEADER_LEN {
            let mut h0 = [0u8; HEADER_LEN as usize];
            store.read(0, 0, &mut h0)?;
            parse_header(&h0)
        } else {
            None
        };
        let parsed1 = if len1 >= HEADER_LEN {
            let mut h1 = [0u8; HEADER_LEN as usize];
            store.read(1, 0, &mut h1)?;
            parse_header(&h1)
        } else {
            None
        };
        old_ids[0] = parsed0.map(|p| p.0);
        old_ids[1] = parsed1.map(|p| p.0);
        let (Some((id0, first0)), Some((id1, first1))) = (parsed0, parsed1) else {
            return Ok((None, old_ids));
        };
        if id0 != id1 {
            return Ok((None, old_ids));
        }
        let id = id0;
        let Some(f0) = Self::scan_file(store, 0, len0, id, first0)? else {
            return Ok((None, old_ids));
        };
        let Some(f1) = Self::scan_file(store, 1, len1, id, first1)? else {
            return Ok((None, old_ids));
        };
        let files = [f0, f1];
        // Order the files: the older file's last sequence precedes the
        // newer file's first. An empty file can be the older one (new
        // journal, nothing rotated yet) or the newer one (its header was
        // written before the first record landed).
        let (cur, next_seq) = match (files[0].count > 0, files[1].count > 0) {
            (true, true) => {
                if files[0].first.wrapping_add(files[0].count) == files[1].first {
                    (1u8, files[1].first.wrapping_add(files[1].count))
                } else if files[1].first.wrapping_add(files[1].count) == files[0].first {
                    (0u8, files[0].first.wrapping_add(files[0].count))
                } else {
                    return Ok((None, old_ids));
                }
            }
            (true, false) => {
                if files[1].first == files[0].first.wrapping_add(files[0].count) {
                    // File 1's header was written, its first record not yet.
                    (1u8, files[1].first)
                } else if files[1].first == files[0].first {
                    (0u8, files[0].first.wrapping_add(files[0].count))
                } else {
                    return Ok((None, old_ids));
                }
            }
            (false, true) => {
                if files[0].first == files[1].first.wrapping_add(files[1].count) {
                    (0u8, files[0].first)
                } else if files[0].first == files[1].first {
                    (1u8, files[1].first.wrapping_add(files[1].count))
                } else {
                    return Ok((None, old_ids));
                }
            }
            (false, false) => {
                if files[0].first != files[1].first {
                    return Ok((None, old_ids));
                }
                (0u8, files[0].first)
            }
        };
        Ok((
            Some(Self {
                id,
                file_cap,
                cur,
                files,
                next_seq,
                hint: None,
                fault: false,
                check_files: false,
                unheaded: [false, false],
            }),
            old_ids,
        ))
    }

    fn scan_file<S: JournalStore + ?Sized>(
        store: &mut S,
        file: u8,
        len: u32,
        id: u32,
        first: u32,
    ) -> Result<Option<FileMeta>, ()> {
        let mut off = HEADER_LEN;
        let mut count: u32 = 0;
        let mut expect = first;
        let mut chunk = [0u8; 64];
        while off < len {
            if len.saturating_sub(off) < 6 {
                return Ok(None);
            }
            let mut hdr = [0u8; 6];
            store.read(file, off, &mut hdr)?;
            let l = u32::from(le16(&hdr, 0));
            if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l) || l > len - off {
                return Ok(None);
            }
            if le32(&hdr, 2) != expect {
                return Ok(None);
            }
            let mut c = crc_update(0, &id.to_le_bytes());
            c = crc_update(c, &hdr);
            let mut at = off + 6;
            let mut left = l - RECORD_OVERHEAD;
            while left > 0 {
                let n = core::cmp::min(left, chunk.len() as u32) as usize;
                store.read(file, at, &mut chunk[..n])?;
                c = crc_update(c, &chunk[..n]);
                at += n as u32;
                left -= n as u32;
            }
            let mut crc_b = [0u8; 4];
            store.read(file, at, &mut crc_b)?;
            if c != le32(&crc_b, 0) {
                return Ok(None);
            }
            off += l;
            count += 1;
            expect = expect.wrapping_add(1);
        }
        Ok(Some(FileMeta { len, first, count }))
    }

    /// Journal ID; changes whenever a new journal is created.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Oldest sequence the journal still holds.
    pub fn first(&self) -> u32 {
        let older = usize::from(self.cur ^ 1);
        let cur = usize::from(self.cur);
        if self.files[older].count > 0 {
            self.files[older].first
        } else if self.files[cur].count > 0 {
            self.files[cur].first
        } else {
            self.next_seq
        }
    }

    /// Next sequence an append will use.
    pub fn next(&self) -> u32 {
        self.next_seq
    }

    /// True after a store operation failed, until an append succeeds again.
    pub fn fault(&self) -> bool {
        self.fault
    }

    /// Appends `event`, returning its sequence. On a store failure the
    /// journal keeps the same next sequence (and remains usable by retrying
    /// the call) and [`Self::fault`] is set until a later append succeeds.
    /// If a failed write moved a file's length, the next append repairs or
    /// rotates the file before writing.
    pub fn append<S: JournalStore + ?Sized>(
        &mut self,
        store: &mut S,
        event: &[u8],
    ) -> Result<u32, ()> {
        if event.len() > MAX_EVENT {
            return Err(());
        }
        if self.check_files && self.check_and_repair(store).is_err() {
            self.fault = true;
            return Err(());
        }
        let seq = self.next_seq;
        let rec = encode_record(self.id, seq, event);
        let rec_len = rec.len() as u32;
        let cur = usize::from(self.cur);
        if self.files[cur].len + rec_len > self.file_cap {
            if HEADER_LEN + rec_len > self.file_cap {
                return Err(());
            }
            let other = cur ^ 1;
            if store.reset(other as u8).is_err() {
                self.fault = true;
                self.check_files = true;
                return Err(());
            }
            self.files[other].len = 0;
            self.files[other].count = 0;
            self.unheaded[other] = true;
            if self.hint.is_some_and(|h| usize::from(h.file) == other) {
                self.hint = None;
            }
            let hdr = header_bytes(self.id, seq);
            if store.append(other as u8, &hdr).is_err() {
                self.fault = true;
                self.check_files = true;
                return Err(());
            }
            self.files[other].len = HEADER_LEN;
            self.files[other].first = seq;
            self.files[other].count = 0;
            self.unheaded[other] = false;
            self.cur = other as u8;
        }
        let cur = usize::from(self.cur);
        if store.append(self.cur, &rec).is_err() {
            self.fault = true;
            self.check_files = true;
            return Err(());
        }
        if self.files[cur].count == 0 {
            self.files[cur].first = seq;
        }
        self.files[cur].len += rec_len;
        self.files[cur].count += 1;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.fault = false;
        self.check_files = false;
        Ok(seq)
    }

    /// Checks the files against their in-memory lengths after a failed
    /// write. A store that left part of a header or record behind is made
    /// whole again before the caller's retry: an empty current file is
    /// reset and re-headered; a current file with records is copied to the
    /// older file (dropping the older file's records as a rotation does),
    /// then reset and re-headered; a damaged older file is re-headered.
    fn check_and_repair<S: JournalStore + ?Sized>(&mut self, store: &mut S) -> Result<(), ()> {
        let cur = usize::from(self.cur);
        let other = cur ^ 1;
        let cur_actual = store.len(cur as u8)?;
        let other_actual = store.len(other as u8)?;
        let cur_bad = self.unheaded[cur] || cur_actual != self.files[cur].len;
        let other_bad = self.unheaded[other] || other_actual != self.files[other].len;
        if !cur_bad && !other_bad {
            self.check_files = false;
            return Ok(());
        }
        self.hint = None;
        if cur_bad && self.files[cur].count > 0 {
            let old_first = self.files[cur].first;
            let old_len = self.files[cur].len;
            store.reset(other as u8)?;
            self.files[other].len = 0;
            self.files[other].first = old_first;
            self.files[other].count = 0;
            self.unheaded[other] = true;
            let hdr = header_bytes(self.id, old_first);
            store.append(other as u8, &hdr)?;
            self.files[other].len = HEADER_LEN;
            self.unheaded[other] = false;
            let mut off = HEADER_LEN;
            while off < old_len {
                if old_len - off < 6 {
                    return Err(());
                }
                let mut hdr6 = [0u8; 6];
                store.read(cur as u8, off, &mut hdr6)?;
                let l = u32::from(le16(&hdr6, 0));
                if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l) || l > old_len - off {
                    return Err(());
                }
                let mut rec = vec![0u8; l as usize];
                store.read(cur as u8, off, &mut rec)?;
                store.append(other as u8, &rec)?;
                self.files[other].len += l;
                self.files[other].count += 1;
                off += l;
            }
            store.reset(cur as u8)?;
            self.files[cur].len = 0;
            self.files[cur].first = self.next_seq;
            self.files[cur].count = 0;
            self.unheaded[cur] = true;
            let hdr = header_bytes(self.id, self.next_seq);
            store.append(cur as u8, &hdr)?;
            self.files[cur].len = HEADER_LEN;
            self.unheaded[cur] = false;
            self.check_files = false;
            return Ok(());
        }
        if cur_bad {
            store.reset(cur as u8)?;
            self.files[cur].len = 0;
            self.files[cur].first = self.next_seq;
            self.files[cur].count = 0;
            self.unheaded[cur] = true;
            let hdr = header_bytes(self.id, self.next_seq);
            store.append(cur as u8, &hdr)?;
            self.files[cur].len = HEADER_LEN;
            self.unheaded[cur] = false;
        }
        if other_bad {
            store.reset(other as u8)?;
            self.files[other].len = 0;
            self.files[other].count = 0;
            self.unheaded[other] = true;
            let first = if self.files[cur].count > 0 {
                self.files[cur].first
            } else {
                self.next_seq
            };
            self.files[other].first = first;
            let hdr = header_bytes(self.id, first);
            store.append(other as u8, &hdr)?;
            self.files[other].len = HEADER_LEN;
            self.unheaded[other] = false;
        }
        self.check_files = false;
        Ok(())
    }

    /// Reads the event at `sequence` into `out`, returning its length.
    /// `Ok(None)` when the journal does not hold that sequence. The position
    /// hint makes reading forwards take one record read per event.
    pub fn read<S: JournalStore + ?Sized>(
        &mut self,
        store: &mut S,
        sequence: u32,
        out: &mut [u8],
    ) -> Result<Option<usize>, ()> {
        let held = self.next_seq.wrapping_sub(self.first());
        if sequence.wrapping_sub(self.first()) >= held {
            return Ok(None);
        }
        let (file, off) = self.locate(store, sequence)?;
        self.read_at(store, file, off, sequence, out)
    }

    fn locate<S: JournalStore + ?Sized>(
        &mut self,
        store: &mut S,
        sequence: u32,
    ) -> Result<(u8, u32), ()> {
        if let Some(h) = self.hint
            && h.seq == sequence
        {
            let hf = usize::from(h.file);
            if hf < 2 && h.off < self.files[hf].len {
                return Ok((h.file, h.off));
            }
            let older = usize::from(self.cur ^ 1);
            let cur = usize::from(self.cur);
            if hf == older && self.files[cur].count > 0 && sequence == self.files[cur].first {
                return Ok((self.cur, HEADER_LEN));
            }
        }
        let older = usize::from(self.cur ^ 1);
        let cur = usize::from(self.cur);
        let file = if in_file(&self.files[older], sequence) {
            older
        } else if in_file(&self.files[cur], sequence) {
            cur
        } else {
            self.fault = true;
            return Err(());
        };
        let meta = self.files[file];
        let skip = sequence.wrapping_sub(meta.first);
        let mut off = HEADER_LEN;
        let mut expect = meta.first;
        let mut left = skip;
        while left > 0 {
            if meta.len.saturating_sub(off) < 6 {
                self.fault = true;
                return Err(());
            }
            let mut hdr = [0u8; 6];
            if store.read(file as u8, off, &mut hdr).is_err() {
                self.fault = true;
                return Err(());
            }
            let l = u32::from(le16(&hdr, 0));
            if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l)
                || l > meta.len.saturating_sub(off)
                || le32(&hdr, 2) != expect
            {
                self.fault = true;
                return Err(());
            }
            off += l;
            expect = expect.wrapping_add(1);
            left -= 1;
        }
        Ok((file as u8, off))
    }

    fn read_at<S: JournalStore + ?Sized>(
        &mut self,
        store: &mut S,
        file: u8,
        off: u32,
        sequence: u32,
        out: &mut [u8],
    ) -> Result<Option<usize>, ()> {
        let fi = usize::from(file);
        let len = self.files[fi].len;
        if len.saturating_sub(off) < 6 {
            self.fault = true;
            return Err(());
        }
        let mut hdr = [0u8; 6];
        if store.read(file, off, &mut hdr).is_err() {
            self.fault = true;
            return Err(());
        }
        let l = u32::from(le16(&hdr, 0));
        if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l)
            || l > len - off
            || le32(&hdr, 2) != sequence
        {
            self.fault = true;
            return Err(());
        }
        let ev_len = (l - RECORD_OVERHEAD) as usize;
        if out.len() < ev_len {
            return Err(());
        }
        let event_off = off + 6;
        if ev_len > 0 && store.read(file, event_off, &mut out[..ev_len]).is_err() {
            self.fault = true;
            return Err(());
        }
        let mut crc_b = [0u8; 4];
        if store
            .read(file, event_off + ev_len as u32, &mut crc_b)
            .is_err()
        {
            self.fault = true;
            return Err(());
        }
        let mut c = record_crc_prefix(self.id, &hdr);
        c = crc_update(c, &out[..ev_len]);
        if c != le32(&crc_b, 0) {
            self.fault = true;
            return Err(());
        }
        self.hint = Some(Hint {
            seq: sequence.wrapping_add(1),
            file,
            off: off + l,
        });
        Ok(Some(ev_len))
    }
}

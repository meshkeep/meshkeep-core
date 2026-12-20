//! The event journal on raw NOR flash (meshkeep-spec `docs/companion-protocol.md`,
//! "Journal on NOR flash").
//!
//! The region is a ring of erase blocks, one journal segment per block. A
//! segment starts with the file header of [`super::journal`] (magic `MKJ`,
//! version, journal ID, first sequence in the segment, CRC-32), padded to the
//! program unit, then records in the same format, each padded to the program
//! unit. Nothing is ever programmed over non-blank flash: a block is erased
//! before its header is written, and records go one after another into blank
//! flash.
//!
//! The durable end of the journal is found by scanning: segments with a valid
//! header are ordered by first sequence and must chain (each starts where the
//! one before it ends); records are walked and CRC-checked. A cut leaves at
//! most one damaged record, at the end of the newest segment. Such a segment
//! is sealed: it keeps its valid records, takes no more, and the next append
//! opens a new segment. A block that was being erased or headed when power
//! went is not in the chain; an older segment whose erase was cut leaves a
//! break in the chain, and it and everything before it are dropped (the ring
//! was evicting them). Damage anywhere else, beyond what one torn record can
//! leave, starts a new journal with a new ID.
//!
//! Ordering of writes: an append is one program and a sync. A new segment is
//! an erase (if the block is not blank), a header program and sync, then the
//! append. An evicted segment leaves the in-memory chain before its erase
//! begins. A new journal erases oldest segment first and writes its header
//! last, so a cut part way never leaves newer events without the older ones
//! still being the end of a consistent journal.
//!
//! Memory: one 16-byte entry per erase block in the region, plus one
//! allocation per record written.

#![allow(clippy::result_unit_err)]

use alloc::vec;
use alloc::vec::Vec;

use rand_core::RngCore;

use super::journal::{
    HEADER_LEN, MAX_EVENT, MAX_RECORD, RECORD_OVERHEAD, encode_record, header_bytes, le16, le32,
    parse_header,
};
use crate::depot::blockstore::{Storage, crc_update};

/// A flag kept outside the journal region (on the ESP32 an NVS key), set
/// durably before a journal reset starts and cleared after it has finished.
/// Both calls are durable on return and atomic: a cut leaves the flag as it
/// was or as written.
pub trait ResetMarker {
    /// Whether a reset was started and not finished.
    fn pending(&mut self) -> Result<bool, ()>;
    /// Sets or clears the flag.
    fn set(&mut self, on: bool) -> Result<(), ()>;
    /// Called when a marker call failed and the core went on without it, so
    /// the platform can log it. Does nothing by default.
    fn note(&mut self, _what: ResetNote) {}
}

/// What went wrong with the marker, and was worked around.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetNote {
    /// The flag could not be read; taken as pending.
    ReadFailed,
    /// The flag could not be set; the reset ran without it.
    SetFailed,
    /// The flag could not be cleared; the next open repeats the reset.
    ClearFailed,
}

/// The erase blocks the journal owns: `blocks` consecutive blocks from
/// `first_block`. At least 2; each must hold a header and one largest record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NorRegion {
    pub first_block: u32,
    pub blocks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Known blank: can be headed without an erase.
    Free,
    /// Holds something that is not in the chain: erase before use.
    Dirty,
    /// A segment of the journal.
    Live,
}

#[derive(Clone, Copy, Debug)]
struct Seg {
    state: State,
    /// Takes no more records (full, or its tail may hold a torn record).
    sealed: bool,
    first: u32,
    count: u32,
    /// Offset just past the last valid record.
    end: u32,
}

impl Seg {
    const fn free() -> Self {
        Self {
            state: State::Free,
            sealed: false,
            first: 0,
            count: 0,
            end: 0,
        }
    }
    const fn dirty() -> Self {
        Self {
            state: State::Dirty,
            ..Self::free()
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Hint {
    seq: u32,
    seg: usize,
    off: u32,
}

/// The event journal over a [`NorRegion`]. The same operations as
/// [`super::journal::Journal`], with the device passed to each call.
#[derive(Clone, Debug)]
pub struct NorJournal {
    id: u32,
    region: NorRegion,
    block_size: u32,
    unit: u32,
    /// Header size padded to the program unit.
    hdr: u32,
    segs: Vec<Seg>,
    /// Segment receiving the next record, if it can still take one.
    cur: Option<usize>,
    next_seq: u32,
    hint: Option<Hint>,
    fault: bool,
    /// The last record of the newest segment has not been copied into a
    /// new segment since the boot: see [`Self::carry_forward`].
    carry: bool,
    /// Recovery found the newest segment's only record twice, identical, in
    /// two segments: the copy of an earlier boot (or of a failed append's
    /// retry). Nothing more is copied.
    agreed: bool,
}

/// Insertion sort: the lists are a handful of entries, and the library
/// sort's stack use would count against the loop task's budget.
fn sort_by_key<T, K: Ord>(v: &mut [T], key: impl Fn(&T) -> K) {
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && key(&v[j]) < key(&v[j - 1]) {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
}

fn map<T, E>(r: Result<T, E>) -> Result<T, ()> {
    r.map_err(|_| ())
}

impl NorJournal {
    fn pad(&self, n: u32) -> u32 {
        n.div_ceil(self.unit) * self.unit
    }

    fn block(&self, i: usize) -> u32 {
        self.region.first_block + i as u32
    }

    /// An empty journal over `region`, nothing read or written.
    fn blank<S: Storage + ?Sized>(dev: &mut S, region: NorRegion) -> Result<Self, ()> {
        let g = dev.geometry();
        let unit = g.prog_size;
        let end = region.first_block.checked_add(region.blocks).ok_or(())?;
        if region.blocks < 2 || end > g.block_count || unit == 0 {
            return Err(());
        }
        let mut this = Self {
            id: 0,
            region,
            block_size: g.block_size,
            unit,
            hdr: 0,
            segs: vec![Seg::dirty(); region.blocks as usize],
            cur: None,
            next_seq: 0,
            hint: None,
            fault: false,
            carry: false,
            agreed: false,
        };
        this.hdr = this.pad(HEADER_LEN);
        let span = this.pad(MAX_RECORD);
        if this.block_size < this.hdr + span || !this.block_size.is_multiple_of(unit) {
            return Err(());
        }
        Ok(this)
    }

    /// Starts a new journal over `region` whatever the flash holds, for a
    /// journal that cannot be opened (a read error) or must be cleared. The
    /// headers that can be read decide the order: the oldest segment's block
    /// is erased and given the new header, which is synced, and only then
    /// are the rest erased, so a cut at any point leaves the old journal
    /// whole, or mixed IDs, which [`Self::open`] answers with another new
    /// journal; the old ID never comes back with a lower next sequence.
    /// Blocks with no valid header (blank or torn) are erased first, then
    /// the oldest readable segment's block takes the new header, then the
    /// other segments strictly older than the newest follow, oldest first,
    /// then blocks whose header cannot be read, and last the segments that
    /// share the newest first sequence (a retried first append: either may
    /// hold the acknowledged events), all after the new header exists. The
    /// header goes into the first block erased. That is safe whenever some
    /// block has no valid header, or two readable headers have different
    /// first sequences. Otherwise (every header read fails) no order is
    /// safe, because any block may hold the newest segment: a cut after the
    /// first erase, with reads recovering afterwards, can bring the old ID
    /// back with a lower next sequence. [`Self::reset_marked`] closes that
    /// with a marker outside the region; use it wherever a marker exists.
    /// Fails on a device error, with the region left as a cut would leave
    /// it.
    pub fn reset<S: Storage + ?Sized>(
        dev: &mut S,
        region: NorRegion,
        rng: &mut impl RngCore,
    ) -> Result<(), ()> {
        let mut this = Self::blank(dev, region)?;
        let mut seen = Vec::new();
        let mut headerless = Vec::new();
        let mut readable = Vec::new();
        let mut unreadable = Vec::new();
        let mut newest = 0u32;
        for i in 0..this.segs.len() {
            let mut h = [0u8; HEADER_LEN as usize];
            if dev.read(this.block(i), 0, &mut h).is_err() {
                unreadable.push(i);
            } else if let Some((id, first)) = parse_header(&h) {
                if readable.is_empty() || (first.wrapping_sub(newest) as i32) > 0 {
                    newest = first;
                }
                seen.push(id);
                readable.push((i, first));
            } else {
                headerless.push(i);
            }
        }
        // Only a header strictly older than the newest may take the new
        // header first: segments that share the newest first sequence (a
        // retried first append) may hold the acknowledged events, and go
        // after the blocks whose header cannot be read.
        let (mut older, newest_ones): (Vec<_>, Vec<_>) = readable
            .into_iter()
            .partition(|&(_, first)| first != newest);
        sort_by_key(&mut older, |&(_, first)| {
            core::cmp::Reverse(newest.wrapping_sub(first) as u64)
        });
        let mut order = headerless;
        order.extend(older.iter().map(|&(i, _)| i));
        order.extend(unreadable);
        order.extend(newest_ones.iter().map(|&(i, _)| i));
        let mut id = rng.next_u32();
        while id == 0 || seen.contains(&id) {
            id = rng.next_u32();
        }
        this.cur = None;
        this.id = id;
        this.next_seq = 0;
        this.create_in_order(dev, id, &order)
    }

    /// [`Self::reset`] under a reset-pending marker held outside the region.
    /// The marker is set (and durable) before the first erase and cleared
    /// only after the reset has finished and the new header is synced. While
    /// it is set nobody opens the journal ([`Self::open_marked`] reruns the
    /// reset first), so a cut at any point, in any order of erases, cannot
    /// bring the old journal back: the next boot finishes the reset. If the
    /// marker cannot be set the reset runs without it, as [`Self::reset`]
    /// does (the all-reads-fail residual applies), and the marker's `note`
    /// says so: refusing would leave the radio without a journal. If it
    /// cannot be cleared the reset still stands: `Ok(false)` says the
    /// marker is left set, `note` says so, and the next open repeats the
    /// reset (a new journal ID, never lost data that was not already gone).
    pub fn reset_marked<S: Storage + ?Sized>(
        dev: &mut S,
        region: NorRegion,
        rng: &mut impl RngCore,
        marker: &mut dyn ResetMarker,
    ) -> Result<bool, ()> {
        if marker.set(true).is_err() {
            marker.note(ResetNote::SetFailed);
            Self::reset(dev, region, rng)?;
            return Ok(true);
        }
        Self::reset(dev, region, rng)?;
        if marker.set(false).is_ok() {
            Ok(true)
        } else {
            marker.note(ResetNote::ClearFailed);
            Ok(false)
        }
    }

    /// [`Self::open`] after finishing any reset the marker says was started:
    /// the reset is rerun before a header is read. A marker that cannot be
    /// read is taken as pending: the reset is rerun (a new journal and GAP
    /// for the phone) rather than failing the open, which every caller
    /// answers with a reset anyway.
    pub fn open_marked<S: Storage + ?Sized>(
        dev: &mut S,
        region: NorRegion,
        rng: &mut impl RngCore,
        marker: &mut dyn ResetMarker,
    ) -> Result<Self, ()> {
        let pending = marker.pending().unwrap_or_else(|()| {
            marker.note(ResetNote::ReadFailed);
            true
        });
        if pending {
            Self::reset_marked(dev, region, rng, marker)?;
        }
        Self::open(dev, region, rng)
    }

    /// Opens the journal on `dev`. A recoverable state is recovered as it is,
    /// including a torn last record; anything else starts a new journal with
    /// an ID drawn from `rng` and sequences from 0. Fails only for a region
    /// the device cannot hold or a device error.
    pub fn open<S: Storage + ?Sized>(
        dev: &mut S,
        region: NorRegion,
        rng: &mut impl RngCore,
    ) -> Result<Self, ()> {
        let mut this = Self::blank(dev, region)?;
        let mut seen = Vec::new();
        if this.recover(dev, &mut seen)? {
            // The segment that took the last write is never appended to
            // again, and its last record, which may be a torn one that
            // reads valid by luck, is copied into the next segment at once,
            // evicting the oldest segment if no block is free.
            this.carry = !this.agreed && this.next_seq != this.first();
            if this.carry {
                let _ = this.carry_forward(dev);
            }
            return Ok(this);
        }
        let mut id = rng.next_u32();
        while id == 0 || seen.contains(&id) {
            id = rng.next_u32();
        }
        this.create(dev, id)?;
        Ok(this)
    }

    /// Reads headers and scans segments. `Ok(true)` when the journal is
    /// recovered; `Ok(false)` when a new one must be made. `seen` collects
    /// the journal IDs found.
    fn recover<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        seen: &mut Vec<u32>,
    ) -> Result<bool, ()> {
        struct Cand {
            i: usize,
            first: u32,
            count: u32,
            end: u32,
        }
        let n = self.segs.len();
        let mut cands: Vec<Cand> = Vec::new();
        for i in 0..n {
            let mut h = [0u8; HEADER_LEN as usize];
            map(dev.read(self.block(i), 0, &mut h))?;
            if let Some((id, first)) = parse_header(&h) {
                seen.push(id);
                cands.push(Cand {
                    i,
                    first,
                    count: 0,
                    end: 0,
                });
            }
        }
        if cands.is_empty() {
            self.classify_rest(dev, &[])?;
            return Ok(false);
        }
        // Remember the headers' order for the erase order of a new journal.
        for c in &cands {
            self.segs[c.i] = Seg {
                state: State::Dirty,
                sealed: true,
                first: c.first,
                count: 0,
                end: 0,
            };
        }
        let id = seen[0];
        if seen.iter().any(|&x| x != id) {
            return Ok(false);
        }
        for c in cands.iter_mut() {
            let (count, end) = self.scan(dev, c.i, id, c.first)?;
            c.count = count;
            c.end = end;
        }
        let mut newest = 0;
        for k in 1..cands.len() {
            if (cands[k].first.wrapping_sub(cands[newest].first) as i32) > 0 {
                newest = k;
            }
        }
        let nf = cands[newest].first;
        sort_by_key(&mut cands, |c| {
            (nf.wrapping_sub(c.first), core::cmp::Reverse(c.count))
        });
        // An empty newest segment holds nothing and is not appended to:
        // out of the chain, so that it cannot cut back the one before it
        // (its first may be the copy of that one's last record).
        let mut empty_next = None;
        if cands[0].count == 0 {
            empty_next = Some(cands[0].first);
            cands.remove(0);
        }
        if cands.is_empty() {
            self.segs.iter_mut().for_each(|s| *s = Seg::dirty());
            self.id = id;
            self.next_seq = empty_next.unwrap_or(0);
            self.cur = None;
            self.classify_rest(dev, &[])?;
            return Ok(true);
        }
        let mut chain: Vec<usize> = Vec::new();
        let mut broken = false;
        for k in 0..cands.len() {
            if broken {
                continue;
            }
            if k == 0 {
                chain.push(k);
                continue;
            }
            let (ci, cfirst, ccount) = (cands[k].i, cands[k].first, cands[k].count);
            let tail_first = cands[*chain.last().unwrap_or(&0)].first;
            let on_newest = chain.len() == 1 && cands[0].count == 1;
            if cfirst == tail_first {
                // The same start twice: a block whose first record failed
                // to sync was left behind and the retry opened another.
                // The one with more records sorts first and stays; on a
                // tie the lower-numbered block does, because the stable
                // sort keeps block order and a new segment always takes the
                // lowest-numbered block that needs an erase, so the retry's
                // block is never numbered above the one left behind.
                if on_newest && ccount == 1 {
                    let (ni, hdr) = (cands[0].i, self.hdr);
                    self.agreed |= self.same_record(dev, ni, hdr, ci, hdr)?;
                }
                continue;
            }
            // The older segment may run past its successor's first: a
            // record whose append failed can read back valid later, and the
            // retry went to the next segment. The successor's copy wins.
            let overlap = tail_first.wrapping_sub(cfirst);
            if overlap <= ccount {
                if on_newest
                    && overlap < ccount
                    && let Some(off) = self.record_offset(dev, ci, overlap)?
                {
                    let (ni, hdr) = (cands[0].i, self.hdr);
                    self.agreed |= self.same_record(dev, ni, hdr, ci, off)?;
                }
                cands[k].count = overlap;
                chain.push(k);
            } else {
                broken = true;
            }
        }
        // The newest segment: a tail past its last record must be one torn
        // record at most. Whatever it is, the segment is sealed: the next
        // append goes to a new one.
        let (ni, nend, ncount) = (cands[0].i, cands[0].end, cands[0].count);
        if nend < self.block_size {
            let rest = self.block_size - nend;
            if !map(dev.blank(self.block(ni), nend, rest))? {
                // One torn record at most: as long as its own length where
                // its header reads, else the largest record.
                let expect = cands[0].first.wrapping_add(ncount);
                let allow = match self.header_len_at(dev, ni, nend, expect)? {
                    Some(l) => self.pad(l),
                    None => self.pad(MAX_RECORD),
                };
                let lim = nend.saturating_add(allow);
                if lim < self.block_size
                    && !map(dev.blank(self.block(ni), lim, self.block_size - lim))?
                {
                    return Ok(false);
                }
            }
        }
        let live: Vec<usize> = chain.clone();
        self.segs.iter_mut().for_each(|s| *s = Seg::dirty());
        let mut kept = Vec::new();
        for &k in &live {
            let c = &cands[k];
            self.segs[c.i] = Seg {
                state: State::Live,
                sealed: true,
                first: c.first,
                count: c.count,
                end: c.end,
            };
            kept.push(c.i);
        }
        self.next_seq = cands[live[0]].first.wrapping_add(cands[live[0]].count);
        self.id = id;
        self.cur = None;
        self.classify_rest(dev, &kept)?;
        Ok(true)
    }

    /// Marks every block outside `kept` Dirty: even a block that reads
    /// blank is erased before it is used after a boot, since a cut erase can
    /// leave cells that read blank and do not take a program.
    fn classify_rest<S: Storage + ?Sized>(
        &mut self,
        _dev: &mut S,
        kept: &[usize],
    ) -> Result<(), ()> {
        for i in 0..self.segs.len() {
            if kept.contains(&i) {
                continue;
            }
            let first = self.segs[i].first;
            self.segs[i] = Seg {
                first,
                ..Seg::dirty()
            };
        }
        Ok(())
    }

    /// Offset of the record after `n` records of segment `i`, if the
    /// records read as such.
    fn record_offset<S: Storage + ?Sized>(
        &self,
        dev: &mut S,
        i: usize,
        n: u32,
    ) -> Result<Option<u32>, ()> {
        let mut off = self.hdr;
        for _ in 0..n {
            let mut hdr = [0u8; 6];
            if self.block_size.saturating_sub(off) < RECORD_OVERHEAD {
                return Ok(None);
            }
            map(dev.read(self.block(i), off, &mut hdr))?;
            let l = u32::from(le16(&hdr, 0));
            if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l) {
                return Ok(None);
            }
            off += self.pad(l);
        }
        Ok(Some(off))
    }

    /// Whether the records at `aoff` of segment `a` and `boff` of segment
    /// `b` are the same bytes, length, sequence and CRC.
    fn same_record<S: Storage + ?Sized>(
        &self,
        dev: &mut S,
        a: usize,
        aoff: u32,
        b: usize,
        boff: u32,
    ) -> Result<bool, ()> {
        let mut ha = [0u8; 6];
        let mut hb = [0u8; 6];
        if self.block_size.saturating_sub(aoff.max(boff)) < MAX_RECORD.min(RECORD_OVERHEAD) {
            return Ok(false);
        }
        map(dev.read(self.block(a), aoff, &mut ha))?;
        map(dev.read(self.block(b), boff, &mut hb))?;
        let l = u32::from(le16(&ha, 0));
        if ha != hb
            || !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l)
            || l > self.block_size - aoff.max(boff)
        {
            return Ok(false);
        }
        let (mut x, mut y) = ([0u8; 64], [0u8; 64]);
        let mut at = 6;
        while at < l {
            let n = core::cmp::min(l - at, 64) as usize;
            map(dev.read(self.block(a), aoff + at, &mut x[..n]))?;
            map(dev.read(self.block(b), boff + at, &mut y[..n]))?;
            if x[..n] != y[..n] {
                return Ok(false);
            }
            at += n as u32;
        }
        Ok(true)
    }

    /// The length a record header at `off` claims, if it reads as one for
    /// sequence `expect`.
    fn header_len_at<S: Storage + ?Sized>(
        &self,
        dev: &mut S,
        i: usize,
        off: u32,
        expect: u32,
    ) -> Result<Option<u32>, ()> {
        if self.block_size.saturating_sub(off) < RECORD_OVERHEAD {
            return Ok(None);
        }
        let mut hdr = [0u8; 6];
        map(dev.read(self.block(i), off, &mut hdr))?;
        let l = u32::from(le16(&hdr, 0));
        if (RECORD_OVERHEAD..=MAX_RECORD).contains(&l) && le32(&hdr, 2) == expect {
            Ok(Some(l))
        } else {
            Ok(None)
        }
    }

    /// Counts valid records in segment `i` and returns the offset past the
    /// last one.
    fn scan<S: Storage + ?Sized>(
        &self,
        dev: &mut S,
        i: usize,
        id: u32,
        first: u32,
    ) -> Result<(u32, u32), ()> {
        let mut off = self.hdr;
        let mut count = 0u32;
        let mut expect = first;
        while let Some(l) = self.record_at(dev, i, off, id, expect)? {
            off += self.pad(l);
            count += 1;
            expect = expect.wrapping_add(1);
        }
        Ok((count, off))
    }

    /// The length of the valid record for sequence `expect` at `off` in
    /// segment `i`, or `None` if what is there is not one.
    fn record_at<S: Storage + ?Sized>(
        &self,
        dev: &mut S,
        i: usize,
        off: u32,
        id: u32,
        expect: u32,
    ) -> Result<Option<u32>, ()> {
        let blk = self.block(i);
        if self.block_size.saturating_sub(off) < RECORD_OVERHEAD {
            return Ok(None);
        }
        let mut hdr = [0u8; 6];
        map(dev.read(blk, off, &mut hdr))?;
        let l = u32::from(le16(&hdr, 0));
        if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l)
            || l > self.block_size - off
            || le32(&hdr, 2) != expect
        {
            return Ok(None);
        }
        let mut c = crc_update(0, &id.to_le_bytes());
        c = crc_update(c, &hdr);
        let mut at = off + 6;
        let mut left = l - RECORD_OVERHEAD;
        let mut chunk = [0u8; 64];
        while left > 0 {
            let n = core::cmp::min(left, chunk.len() as u32) as usize;
            map(dev.read(blk, at, &mut chunk[..n]))?;
            c = crc_update(c, &chunk[..n]);
            at += n as u32;
            left -= n as u32;
        }
        let mut crc_b = [0u8; 4];
        map(dev.read(blk, at, &mut crc_b))?;
        if c != le32(&crc_b, 0) {
            return Ok(None);
        }
        Ok(Some(l))
    }

    /// Makes a new journal `id` from sequence 0. The oldest block is erased
    /// and given the new header first, and synced; only then are the other
    /// blocks erased, oldest first. A cut after the header shows two journal
    /// IDs, which recovery answers with another new journal, so the old ID
    /// never comes back with a lower next. Every block is erased, blank or
    /// not.
    fn create<S: Storage + ?Sized>(&mut self, dev: &mut S, id: u32) -> Result<(), ()> {
        let n = self.segs.len();
        self.cur = None;
        self.hint = None;
        // Reference for ordering: the newest first sequence known.
        let mut reference = self.next_seq;
        for s in &self.segs {
            if s.state == State::Live && (s.first.wrapping_sub(reference) as i32) > 0 {
                reference = s.first;
            }
        }
        let mut order: Vec<usize> = (0..n).collect();
        // Blocks with no known header sort first, then oldest to newest.
        sort_by_key(&mut order, |&i| {
            let s = &self.segs[i];
            let known = s.state == State::Live || s.sealed;
            if known {
                core::cmp::Reverse(reference.wrapping_sub(s.first) as u64)
            } else {
                core::cmp::Reverse(u64::MAX)
            }
        });
        self.create_in_order(dev, id, &order)
    }

    /// Erases the blocks in `order`, the first one is given the new header,
    /// which is synced before the next erase.
    fn create_in_order<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        id: u32,
        order: &[usize],
    ) -> Result<(), ()> {
        let head = order[0];
        for &i in order {
            self.segs[i] = Seg::dirty();
        }
        self.id = id;
        self.next_seq = 0;
        map(dev.erase(self.block(head)))?;
        self.write_header(dev, head, 0)?;
        self.cur = Some(head);
        for &i in &order[1..] {
            map(dev.erase(self.block(i)))?;
            self.segs[i] = Seg::free();
        }
        Ok(())
    }

    /// Writes the header of a new segment in free block `i` and makes it
    /// durable. On failure the block is left Dirty.
    fn write_header<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        i: usize,
        first: u32,
    ) -> Result<(), ()> {
        let mut buf = vec![0xffu8; self.hdr as usize];
        buf[..HEADER_LEN as usize].copy_from_slice(&header_bytes(self.id, first));
        self.segs[i] = Seg::dirty();
        map(dev.prog(self.block(i), 0, &buf))?;
        map(dev.sync())?;
        self.segs[i] = Seg {
            state: State::Live,
            sealed: false,
            first,
            count: 0,
            end: self.hdr,
        };
        Ok(())
    }

    /// Journal ID; changes whenever a new journal is created.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Oldest sequence the journal still holds.
    pub fn first(&self) -> u32 {
        let mut best: Option<&Seg> = None;
        for s in &self.segs {
            if s.state == State::Live && s.count > 0 {
                let older = match best {
                    None => true,
                    Some(b) => {
                        self.next_seq.wrapping_sub(s.first) > self.next_seq.wrapping_sub(b.first)
                    }
                };
                if older {
                    best = Some(s);
                }
            }
        }
        best.map_or(self.next_seq, |s| s.first)
    }

    /// Next sequence an append will use.
    pub fn next(&self) -> u32 {
        self.next_seq
    }

    /// True after a device operation failed, until an append succeeds.
    pub fn fault(&self) -> bool {
        self.fault
    }

    /// Starts a new journal with `id`: all events are dropped and sequences
    /// restart at 0. `id` must be non-zero and differ from the current ID.
    pub fn restart<S: Storage + ?Sized>(&mut self, dev: &mut S, id: u32) -> Result<(), ()> {
        match self.create(dev, id) {
            Ok(()) => {
                self.fault = false;
                Ok(())
            }
            Err(()) => {
                self.fault = true;
                // Forget what the segments held: the flash is mid-erase.
                for s in self.segs.iter_mut() {
                    if s.state == State::Live {
                        *s = Seg::dirty();
                    }
                }
                self.cur = None;
                self.next_seq = 0;
                self.id = id;
                Err(())
            }
        }
    }

    /// Appends `event`, returning its sequence. On a device failure the
    /// journal keeps the same next sequence, the damaged tail is sealed and
    /// [`Self::fault`] is set until a later append succeeds.
    pub fn append<S: Storage + ?Sized>(&mut self, dev: &mut S, event: &[u8]) -> Result<u32, ()> {
        if event.len() > MAX_EVENT {
            return Err(());
        }
        if self.carry && self.carry_forward(dev).is_err() {
            self.fault = true;
            return Err(());
        }
        let seq = self.next_seq;
        self.write_record(dev, seq, event)?;
        self.next_seq = seq.wrapping_add(1);
        self.fault = false;
        Ok(seq)
    }

    /// Programs the record for `seq` into the current segment, opening a new
    /// one first if there is none or it is full. On failure the journal is
    /// faulted and the tail sealed.
    fn write_record<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        seq: u32,
        event: &[u8],
    ) -> Result<(), ()> {
        let mut rec = encode_record(self.id, seq, event);
        let stride = self.pad(rec.len() as u32);
        rec.resize(stride as usize, 0xff);
        let fits = self
            .cur
            .is_some_and(|c| self.segs[c].end + stride <= self.block_size);
        if !fits && let Err(()) = self.open_segment(dev, seq) {
            self.fault = true;
            return Err(());
        }
        let Some(c) = self.cur else {
            self.fault = true;
            return Err(());
        };
        let off = self.segs[c].end;
        if map(dev.prog(self.block(c), off, &rec))
            .and_then(|()| map(dev.sync()))
            .is_err()
        {
            // The tail may hold part of the record: take no more there.
            self.seal_cur();
            self.fault = true;
            return Err(());
        }
        let s = &mut self.segs[c];
        s.end += stride;
        s.count += 1;
        Ok(())
    }

    /// Copies the last record of the newest segment into the first slot of a
    /// new segment, with the same sequence. A record that was torn can read
    /// valid at one boot and not at the next; once it is copied, nothing
    /// depends on the old copy, and the older segment is cut back by one
    /// (recovery does the same when it finds the overlap).
    fn carry_forward<S: Storage + ?Sized>(&mut self, dev: &mut S) -> Result<(), ()> {
        let seq = self.next_seq.wrapping_sub(1);
        let Some(old) = self.segs.iter().position(|s| {
            s.state == State::Live && s.count > 0 && s.first.wrapping_add(s.count) == self.next_seq
        }) else {
            self.carry = false;
            return Ok(());
        };
        let mut buf = vec![0u8; MAX_EVENT];
        let Some(n) = self.read(dev, seq, &mut buf)? else {
            self.carry = false;
            return Ok(());
        };
        self.cur = None;
        self.write_record(dev, seq, &buf[..n])?;
        let o = &mut self.segs[old];
        o.count -= 1;
        if o.count == 0 {
            *o = Seg::dirty();
        }
        self.hint = None;
        self.carry = false;
        Ok(())
    }

    /// The current segment may hold a torn tail: it is sealed, or, if it
    /// holds nothing, left for erasure.
    fn seal_cur(&mut self) {
        if let Some(c) = self.cur.take() {
            if self.segs[c].count == 0 {
                self.segs[c] = Seg::dirty();
            } else {
                self.segs[c].sealed = true;
            }
        }
    }

    /// Opens a new segment starting at `first`: a free block, else a dirty
    /// one, else the oldest segment is evicted. The new segment is current.
    fn open_segment<S: Storage + ?Sized>(&mut self, dev: &mut S, first: u32) -> Result<(), ()> {
        self.seal_cur();
        let pick = self
            .segs
            .iter()
            .position(|s| s.state == State::Dirty)
            .or_else(|| self.segs.iter().position(|s| s.state == State::Free));
        let i = match pick {
            Some(i) => i,
            None => {
                let mut oldest = 0;
                for k in 1..self.segs.len() {
                    if self.next_seq.wrapping_sub(self.segs[k].first)
                        > self.next_seq.wrapping_sub(self.segs[oldest].first)
                    {
                        oldest = k;
                    }
                }
                // Out of the chain before the erase starts.
                self.segs[oldest] = Seg::dirty();
                if self.hint.is_some_and(|h| h.seg == oldest) {
                    self.hint = None;
                }
                oldest
            }
        };
        if self.segs[i].state == State::Dirty {
            if self.hint.is_some_and(|h| h.seg == i) {
                self.hint = None;
            }
            map(dev.erase(self.block(i)))?;
            self.segs[i] = Seg::free();
        }
        self.write_header(dev, i, first)?;
        self.cur = Some(i);
        Ok(())
    }

    /// Reads the event at `sequence` into `out`, returning its length.
    /// `Ok(None)` when the journal does not hold that sequence.
    pub fn read<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        sequence: u32,
        out: &mut [u8],
    ) -> Result<Option<usize>, ()> {
        let first = self.first();
        let held = self.next_seq.wrapping_sub(first);
        if sequence.wrapping_sub(first) >= held {
            return Ok(None);
        }
        let (seg, off) = self.locate(dev, sequence)?;
        self.read_at(dev, seg, off, sequence, out)
    }

    fn locate<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        sequence: u32,
    ) -> Result<(usize, u32), ()> {
        if let Some(h) = self.hint
            && h.seq == sequence
            && self.segs[h.seg].state == State::Live
            && h.off < self.segs[h.seg].end
        {
            return Ok((h.seg, h.off));
        }
        let Some(seg) = self.segs.iter().position(|s| {
            s.state == State::Live && s.count > 0 && sequence.wrapping_sub(s.first) < s.count
        }) else {
            self.fault = true;
            return Err(());
        };
        let meta = self.segs[seg];
        let mut off = self.hdr;
        let mut left = sequence.wrapping_sub(meta.first);
        let mut expect = meta.first;
        while left > 0 {
            let mut hdr = [0u8; 6];
            if meta.end.saturating_sub(off) < RECORD_OVERHEAD
                || dev.read(self.block(seg), off, &mut hdr).is_err()
            {
                self.fault = true;
                return Err(());
            }
            let l = u32::from(le16(&hdr, 0));
            if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l)
                || l > meta.end - off
                || le32(&hdr, 2) != expect
            {
                self.fault = true;
                return Err(());
            }
            off += self.pad(l);
            expect = expect.wrapping_add(1);
            left -= 1;
        }
        Ok((seg, off))
    }

    fn read_at<S: Storage + ?Sized>(
        &mut self,
        dev: &mut S,
        seg: usize,
        off: u32,
        sequence: u32,
        out: &mut [u8],
    ) -> Result<Option<usize>, ()> {
        let end = self.segs[seg].end;
        let blk = self.block(seg);
        if end.saturating_sub(off) < RECORD_OVERHEAD {
            self.fault = true;
            return Err(());
        }
        let mut hdr = [0u8; 6];
        if dev.read(blk, off, &mut hdr).is_err() {
            self.fault = true;
            return Err(());
        }
        let l = u32::from(le16(&hdr, 0));
        if !(RECORD_OVERHEAD..=MAX_RECORD).contains(&l)
            || l > end - off
            || le32(&hdr, 2) != sequence
        {
            self.fault = true;
            return Err(());
        }
        let ev_len = (l - RECORD_OVERHEAD) as usize;
        if out.len() < ev_len {
            return Err(());
        }
        if ev_len > 0 && dev.read(blk, off + 6, &mut out[..ev_len]).is_err() {
            self.fault = true;
            return Err(());
        }
        let mut crc_b = [0u8; 4];
        if dev.read(blk, off + 6 + ev_len as u32, &mut crc_b).is_err() {
            self.fault = true;
            return Err(());
        }
        let mut c = crc_update(0, &self.id.to_le_bytes());
        c = crc_update(c, &hdr);
        c = crc_update(c, &out[..ev_len]);
        if c != le32(&crc_b, 0) {
            self.fault = true;
            return Err(());
        }
        self.hint = Some(Hint {
            seq: sequence.wrapping_add(1),
            seg,
            off: off + self.pad(l),
        });
        Ok(Some(ev_len))
    }
}

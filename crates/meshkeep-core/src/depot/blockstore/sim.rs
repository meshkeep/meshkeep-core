//! A simulated block device for tests: NOR flash or a card/file, with power
//! cut at any program, erase or sync step, torn writes, bit flips, injected
//! failures and erase counts.
//!
//! Every `prog`, `erase` and `sync` is one step. A cut is armed for one step
//! and one way of failing there; from then on every write step fails, as a
//! dead process would see it, and `reboot` brings the device back as a new
//! power-on would find it. Randomness is a fixed-seed generator.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use super::{Geometry, Storage, StorageError};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Medium {
    /// NOR flash: erase sets all bits, a program only clears them, a
    /// program-unit that is not blank must not be programmed again, and a
    /// program takes effect when it returns.
    Nor,
    /// A card, or a file: a program is written back lazily and reaches the
    /// medium at `sync`; at a power cut each unsynced unit independently
    /// survives or not. Erase leaves junk. `blank` is always true.
    Card,
}

/// How the step a cut lands on fails.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CutMode {
    /// The step does not happen.
    Before,
    /// The step is half done: a prefix of a program (with one unit weakly
    /// programmed), part of an erase, a subset of a sync.
    Torn,
    /// The step completes and power fails before the caller learns of it.
    After,
}

#[derive(Clone, Debug)]
pub struct SimDev {
    geo: Geometry,
    medium: Medium,
    cur: Vec<u8>,
    dur: Vec<u8>,
    dirty: Vec<(usize, usize)>,
    steps: u64,
    cut: Option<(u64, CutMode)>,
    dead: bool,
    rng: u64,
    /// Erases per block.
    pub erases: Vec<u32>,
    /// Programs that broke the program-after-erase or alignment rules.
    pub violations: u32,
    pub fail_progs: u32,
    pub fail_progs_all: bool,
    pub fail_erases: u32,
    pub fail_erases_all: bool,
    pub fail_syncs: u32,
    pub fail_reads: u32,
    pub fail_reads_all: bool,
    /// A failing program still leaves a torn prefix on the medium.
    pub fail_tears: bool,
    /// Weak-bit model (NOR). A torn program leaves the bits it meant to
    /// clear but did not as weak: at each power-on each drifts to 0 with
    /// probability one half and stays there, so a torn record can fail its
    /// CRC at one boot and pass at a later one. A torn erase leaves some
    /// stretches half erased (bits that revert towards the old value the
    /// same way) and some weakly erased: they read blank but bits cannot be
    /// programmed in them. An erase of the block clears both.
    pub weak_bits: bool,
    weak: BTreeMap<usize, u8>,
    wrong: BTreeMap<usize, u8>,
}

impl SimDev {
    pub fn new(geo: Geometry, medium: Medium, seed: u64) -> Self {
        let n = geo.block_size as usize * geo.block_count as usize;
        let mut d = Self {
            geo,
            medium,
            cur: vec![0xff; n],
            dur: vec![0xff; n],
            dirty: Vec::new(),
            steps: 0,
            cut: None,
            dead: false,
            rng: seed | 1,
            erases: vec![0; geo.block_count as usize],
            violations: 0,
            fail_progs: 0,
            fail_progs_all: false,
            fail_erases: 0,
            fail_erases_all: false,
            fail_syncs: 0,
            fail_reads: 0,
            fail_reads_all: false,
            fail_tears: false,
            weak_bits: false,
            weak: BTreeMap::new(),
            wrong: BTreeMap::new(),
        };
        if medium == Medium::Card {
            // A card holds whatever it held.
            for b in d.cur.iter_mut() {
                *b = 0xa5;
            }
            d.dur.clone_from(&d.cur);
        }
        d
    }

    fn next(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    /// Steps taken since the last `reboot` or `arm`.
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Arms a cut at step `at` (counting from the next step as 1).
    pub fn arm(&mut self, at: u64, mode: CutMode) {
        self.steps = 0;
        self.cut = Some((at, mode));
    }

    /// Power returns: the device holds what survived.
    pub fn reboot(&mut self) {
        let weak: Vec<(usize, u8)> = self.weak.iter().map(|(&a, &m)| (a, m)).collect();
        for (a, m) in weak {
            let drift = (self.next() as u8) & m;
            self.cur[a] &= !drift;
            self.dur[a] = self.cur[a];
            let left = m & !drift;
            if left == 0 {
                self.weak.remove(&a);
            } else {
                self.weak.insert(a, left);
            }
        }
        self.dead = false;
        self.cut = None;
        self.steps = 0;
        self.fail_progs = 0;
        self.fail_progs_all = false;
        self.fail_erases = 0;
        self.fail_erases_all = false;
        self.fail_syncs = 0;
        self.fail_reads = 0;
        self.fail_reads_all = false;
    }

    fn at(&self, block: u32, off: u32) -> usize {
        block as usize * self.geo.block_size as usize + off as usize
    }

    /// Flips one bit of the medium, as a decayed cell would.
    pub fn flip_bit(&mut self, block: u32, off: u32, bit: u8) {
        let i = self.at(block, off);
        self.cur[i] ^= 1 << (bit & 7);
        self.dur[i] = self.cur[i];
    }

    /// Overwrites bytes of the medium directly.
    pub fn poke(&mut self, block: u32, off: u32, data: &[u8]) {
        let i = self.at(block, off);
        self.cur[i..i + data.len()].copy_from_slice(data);
        self.dur[i..i + data.len()].copy_from_slice(data);
    }

    pub fn peek(&self, block: u32, off: u32, len: usize) -> &[u8] {
        let i = self.at(block, off);
        &self.cur[i..i + len]
    }

    fn clear_weak(&mut self, a: usize, n: usize) {
        let weak: Vec<usize> = self.weak.range(a..a + n).map(|(&k, _)| k).collect();
        for k in weak {
            self.weak.remove(&k);
        }
        let wrong: Vec<usize> = self.wrong.range(a..a + n).map(|(&k, _)| k).collect();
        for k in wrong {
            self.wrong.remove(&k);
        }
    }

    /// Blanks a block to its erased state, as if it had been lost.
    pub fn wipe_block(&mut self, block: u32) {
        let (a, n) = (self.at(block, 0), self.geo.block_size as usize);
        for i in a..a + n {
            self.cur[i] = 0xff;
            self.dur[i] = 0xff;
        }
    }

    /// Resolves unsynced data at a power cut: each dirty unit survives or
    /// not.
    fn resolve_dirty(&mut self) {
        let dirty = core::mem::take(&mut self.dirty);
        for (a, n) in dirty {
            if self.next() & 1 == 0 {
                self.dur[a..a + n].copy_from_slice(&self.cur[a..a + n]);
            } else {
                let (c, d) = (&mut self.cur, &self.dur);
                c[a..a + n].copy_from_slice(&d[a..a + n]);
            }
        }
        self.cur.clone_from(&self.dur);
    }

    fn die(&mut self) {
        self.dead = true;
        if self.medium == Medium::Card {
            self.resolve_dirty();
        }
    }

    /// Counts a step; `Some(mode)` if this is the armed one.
    fn tick(&mut self) -> Option<CutMode> {
        self.steps += 1;
        match self.cut {
            Some((at, mode)) if self.steps == at => Some(mode),
            _ => None,
        }
    }

    fn apply_prog(&mut self, block: u32, off: u32, data: &[u8], units: usize, partial: bool) {
        let prog = self.geo.prog_size as usize;
        let base = self.at(block, off);
        for u in 0..units.min(data.len() / prog) {
            let a = base + u * prog;
            self.write_unit(a, &data[u * prog..(u + 1) * prog], None);
        }
        if partial && units < data.len() / prog {
            let a = base + units * prog;
            let mask: Vec<u8> = (0..prog).map(|_| self.next() as u8).collect();
            self.write_unit(a, &data[units * prog..(units + 1) * prog], Some(&mask));
        }
    }

    /// A program cut short. On NOR each unit independently took fully, not at
    /// all, or half (any bit of it may be left either way). On a card the
    /// whole program is pending and each unit survives or not at the cut.
    fn apply_torn(&mut self, block: u32, off: u32, data: &[u8]) {
        let prog = self.geo.prog_size as usize;
        if self.medium == Medium::Card {
            self.apply_prog(block, off, data, data.len() / prog, false);
            return;
        }
        let base = self.at(block, off);
        for u in 0..data.len() / prog {
            let a = base + u * prog;
            let unit = &data[u * prog..(u + 1) * prog];
            match self.next() % 3 {
                0 => {}
                1 => self.write_unit(a, unit, None),
                _ => {
                    let mask: Vec<u8> = (0..prog).map(|_| self.next() as u8).collect();
                    self.write_unit(a, unit, Some(&mask));
                }
            }
        }
    }

    fn write_unit(&mut self, a: usize, data: &[u8], weak: Option<&[u8]>) {
        let n = data.len();
        match self.medium {
            Medium::Nor => {
                for i in 0..n {
                    let wrong = self.wrong.get(&(a + i)).copied().unwrap_or(0);
                    let before = self.cur[a + i];
                    let want = data[i] | wrong;
                    let new = match weak {
                        // Bits the program meant to clear are cleared only
                        // where the mask says they took.
                        Some(m) => before & (want | m[i]),
                        None => before & want,
                    };
                    if self.weak_bits && weak.is_some() {
                        let unsure = before & !want & !new;
                        if unsure != 0 {
                            *self.weak.entry(a + i).or_insert(0) |= unsure;
                        }
                    }
                    self.cur[a + i] = new;
                    self.dur[a + i] = new;
                }
            }
            Medium::Card => {
                self.cur[a..a + n].copy_from_slice(data);
                self.dirty.push((a, n));
            }
        }
    }
}

impl Storage for SimDev {
    fn geometry(&self) -> Geometry {
        self.geo
    }

    fn read(&mut self, block: u32, off: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        if self.fail_reads_all {
            return Err(StorageError);
        }
        if self.fail_reads > 0 {
            self.fail_reads -= 1;
            return Err(StorageError);
        }
        assert!(off as usize + buf.len() <= self.geo.block_size as usize);
        let i = self.at(block, off);
        buf.copy_from_slice(&self.cur[i..i + buf.len()]);
        Ok(())
    }

    fn blank(&mut self, block: u32, off: u32, len: u32) -> Result<bool, StorageError> {
        if self.medium == Medium::Card {
            return Ok(true);
        }
        let i = self.at(block, off);
        Ok(self.cur[i..i + len as usize].iter().all(|&b| b == 0xff))
    }

    fn prog(&mut self, block: u32, off: u32, data: &[u8]) -> Result<(), StorageError> {
        let prog = self.geo.prog_size;
        let bad = !off.is_multiple_of(prog)
            || !(data.len() as u32).is_multiple_of(prog)
            || off as usize + data.len() > self.geo.block_size as usize
            || data.is_empty();
        let not_blank = self.medium == Medium::Nor && {
            let i = self.at(block, off);
            let end = (i + data.len()).min(self.cur.len());
            !self.cur[i..end].iter().all(|&b| b == 0xff)
        };
        if bad || not_blank {
            self.violations += 1;
            return Err(StorageError);
        }
        let units = data.len() / prog as usize;
        if self.dead {
            return Err(StorageError);
        }
        match self.tick() {
            Some(CutMode::Before) => {
                self.die();
                return Err(StorageError);
            }
            Some(CutMode::Torn) => {
                self.apply_torn(block, off, data);
                self.die();
                return Err(StorageError);
            }
            Some(CutMode::After) => {
                self.apply_prog(block, off, data, units, false);
                self.die();
                return Err(StorageError);
            }
            None => {}
        }
        if self.fail_progs_all || self.fail_progs > 0 {
            self.fail_progs = self.fail_progs.saturating_sub(1);
            if self.fail_tears {
                self.apply_torn(block, off, data);
            }
            return Err(StorageError);
        }
        self.apply_prog(block, off, data, units, false);
        Ok(())
    }

    fn erase(&mut self, block: u32) -> Result<(), StorageError> {
        if self.dead {
            return Err(StorageError);
        }
        let (a, n) = (self.at(block, 0), self.geo.block_size as usize);

        let fill = |d: &mut Self, upto: usize| {
            for i in a..a + upto {
                let v = match d.medium {
                    Medium::Nor => 0xff,
                    Medium::Card => d.next() as u8,
                };
                d.cur[i] = v;
                d.dur[i] = v;
            }
        };
        match self.tick() {
            Some(CutMode::Before) => {
                self.die();
                return Err(StorageError);
            }
            Some(CutMode::Torn) => {
                if self.medium == Medium::Nor {
                    self.clear_weak(a, n);
                    // Any stretch of the block may be old, erased or half
                    // erased, so a header can survive while records go.
                    for c in (a..a + n).step_by(64) {
                        let kind = self.next() % 3;
                        for i in c..(c + 64).min(a + n) {
                            let m = self.next() as u8;
                            let old = self.cur[i];
                            match kind {
                                0 => {}
                                1 => {
                                    self.cur[i] = 0xff;
                                    if self.weak_bits && m & 1 == 1 {
                                        // Reads blank; programs wrong.
                                        let bad = m & !old;
                                        if bad != 0 {
                                            self.wrong.insert(i, bad);
                                        }
                                    }
                                }
                                _ => {
                                    self.cur[i] |= m;
                                    if self.weak_bits {
                                        let half = self.cur[i] & !old;
                                        if half != 0 {
                                            self.weak.insert(i, half);
                                        }
                                    }
                                }
                            }
                            self.dur[i] = self.cur[i];
                        }
                    }
                } else {
                    let k = (self.next() % n as u64) as usize;
                    fill(self, k);
                }
                self.die();
                return Err(StorageError);
            }
            Some(CutMode::After) => {
                fill(self, n);
                self.clear_weak(a, n);
                self.erases[block as usize] += 1;
                self.die();
                return Err(StorageError);
            }
            None => {}
        }
        if self.fail_erases_all || self.fail_erases > 0 {
            self.fail_erases = self.fail_erases.saturating_sub(1);
            return Err(StorageError);
        }
        fill(self, n);
        self.clear_weak(a, n);
        self.erases[block as usize] += 1;
        Ok(())
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        if self.dead {
            return Err(StorageError);
        }
        match self.tick() {
            Some(CutMode::Before) | Some(CutMode::Torn) => {
                self.die();
                return Err(StorageError);
            }
            Some(CutMode::After) => {
                self.commit();
                self.die();
                return Err(StorageError);
            }
            None => {}
        }
        if self.fail_syncs > 0 {
            self.fail_syncs -= 1;
            return Err(StorageError);
        }
        self.commit();
        Ok(())
    }
}

impl SimDev {
    fn commit(&mut self) {
        let dirty = core::mem::take(&mut self.dirty);
        for (a, n) in dirty {
            let (c, d) = (&self.cur, &mut self.dur);
            d[a..a + n].copy_from_slice(&c[a..a + n]);
        }
    }
}

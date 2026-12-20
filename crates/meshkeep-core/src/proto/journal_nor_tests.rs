//! NOR journal tests on the flash simulator of the depot store: power cut at
//! every program, erase and sync step of creation, append, rotation and
//! eviction, in each of the three ways a step can fail, then a second cut at
//! every step of the first open and append after the reboot. Seeds are fixed
//! constants chosen before the tests; nothing here reads a clock.

extern crate std;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use rand_core::RngCore;

use super::journal::{MAX_EVENT, MAX_RECORD};
use super::journal_nor::{NorJournal, NorRegion, ResetMarker, ResetNote};
use crate::depot::blockstore::sim::{CutMode, Medium, SimDev};
use crate::depot::blockstore::{Geometry, Storage};

const SEED_EVENTS: u64 = 0x6A09_E667_F3BC_C908;
const SEED_ID: u64 = 0xBB67_AE85_84CA_A73B;
const SEED_ID2: u64 = 0x3C6E_F372_FE94_F82B;
const SEED_DEV: u64 = 0xA54F_F53A_5F1D_36F1;
const SEED_SMALL: u64 = 0x9B05_688C_2B3E_6C1F;
const SEED_RESTART: u64 = 0x1F83_D9AB_FB41_BD6B;
const SEED_DAMAGE: u64 = 0x510E_527F_ADE6_82D1;

const BLOCK: u32 = 4096;
const MODES: [CutMode; 3] = [CutMode::Before, CutMode::Torn, CutMode::After];

#[derive(Clone)]
struct Xs(u64);

impl RngCore for Xs {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u64() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn geo(prog: u32) -> Geometry {
    Geometry {
        block_size: BLOCK,
        block_count: 6,
        prog_size: prog,
    }
}

/// Blocks 1 to 3 hold the journal; 0 and 4 and 5 stay untouched.
const REGION: NorRegion = NorRegion {
    first_block: 1,
    blocks: 3,
};

fn dev(prog: u32) -> SimDev {
    dev_seeded(prog, SEED_DEV)
}

/// A device with the weak-bit model on: torn programs and erases leave bits
/// that read differently at later boots, and cells that read blank but do
/// not take a program.
fn dev_seeded(prog: u32, seed: u64) -> SimDev {
    let mut d = SimDev::new(geo(prog), Medium::Nor, seed);
    d.weak_bits = true;
    d
}

/// Event `i` of the scenario: a mix of small and near-maximum events so that
/// a segment holds between 3 and 60 records and eviction is reached.
fn events(n: usize) -> Vec<Vec<u8>> {
    let mut r = Xs(SEED_EVENTS);
    (0..n)
        .map(|i| {
            let len = match r.next_u32() % 4 {
                0 => 1 + (r.next_u32() % 90) as usize,
                1 => 300 + (r.next_u32() % 200) as usize,
                _ => 900 + (r.next_u32() % 100) as usize,
            };
            let mut b = vec![0u8; len];
            for (k, x) in b.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(31).wrapping_add(k as u8) ^ (r.next_u32() as u8);
            }
            b
        })
        .collect()
}

/// Events of 1 to 160 bytes: many records per segment, the shape of real
/// traffic, so that a torn erase truncates a segment's records.
fn events_small(n: usize) -> Vec<Vec<u8>> {
    let mut r = Xs(SEED_SMALL);
    (0..n)
        .map(|i| {
            let len = 1 + (r.next_u32() % 160) as usize;
            let mut b = vec![0u8; len];
            for (k, x) in b.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(17).wrapping_add(k as u8) ^ (r.next_u32() as u8);
            }
            b
        })
        .collect()
}

#[derive(Default, Clone)]
struct Model {
    id: Option<u32>,
    acked: BTreeMap<u32, Vec<u8>>,
}

fn open(d: &mut SimDev, seed: u64) -> Result<NorJournal, ()> {
    let mut rng = Xs(seed);
    NorJournal::open(d, REGION, &mut rng)
}

/// Runs creation and the appends of `evs` until the device fails. Returns
/// the `first()` after each completed append, for the dry run.
fn run(d: &mut SimDev, evs: &[Vec<u8>], model: &mut Model) -> (Vec<u32>, bool) {
    let mut firsts = Vec::new();
    let Ok(mut j) = open(d, SEED_ID) else {
        return (firsts, false);
    };
    model.id = Some(j.id());
    for e in evs {
        match j.append(d, e) {
            Ok(seq) => {
                if let Some(prev) = model.acked.keys().next_back() {
                    assert_eq!(seq, prev + 1, "sequence continues by one");
                }
                model.acked.insert(seq, e.clone());
                firsts.push(j.first());
            }
            Err(()) => return (firsts, false),
        }
    }
    (firsts, true)
}

/// The recovery invariants on the device as a power-on finds it.
fn check(d: &mut SimDev, model: &Model, first_bound: u32, what: &str) -> NorJournal {
    d.reboot();
    let mut bounds = Vec::new();
    for b in REGION.first_block..REGION.first_block + REGION.blocks {
        let h = d.peek(b, 0, 16).to_vec();
        if h[..3] == *b"MKJ" {
            bounds.push(u32::from_le_bytes([h[8], h[9], h[10], h[11]]));
        }
    }
    let mut j = open(d, SEED_ID2).unwrap_or_else(|_| panic!("{what}: open failed"));
    let (first, next) = (j.first(), j.next());
    let mut buf = vec![0u8; MAX_EVENT];
    if let Some(&last) = model.acked.keys().next_back() {
        assert_eq!(Some(j.id()), model.id, "{what}: same journal ID");
        assert!(next > last, "{what}: next {next} reuses acked {last}");
        // Opening copies the last record forward and evicts the oldest
        // segment only if every block was in use: the loss allowed is then
        // up to the next segment boundary past the bound.
        let allowed = if bounds.len() == REGION.blocks as usize {
            bounds
                .iter()
                .copied()
                .filter(|&f| f > first_bound)
                .min()
                .unwrap_or(u32::MAX)
        } else {
            first_bound
        };
        assert!(
            first <= allowed,
            "{what}: first {first} past bound {first_bound} (next boundary {allowed}): acknowledged events dropped"
        );
        for (&s, bytes) in &model.acked {
            if s < first {
                continue;
            }
            let n = j
                .read(d, s, &mut buf)
                .unwrap_or_else(|_| panic!("{what}: read {s} failed"))
                .unwrap_or_else(|| panic!("{what}: acked {s} lost"));
            assert_eq!(&buf[..n], &bytes[..], "{what}: acked {s} changed");
        }
    }
    for s in first..next {
        let r = j
            .read(d, s, &mut buf)
            .unwrap_or_else(|_| panic!("{what}: held {s} unreadable"));
        assert!(r.is_some(), "{what}: held {s} missing");
    }
    assert_eq!(
        j.read(d, next, &mut buf),
        Ok(None),
        "{what}: next is not held"
    );
    assert_eq!(d.violations, 0, "{what}: programmed non-blank flash");
    for b in [0u32, 4, 5] {
        assert!(
            d.blank(b, 0, BLOCK).unwrap(),
            "{what}: block {b} outside the region was written"
        );
    }
    j
}

fn sweep(prog: u32, seed: u64, evs: Vec<Vec<u8>>, stride: u64) {
    let dev = |p: u32| dev_seeded(p, seed);
    // Dry run without a cut.
    let mut d0 = dev(prog);
    let mut m0 = Model::default();
    let (firsts, done) = run(&mut d0, &evs, &mut m0);
    assert!(done);
    let total = d0.steps();
    assert!(total > 0);
    let mut d_arm = dev(prog);
    d_arm.arm(u64::MAX, CutMode::Before);
    let mut m_arm = Model::default();
    let (_, done) = run(&mut d_arm, &evs, &mut m_arm);
    assert!(done);
    let total = d_arm.steps().max(total);
    // Every erase, header and record of the run was reached: eviction too.
    assert!(d_arm.erases.iter().sum::<u32>() >= 3, "scenario evicts");

    let mut cuts = 0u32;
    let mut nested = 0u32;
    for mode in MODES {
        for k in 1..=total {
            let mut d = dev(prog);
            d.arm(k, mode);
            let mut m = Model::default();
            let (_, done) = run(&mut d, &evs, &mut m);
            if done {
                continue;
            }
            cuts += 1;
            let in_flight = m.acked.len();
            let bound = firsts
                .get(in_flight)
                .or(firsts.last())
                .copied()
                .unwrap_or(u32::MAX);
            let what = std::format!("prog {prog} cut {k} {mode:?}");
            let j = check(&mut d, &m, bound, &what);
            if k % stride != 0 {
                continue;
            }

            // A second cut at every step of the first open and append after
            // the reboot.
            let next_ev = &evs[in_flight % evs.len()];
            let mut dry = d.clone();
            dry.arm(u64::MAX, CutMode::Before);
            let mut jd = open(&mut dry, SEED_ID2).unwrap();
            let _ = jd.append(&mut dry, next_ev);
            let steps2 = dry.steps();
            let bound2 = jd.first();
            for mode2 in MODES {
                for k2 in 1..=steps2 {
                    nested += 1;
                    let mut d2 = d.clone();
                    let mut m2 = m.clone();
                    d2.arm(k2, mode2);
                    if let Ok(mut j2) = open(&mut d2, SEED_ID2)
                        && let Ok(seq) = j2.append(&mut d2, next_ev)
                    {
                        m2.id = m2.id.or(Some(j2.id()));
                        m2.acked.insert(seq, next_ev.clone());
                    }
                    let what2 = std::format!("{what} then cut {k2} {mode2:?}");
                    let mut j3 = check(&mut d2, &m2, bound2.max(j.first()), &what2);
                    // Carry on to the end of the scenario: everything still
                    // holds, with the journal reopened each time.
                    let mut m3 = m2.clone();
                    if m3.acked.is_empty() {
                        m3.id = Some(j3.id());
                    }
                    for e in evs.iter().take(6) {
                        let seq = j3.append(&mut d2, e).unwrap();
                        m3.acked.insert(seq, e.clone());
                    }
                    check(&mut d2, &m3, j3.first(), &what2);
                }
            }
        }
    }
    assert!(cuts > 50, "swept {cuts} cuts");
    assert!(nested > 100, "swept {nested} nested cuts");
}

#[test]
fn power_cut_at_every_step_word_programs() {
    sweep(4, SEED_DEV, events(40), 1);
}

#[test]
fn power_cut_at_every_step_byte_programs() {
    sweep(1, SEED_DEV, events(40), 1);
}

#[test]
fn power_cut_at_every_step_page_programs() {
    sweep(64, SEED_DEV, events(40), 1);
}

#[test]
fn power_cut_at_every_step_small_events() {
    // About 400 records of 1 to 160 bytes: several segments of dozens of
    // records, evicted one after another. The second cut is swept at one
    // outer cut in seven.
    for seed in [SEED_DEV, SEED_ID] {
        sweep(4, seed, events_small(400), 7);
    }
    sweep(1, SEED_ID2, events_small(400), 11);
}

#[test]
fn power_cut_at_every_step_other_device_seeds() {
    for seed in [SEED_ID, SEED_ID2, SEED_RESTART] {
        sweep(4, seed, events(40), 3);
    }
}

#[test]
fn appends_read_back_across_eviction() {
    let mut d = dev(4);
    let mut j = open(&mut d, SEED_ID).unwrap();
    let evs = events(120);
    let mut buf = vec![0u8; MAX_EVENT];
    let mut firsts = Vec::new();
    for (i, e) in evs.iter().enumerate() {
        assert_eq!(j.append(&mut d, e), Ok(i as u32));
        firsts.push(j.first());
        // Everything held reads back, in order and by sequence.
        if i % 7 == 0 {
            for s in j.first()..j.next() {
                let n = j.read(&mut d, s, &mut buf).unwrap().unwrap();
                assert_eq!(&buf[..n], &evs[s as usize][..]);
            }
        }
    }
    assert!(j.first() > 0, "the ring evicted");
    assert!(
        firsts.windows(2).all(|w| w[0] <= w[1]),
        "first never goes back"
    );
    assert_eq!(j.read(&mut d, 0, &mut buf), Ok(None));
    assert_eq!(j.read(&mut d, j.next(), &mut buf), Ok(None));
    // Reopen: the same journal.
    let id = j.id();
    let (f, n) = (j.first(), j.next());
    d.reboot();
    let boundary = (1..=3u32)
        .map(|b| {
            let h = d.peek(b, 0, 16);
            u32::from_le_bytes([h[8], h[9], h[10], h[11]])
        })
        .filter(|&x| x > f)
        .min()
        .unwrap();
    let j2 = open(&mut d, SEED_ID2).unwrap();
    // Opening copies the last record forward and may evict the oldest
    // segment.
    assert_eq!((j2.id(), j2.next()), (id, n));
    assert!(j2.first() >= f && j2.first() <= boundary);
    assert_eq!(d.violations, 0);
}

#[test]
fn eviction_is_one_segment_at_a_time() {
    let mut d = dev(4);
    let mut j = open(&mut d, SEED_ID).unwrap();
    let big = vec![7u8; 1000];
    let mut held = Vec::new();
    for _ in 0..40 {
        j.append(&mut d, &big).unwrap();
        held.push(j.next() - j.first());
    }
    // 3 blocks of 3 records (header plus 3 x 1012 fits 4096 four times: 4):
    // the held count falls by one block of records at a time, never to 0.
    let per_block = (BLOCK - 16) / (1000 + 10);
    assert!(held.iter().skip(12).all(|&h| h >= 2 * per_block));
}

#[test]
fn failed_write_seals_the_tail_and_retries() {
    for fail_erase in [false, true] {
        let mut d = dev(4);
        d.fail_tears = true;
        let mut j = open(&mut d, SEED_ID).unwrap();
        let evs = events(60);
        let mut model = Model {
            id: Some(j.id()),
            ..Default::default()
        };
        let mut failures = 0;
        for (i, e) in evs.iter().enumerate() {
            if i % 5 == 3 {
                if fail_erase {
                    d.fail_erases = 1;
                }
                d.fail_progs = 1;
            }
            let mut tries = 0;
            let seq = loop {
                match j.append(&mut d, e) {
                    Ok(s) => break s,
                    Err(()) => {
                        assert!(j.fault());
                        failures += 1;
                        tries += 1;
                        assert!(tries < 6, "append keeps failing");
                    }
                }
            };
            assert!(!j.fault());
            model.acked.insert(seq, e.clone());
        }
        assert!(failures > 0);
        assert_eq!(d.violations, 0);
        let first = j.first();
        let _ = check(&mut d, &model, first, "after failures");
    }
}

#[test]
fn new_journal_over_an_old_one_survives_a_cut_at_every_step() {
    for prog in [1u32, 4] {
        let evs = events(40);
        let mut base = dev(prog);
        let mut m = Model::default();
        let (_, done) = run(&mut base, &evs, &mut m);
        assert!(done);
        let old_id = m.id.unwrap();
        let old_next = *m.acked.keys().next_back().unwrap() + 1;
        // Damage the newest segment well before its end: not one torn
        // record's worth, so recovery must start a new journal.
        let mut hit = false;
        // Flip a bit in the first record of every segment whose records
        // extend more than one largest record past it: the newest included.
        let mut rng = Xs(SEED_DAMAGE);
        for b in 1..=3u32 {
            let hdr = base.peek(b, 0, 16).to_vec();
            if hdr[..3] != *b"MKJ" {
                continue;
            }
            let tail_len = base
                .peek(b, 0, BLOCK as usize)
                .iter()
                .rposition(|&x| x != 0xff)
                .unwrap_or(0) as u32;
            if tail_len > 16 + MAX_RECORD + 64 {
                let bit = (rng.next_u32() % 8) as u8;
                base.flip_bit(b, 16 + 8 + rng.next_u32() % 8, bit);
                hit = true;
            }
        }
        assert!(hit);
        // Dry run for the step count.
        let mut dry = base.clone();
        dry.arm(u64::MAX, CutMode::Before);
        let jn = open(&mut dry, SEED_ID).unwrap();
        assert_ne!(jn.id(), old_id, "damage starts a new journal");
        assert_eq!(jn.next(), 0);
        let steps = dry.steps();
        assert!(steps >= 4, "erases and a header: {steps}");
        for mode in MODES {
            for k in 1..=steps {
                let mut d = base.clone();
                d.arm(k, mode);
                let _ = open(&mut d, SEED_ID);
                d.reboot();
                let mut j = open(&mut d, SEED_ID2).unwrap();
                // Either the damage is seen again and a new journal made, or
                // an older journal that kept its tail intact is what is left:
                // a journal never goes back under its own ID.
                if j.id() == old_id {
                    assert!(j.next() >= old_next, "cut {k} {mode:?}: sequence reused");
                }
                let mut buf = vec![0u8; MAX_EVENT];
                for s in j.first()..j.next() {
                    assert!(j.read(&mut d, s, &mut buf).unwrap().is_some());
                }
                let seq = j.append(&mut d, b"after").unwrap();
                assert_eq!(seq, j.next() - 1);
                assert_eq!(d.violations, 0);
            }
        }
    }
}

#[test]
fn damage_in_an_older_segment_drops_it_and_keeps_the_journal() {
    let mut d = dev(4);
    let mut j = open(&mut d, SEED_ID).unwrap();
    let evs = events(40);
    for e in &evs {
        j.append(&mut d, e).unwrap();
    }
    let id = j.id();
    let next = j.next();
    let first = j.first();
    // The oldest segment is the one whose header has the smallest first.
    let mut oldest = (u32::MAX, 0u32);
    for b in 1..=3u32 {
        let mut h = [0u8; 16];
        d.read(b, 0, &mut h).unwrap();
        let f = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        if f.wrapping_sub(first) < oldest.0 {
            oldest = (f.wrapping_sub(first), b);
        }
    }
    d.flip_bit(oldest.1, 16 + 8, 3);
    d.reboot();
    let mut j2 = open(&mut d, SEED_ID2).unwrap();
    assert_eq!((j2.id(), j2.next()), (id, next), "same journal, same end");
    assert!(j2.first() > first, "the damaged oldest segment is gone");
    let mut buf = vec![0u8; MAX_EVENT];
    for s in j2.first()..j2.next() {
        let n = j2.read(&mut d, s, &mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], &evs[s as usize][..]);
    }
    // And it carries on, reusing the dropped block.
    let seq = j2.append(&mut d, b"more").unwrap();
    assert_eq!(seq, next);
    assert_eq!(d.violations, 0);
}

#[test]
fn restart_makes_a_new_journal() {
    let mut d = dev(4);
    let mut j = open(&mut d, SEED_ID).unwrap();
    for e in events(20) {
        j.append(&mut d, &e).unwrap();
    }
    let old = j.id();
    j.restart(&mut d, old ^ 0x55).unwrap();
    assert_eq!((j.id(), j.first(), j.next()), (old ^ 0x55, 0, 0));
    assert_eq!(j.append(&mut d, b"x"), Ok(0));
    d.reboot();
    let j2 = open(&mut d, SEED_ID2).unwrap();
    assert_eq!((j2.id(), j2.first(), j2.next()), (old ^ 0x55, 0, 1));
    assert_eq!(d.violations, 0);
}

#[test]
fn region_and_geometry_are_checked() {
    let mut d = dev(4);
    let mut rng = Xs(SEED_ID);
    for region in [
        NorRegion {
            first_block: 0,
            blocks: 1,
        },
        NorRegion {
            first_block: 5,
            blocks: 2,
        },
        NorRegion {
            first_block: u32::MAX,
            blocks: 2,
        },
    ] {
        assert!(NorJournal::open(&mut d, region, &mut rng).is_err());
    }
    // A block that cannot hold a header and one largest record.
    let small = Geometry {
        block_size: 1024,
        block_count: 4,
        prog_size: 4,
    };
    let mut s = SimDev::new(small, Medium::Nor, SEED_DEV);
    let r = NorRegion {
        first_block: 0,
        blocks: 4,
    };
    assert!(NorJournal::open(&mut s, r, &mut rng).is_err());
    // The largest event fits in a block.
    let mut j = open(&mut d, SEED_ID).unwrap();
    let ev = vec![0xa5u8; MAX_EVENT];
    assert_eq!(j.append(&mut d, &ev), Ok(0));
    assert!(j.append(&mut d, &vec![0u8; MAX_EVENT + 1]).is_err());
}

/// A restart cut at every step: the old journal comes back whole, or a new
/// one with a new ID; the old ID never returns with a lower next.
#[test]
fn restart_survives_a_cut_at_every_step() {
    for (prog, seed) in [(1u32, SEED_DEV), (4, SEED_ID), (4, SEED_RESTART)] {
        restart_sweep(prog, seed, events(30), false, 0);
        restart_sweep(prog, seed, events(30), true, 0);
    }
}

/// The same with many small records in each segment and 48 device seeds
/// chosen up front: a torn erase of the newest segment can leave its header
/// and leading records intact.
#[test]
fn restart_survives_a_cut_at_every_step_with_small_events() {
    let mut r = Xs(SEED_RESTART);
    for _ in 0..48 {
        let seed = r.next_u64();
        restart_sweep(4, seed, events_small(110), false, 0);
        restart_sweep(4, seed, events_small(110), true, 0);
    }
}

/// `reset` runs `NorJournal::reset` on the raw flash instead of `restart`
/// on an open journal.
///
/// `reads` makes reads fail during the new journal: 0 none, 2 the first
/// (block 1's header). Two headers stay readable: with fewer and no blank
/// block no order is safe (see `NorJournal::reset`). Events are appended after the open,
/// so the newest segment's last record exists in no older segment.
fn restart_sweep(prog: u32, seed: u64, evs: Vec<Vec<u8>>, reset: bool, reads: u8) {
    let mut base = dev_seeded(prog, seed);
    let mut m = Model::default();
    let (_, done) = run(&mut base, &evs, &mut m);
    assert!(done);
    let old_id = m.id.unwrap();
    let mut jb = open(&mut base, SEED_ID2).unwrap();
    for e in events_small(7) {
        let sq = jb.append(&mut base, &e).unwrap();
        m.acked.insert(sq, e);
    }
    let old_next = *m.acked.keys().next_back().unwrap() + 1;
    let new_id = old_id ^ 0x1234_5678;
    let flaky = |d: &mut SimDev| {
        if reads == 2 {
            d.fail_reads = 1;
        }
    };
    let mut dry = base.clone();
    dry.arm(u64::MAX, CutMode::Before);
    let mut jd = jb.clone();
    let new_journal = |d: &mut SimDev, j: &mut NorJournal| {
        if reset {
            NorJournal::reset(d, REGION, &mut Xs(SEED_ID2))
        } else {
            j.restart(d, new_id)
        }
    };
    flaky(&mut dry);
    new_journal(&mut dry, &mut jd).unwrap();
    dry.fail_reads_all = false;
    let steps = dry.steps();
    assert!(steps >= 5, "erases, header, sync: {steps}");

    // What a power-on may find, whatever the cut: the old journal whole, or
    // a new one from 0; never the old ID with a lower next.
    let verify = |mut d: SimDev, what: &str| {
        d.reboot();
        let mut j2 = open(&mut d, SEED_ID2).unwrap_or_else(|_| panic!("{what}: open failed"));
        if j2.id() == old_id {
            assert!(j2.next() >= old_next, "{what}: old ID, next {}", j2.next());
            let mut buf = vec![0u8; MAX_EVENT];
            for (&sq, bytes) in &m.acked {
                if sq < j2.first() {
                    continue;
                }
                let n = j2.read(&mut d, sq, &mut buf).unwrap().unwrap();
                assert_eq!(&buf[..n], &bytes[..], "{what}");
            }
        } else {
            assert_eq!(j2.next(), 0, "{what}: a new journal starts at 0");
        }
        let mut buf = vec![0u8; MAX_EVENT];
        for sq in j2.first()..j2.next() {
            assert!(j2.read(&mut d, sq, &mut buf).unwrap().is_some(), "{what}");
        }
        let sq = j2.append(&mut d, b"after").unwrap();
        assert_eq!(sq, j2.next() - 1, "{what}");
        assert_eq!(d.violations, 0, "{what}");
        d.reboot();
        let j3 = open(&mut d, SEED_ID2).unwrap();
        assert_eq!((j3.id(), j3.next()), (j2.id(), j2.next()), "{what}");
    };
    for mode in MODES {
        for k in 1..=steps {
            let mut d = base.clone();
            let mut j = jb.clone();
            d.arm(k, mode);
            flaky(&mut d);
            assert!(new_journal(&mut d, &mut j).is_err(), "cut {k} {mode:?}");
            d.fail_reads_all = false;
            d.fail_reads = 0;
            let what =
                std::format!("restart prog {prog} reset {reset} reads {reads} cut {k} {mode:?}");
            verify(d.clone(), &what);
            if mode != CutMode::Before {
                continue;
            }
            // The erase that was due next is torn: only the end of a block
            // is erased, so a header and the leading records survive.
            let mut after = base.clone();
            after.arm(k, CutMode::After);
            flaky(&mut after);
            let _ = new_journal(&mut after, &mut jb.clone());
            for b in 1..=3u32 {
                if d.peek(b, 0, BLOCK as usize) == after.peek(b, 0, BLOCK as usize) {
                    continue;
                }
                for t in (16u32..1500).step_by(64) {
                    let mut dt = d.clone();
                    dt.poke(b, t, &vec![0xff; (BLOCK - t) as usize]);
                    verify(dt, &std::format!("{what} block {b} erased from {t}"));
                }
            }
        }
    }
}

/// A sync that fails after the record was programmed leaves a valid record
/// behind; the retry writes it again in the next segment. Nothing
/// acknowledged is dropped at the next boot.
#[test]
fn failed_sync_then_retry_loses_nothing() {
    for prog in [1u32, 4] {
        for at in [0usize, 3, 7, 8, 9, 20, 41, 90] {
            let evs = events_small(120);
            let mut d = dev(prog);
            let mut j = open(&mut d, SEED_ID).unwrap();
            let mut m = Model {
                id: Some(j.id()),
                ..Default::default()
            };
            for (i, e) in evs.iter().enumerate() {
                if i == at {
                    d.fail_syncs = 1;
                }
                let seq = match j.append(&mut d, e) {
                    Ok(s) => s,
                    Err(()) => j.append(&mut d, e).unwrap(),
                };
                m.acked.insert(seq, e.clone());
            }
            let live_first = j.first();
            check(&mut d, &m, live_first, &std::format!("sync fails at {at}"));
        }
    }
}

/// Weak bits: a torn record fails its CRC at one boot, the retry writes the
/// same sequence into the next segment, and the torn record reads valid at a
/// later boot.
#[test]
fn torn_record_that_turns_valid_later_loses_nothing() {
    for seed in [SEED_DEV, SEED_ID, SEED_ID2, SEED_RESTART, SEED_SMALL] {
        for prog in [1u32, 4] {
            let evs = events_small(150);
            let mut d = dev_seeded(prog, seed);
            let mut j = open(&mut d, SEED_ID).unwrap();
            let mut m = Model {
                id: Some(j.id()),
                ..Default::default()
            };
            for (i, e) in evs.iter().enumerate() {
                if i % 11 == 5 {
                    d.fail_progs = 1;
                    d.fail_tears = true;
                    assert!(j.append(&mut d, e).is_err());
                    d.reboot();
                    let first = j.first();
                    j = check(&mut d, &m, first, "after torn record");
                }
                let seq = j.append(&mut d, e).unwrap();
                m.acked.insert(seq, e.clone());
            }
            for _ in 0..4 {
                let first = j.first();
                j = check(&mut d, &m, first, "later boots");
            }
        }
    }
}

/// A torn record that reads valid at one boot may read invalid at the next,
/// with nothing appended between: next never goes back once it was seen.
#[test]
fn torn_record_that_decays_between_boots_does_not_move_next_back() {
    let mut r = Xs(SEED_RESTART);
    for _ in 0..60 {
        let seed = r.next_u64();
        for prog in [1u32, 4] {
            let mut d = dev_seeded(prog, seed);
            let mut j = open(&mut d, SEED_ID).unwrap();
            for e in events_small(20) {
                j.append(&mut d, &e).unwrap();
            }
            d.fail_progs = 1;
            d.fail_tears = true;
            assert!(
                j.append(&mut d, b"torn record, never acknowledged")
                    .is_err()
            );
            let mut seen_next = 0;
            let id = j.id();
            for boot in 0..8 {
                d.reboot();
                j = open(&mut d, SEED_ID2).unwrap();
                assert_eq!(j.id(), id, "boot {boot}");
                assert!(
                    j.next() >= seen_next,
                    "boot {boot}: next {} went back from {seen_next}",
                    j.next()
                );
                assert!(j.next() >= 20, "acknowledged events kept");
                seen_next = j.next();
            }
        }
    }
}

/// Torn-tail allowance is the torn record's own length: junk further on is
/// damage, not one torn record.
#[test]
fn torn_tail_allowance_is_the_records_own_length() {
    let build = |far: bool| {
        let mut d = dev(4);
        let mut j = open(&mut d, SEED_ID).unwrap();
        let id = j.id();
        for e in events_small(10) {
            j.append(&mut d, &e).unwrap();
        }
        let next = j.next();
        // The block of the newest segment and the end of its records.
        let blk = (1..=3u32).find(|&b| d.peek(b, 0, 3) == b"MKJ").unwrap();
        let used = d.peek(blk, 0, BLOCK as usize);
        let end = (used.iter().rposition(|&x| x != 0xff).unwrap() as u32 + 1).div_ceil(4) * 4;
        // A record header for the next sequence, length 40, junk after it.
        let mut torn = vec![0x5au8; 40];
        torn[..2].copy_from_slice(&40u16.to_le_bytes());
        torn[2..6].copy_from_slice(&next.to_le_bytes());
        d.poke(blk, end, &torn);
        if far {
            d.poke(blk, end + 40 + 200, &[0u8; 4]);
        }
        d.reboot();
        (open(&mut d, SEED_ID2).unwrap(), id, next)
    };
    let (j, id, next) = build(false);
    assert_eq!(
        (j.id(), j.next()),
        (id, next),
        "one torn record is kept out"
    );
    let (j, id, _) = build(true);
    assert_ne!(j.id(), id, "junk past the torn record is damage");
}

/// Two segments with the same first sequence and as many records each: the
/// lower-numbered block stays.
#[test]
fn same_first_equal_counts_keeps_the_lower_block() {
    use super::journal::{encode_record, header_bytes};
    let mut d = dev(4);
    let id = 0x0BAD_CAFE;
    for (blk, ev) in [(2u32, b"BBB".as_slice()), (1, b"AAA"), (3, b"CCC")] {
        let mut img = header_bytes(id, 0).to_vec();
        img.extend_from_slice(&encode_record(id, 0, ev));
        while !img.len().is_multiple_of(4) {
            img.push(0xff);
        }
        d.poke(blk, 0, &img);
    }
    let mut j = open(&mut d, SEED_ID).unwrap();
    assert_eq!((j.id(), j.first(), j.next()), (id, 0, 1));
    let mut buf = vec![0u8; MAX_EVENT];
    let n = j.read(&mut d, 0, &mut buf).unwrap().unwrap();
    assert_eq!(&buf[..n], b"AAA");
}

/// The copy-skip byte comparison: two segments starting with the same first
/// sequence but holding records that differ only in their event bytes are
/// not the same copy, so opening copies the newer record forward instead of
/// skipping.
#[test]
fn same_first_different_records_copies_forward() {
    use super::journal::{encode_record, header_bytes};
    let mut d = dev(4);
    let id = 0x0BAD_F00D;
    for (blk, ev) in [(1u32, b"AAA".as_slice()), (2u32, b"BBB")] {
        let mut img = header_bytes(id, 0).to_vec();
        img.extend_from_slice(&encode_record(id, 0, ev));
        while !img.len().is_multiple_of(4) {
            img.push(0xff);
        }
        d.poke(blk, 0, &img);
    }
    let mut j = open(&mut d, SEED_ID).unwrap();
    assert_eq!((j.id(), j.first(), j.next()), (id, 0, 1));
    // Block 1 sorts first on the tie and is the newest; the copy of its
    // record goes into the lowest-numbered dirty block, 2, replacing the
    // different record there.
    assert_eq!(d.peek(1, 0, 3), b"MKJ");
    assert_eq!(d.peek(2, 0, 3), b"MKJ");
    let rec = encode_record(id, 0, b"AAA");
    assert_eq!(d.peek(2, 16, rec.len()), &rec[..]);
    let mut buf = vec![0u8; MAX_EVENT];
    let n = j.read(&mut d, 0, &mut buf).unwrap().unwrap();
    assert_eq!(&buf[..n], b"AAA");
    assert_eq!(d.violations, 0);
}

/// A torn last record can read valid at one boot and decay at the next,
/// after later events went to a new segment. Its copy in that segment keeps
/// everything: nothing acknowledged is dropped.
#[test]
fn last_record_that_decays_after_a_boot_loses_nothing() {
    for (prog, n) in [(4u32, 8usize), (4, 300), (1, 8), (1, 300)] {
        let evs = events_small(n + 5);
        let mut d = dev(prog);
        let mut j = open(&mut d, SEED_ID).unwrap();
        let mut m = Model {
            id: Some(j.id()),
            ..Default::default()
        };
        for e in &evs[..n] {
            let seq = j.append(&mut d, e).unwrap();
            m.acked.insert(seq, e.clone());
        }
        // The newest segment and where its last record ends.
        let mut newest = (0u32, 0u32);
        for b in 1..=3u32 {
            let h = d.peek(b, 0, 16).to_vec();
            if h[..3] == *b"MKJ" {
                let first = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
                if first >= newest.0 {
                    newest = (first, b);
                }
            }
        }
        let used = d.peek(newest.1, 0, BLOCK as usize).to_vec();
        let end = (used.iter().rposition(|&x| x != 0xff).unwrap() as u32 + 1).div_ceil(4) * 4;
        // Boot, append, then the old last record decays.
        d.reboot();
        let mut j = open(&mut d, SEED_ID2).unwrap();
        for e in &evs[n..] {
            let seq = j.append(&mut d, e).unwrap();
            m.acked.insert(seq, e.clone());
        }
        d.flip_bit(newest.1, end - 8, 1);
        let first = j.first();
        check(&mut d, &m, first, &std::format!("prog {prog} n {n}"));
    }
}

/// The case ADR 0039 described: every block in use, the last record read
/// valid at one boot and decays before the next, with nothing appended. The
/// copy made at open keeps next where it was.
#[test]
fn full_ring_last_record_decay_without_append_keeps_next() {
    for prog in [1u32, 4] {
        let mut d = dev(prog);
        let mut j = open(&mut d, SEED_ID).unwrap();
        let evs = events_small(400);
        let mut m = Model {
            id: Some(j.id()),
            ..Default::default()
        };
        for e in &evs {
            let seq = j.append(&mut d, e).unwrap();
            m.acked.insert(seq, e.clone());
        }
        assert!(
            (1..=3u32).all(|b| d.peek(b, 0, 3) == b"MKJ"),
            "all blocks are in use"
        );
        let next = j.next();
        let mut newest = (0u32, 0u32);
        for b in 1..=3u32 {
            let h = d.peek(b, 0, 16).to_vec();
            let first = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
            if first >= newest.0 {
                newest = (first, b);
            }
        }
        let used = d.peek(newest.1, 0, BLOCK as usize).to_vec();
        let end = (used.iter().rposition(|&x| x != 0xff).unwrap() as u32 + 1).div_ceil(4) * 4;
        // Boot 1 reads the last record valid; it decays before boot 2.
        d.reboot();
        let j1 = open(&mut d, SEED_ID2).unwrap();
        assert_eq!(j1.next(), next);
        d.flip_bit(newest.1, end - 8, 1);
        d.reboot();
        let j2 = open(&mut d, SEED_ID2).unwrap();
        assert_eq!((j2.id(), j2.next()), (j1.id(), next), "prog {prog}");
        let first = j1.first();
        check(&mut d, &m, first, "full ring decay");
    }
}

/// A boot loop with nothing appended costs one erase and one eviction at
/// most, in total: the copy of an earlier boot is recognised and not copied
/// again.
#[test]
fn boot_loop_costs_one_erase_and_one_eviction() {
    for (prog, n) in [(4u32, 400usize), (1, 400), (4, 20)] {
        let mut d = dev(prog);
        let mut j = open(&mut d, SEED_ID).unwrap();
        let id = j.id();
        for e in events_small(n) {
            j.append(&mut d, &e).unwrap();
        }
        let (first0, next0) = (j.first(), j.next());
        let mut boundaries = Vec::new();
        for b in REGION.first_block..REGION.first_block + REGION.blocks {
            let h = d.peek(b, 0, 16).to_vec();
            if h[..3] == *b"MKJ" {
                boundaries.push(u32::from_le_bytes([h[8], h[9], h[10], h[11]]));
            }
        }
        // At boot 1 the copy forward can evict only the oldest segment:
        // first may move at most to the next segment boundary, and not at
        // all when any block was free.
        let next_boundary = boundaries.iter().copied().filter(|&f| f > first0).min();
        let max_first = if boundaries.len() == REGION.blocks as usize {
            next_boundary.unwrap_or(first0)
        } else {
            first0
        };
        let erases0: u32 = d.erases.iter().sum();
        let mut firsts = Vec::new();
        for _ in 0..100 {
            d.reboot();
            let j = open(&mut d, SEED_ID2).unwrap();
            assert_eq!((j.id(), j.next()), (id, next0));
            firsts.push(j.first());
        }
        let erases = d.erases.iter().sum::<u32>() - erases0;
        assert!(
            erases <= 1,
            "prog {prog} n {n}: {erases} erases in 100 boots"
        );
        assert!(
            firsts.windows(2).all(|w| w[0] == w[1]),
            "prog {prog} n {n}: first moved after the first boot"
        );
        assert!(firsts[0] >= first0);
        assert!(
            firsts[0] <= max_first,
            "prog {prog} n {n}: first moved from {first0} to {} at boot 1, bound {max_first}",
            firsts[0]
        );
        assert_eq!(d.violations, 0);
    }
}

/// A new segment takes the lowest-numbered block that needs an erase: with
/// blocks 2 and 3 free after a boot, the copy opened at that boot is in 2.
#[test]
fn new_segment_takes_the_lowest_numbered_block() {
    let mut d = dev(4);
    let mut j = open(&mut d, SEED_ID).unwrap();
    for e in events_small(5) {
        j.append(&mut d, &e).unwrap();
    }
    assert_eq!(d.peek(1, 0, 3), b"MKJ");
    d.reboot();
    let _ = open(&mut d, SEED_ID2).unwrap();
    assert_eq!(d.peek(2, 0, 3), b"MKJ", "the copy is in block 2");
    assert_ne!(d.peek(3, 0, 3), b"MKJ", "block 3 is untouched");
}

/// A journal whose headers cannot be read is still reset: reads fail, the
/// erases and the new header go through, and the next open is a new journal.
#[test]
fn reset_works_when_every_read_fails() {
    let mut base = dev_seeded(4, SEED_DEV);
    let mut m = Model::default();
    let (_, done) = run(&mut base, &events(30), &mut m);
    assert!(done);
    let old_id = m.id.unwrap();
    base.fail_reads_all = true;
    NorJournal::reset(&mut base, REGION, &mut Xs(SEED_ID2)).unwrap();
    base.fail_reads_all = false;
    base.reboot();
    let mut j = open(&mut base, SEED_ID2).unwrap();
    assert_ne!(j.id(), old_id);
    assert_eq!((j.first(), j.next()), (0, 0));
    assert_eq!(j.append(&mut base, b"after").unwrap(), 0);
    assert_eq!(base.violations, 0);
}

/// The newest segment sits in each block in turn, so the order of the
/// erases is tested: a reset that erased block 1 first would bring the old
/// ID back with a lower next when the newest segment is in block 1.
#[test]
fn reset_survives_a_cut_at_every_step_whichever_block_is_newest() {
    let mut r = Xs(SEED_RESTART);
    for n in [60usize, 90, 120, 150] {
        for _ in 0..24 {
            let seed = r.next_u64();
            for reads in [0u8, 2] {
                restart_sweep(4, seed, events_small(n), true, reads);
            }
        }
    }
}

/// The first block a reset erases is one with no readable header, else the
/// oldest segment's, and it is given the new header before any other block
/// is touched.
#[test]
fn reset_erases_the_oldest_segment_first() {
    for n in [60usize, 90, 120, 150] {
        let mut base = dev_seeded(4, SEED_DEV);
        let mut m = Model::default();
        let (_, done) = run(&mut base, &events_small(n), &mut m);
        assert!(done);
        base.reboot();
        let mut oldest = None;
        let mut headerless = None;
        for b in 1..=3u32 {
            let h = base.peek(b, 0, 16).to_vec();
            if h[..3] != *b"MKJ" {
                headerless.get_or_insert((b, 0));
            } else {
                let first = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
                if oldest.is_none_or(|(_, f)| (first.wrapping_sub(f) as i32) < 0) {
                    oldest = Some((b, first));
                }
            }
        }
        let (oldest, _) = headerless.or(oldest).unwrap();
        let before = base.erases.clone();
        // Step 1 is the first erase, step 2 the header, step 3 its sync.
        base.arm(3, CutMode::After);
        assert!(NorJournal::reset(&mut base, REGION, &mut Xs(SEED_ID2)).is_err());
        for b in 1..=3u32 {
            let want = before[b as usize] + u32::from(b == oldest);
            assert_eq!(base.erases[b as usize], want, "n {n} block {b}");
        }
    }
}

/// Review reproduction: events are appended after the open, one header read
/// fails, power fails after the first erase of the reset,
/// and the next boot reads fine. Erasing the unreadable block first brought
/// the old ID back with a lower next sequence.
#[test]
fn reset_with_unreadable_headers_never_brings_back_a_lower_next() {
    for n in [60usize, 90, 120] {
        for reads in [2u8] {
            for seed in [SEED_DEV, SEED_ID, SEED_RESTART] {
                let mut base = dev_seeded(4, seed);
                let mut m = Model::default();
                let (_, done) = run(&mut base, &events_small(n), &mut m);
                assert!(done);
                let old_id = m.id.unwrap();
                let mut j = open(&mut base, SEED_ID2).unwrap();
                for e in events_small(5) {
                    let sq = j.append(&mut base, &e).unwrap();
                    m.acked.insert(sq, e);
                }
                let old_next = j.next();
                base.fail_reads = u32::from(reads) - 1;
                base.arm(1, CutMode::After);
                let _ = NorJournal::reset(&mut base, REGION, &mut Xs(SEED_ID2));
                base.fail_reads_all = false;
                base.fail_reads = 0;
                base.reboot();
                let j2 = open(&mut base, SEED_ID2).unwrap();
                if j2.id() == old_id {
                    assert!(
                        j2.next() >= old_next,
                        "n {n} reads {reads}: next {}",
                        j2.next()
                    );
                } else {
                    assert_eq!(j2.next(), 0);
                }
            }
        }
    }
}

/// Two newest segments share a first sequence (a retried first append, which
/// recovery accepts: the one with more records stays). With the older
/// segment's header unreadable, a reset that treated both as the oldest
/// erased the one with more records first, and a cut then gave the old ID
/// back with next 6 instead of 8.
#[test]
fn reset_never_erases_a_segment_sharing_the_newest_first_first() {
    use super::journal::{encode_record, header_bytes};
    let id = 0x0BAD_CAFE;
    let image = |first: u32, seqs: core::ops::Range<u32>| {
        let mut img = header_bytes(id, first).to_vec();
        for sq in seqs {
            img.extend_from_slice(&encode_record(id, sq, b"event"));
            while !img.len().is_multiple_of(4) {
                img.push(0xff);
            }
        }
        img
    };
    for cut in [CutMode::Before, CutMode::Torn, CutMode::After] {
        let mut d = dev(4);
        d.poke(1, 0, &image(0, 0..5));
        d.poke(2, 0, &image(5, 5..8));
        d.poke(3, 0, &image(5, 5..6));
        let before = open(&mut d.clone(), SEED_ID).unwrap();
        assert_eq!((before.id(), before.next()), (id, 8));
        // Block 1's header does not read during the reset.
        d.fail_reads = 1;
        d.arm(1, cut);
        let _ = NorJournal::reset(&mut d, REGION, &mut Xs(SEED_ID2));
        d.fail_reads = 0;
        d.reboot();
        let j = open(&mut d, SEED_ID2).unwrap();
        if j.id() == id {
            assert!(j.next() >= 8, "{cut:?}: old ID, next {}", j.next());
        } else {
            assert_eq!(j.next(), 0);
        }
    }
}

// ---- the reset-pending marker (spec #358) ----

/// The marker outside the journal region, with the faults a platform can
/// have. Each write is atomic: a cut leaves the flag as it was (before) or
/// as written (after), and the process is dead from then on.
#[derive(Clone, Default)]
struct Flag {
    on: bool,
    writes: u32,
    cut: Option<(u32, bool)>,
    dead: bool,
    /// Power went at the write that sets the flag, before any erase.
    killed: bool,
    fail_get: bool,
    fail_set: bool,
    fail_clear: bool,
    notes: Vec<ResetNote>,
}

impl ResetMarker for Flag {
    fn note(&mut self, what: ResetNote) {
        self.notes.push(what);
    }
    fn pending(&mut self) -> Result<bool, ()> {
        if self.fail_get { Err(()) } else { Ok(self.on) }
    }
    fn set(&mut self, on: bool) -> Result<(), ()> {
        if self.dead || (on && self.fail_set) || (!on && self.fail_clear) {
            return Err(());
        }
        self.writes += 1;
        if let Some((k, after)) = self.cut
            && self.writes == k
        {
            self.dead = true;
            self.killed = on;
            if after {
                self.on = on;
            }
            return Err(());
        }
        self.on = on;
        Ok(())
    }
}

impl Flag {
    /// Power returns: the flag holds what it holds.
    fn reboot(&mut self) {
        self.cut = None;
        self.dead = false;
        self.killed = false;
        self.writes = 0;
    }
}

#[derive(Clone, Copy, Debug)]
enum Cut {
    Dev(u64, CutMode),
    Flag(u32, bool),
}

/// One boot (`open_marked`) or one marked reset, with `cut` armed.
fn attempt(d: &mut SimDev, f: &mut Flag, cut: Option<Cut>, boot: bool) -> Result<(), ()> {
    match cut {
        Some(Cut::Dev(k, mode)) => d.arm(k, mode),
        Some(Cut::Flag(k, after)) => f.cut = Some((k, after)),
        None => {}
    }
    let mut rng = Xs(SEED_ID2);
    let before = d.clone();
    let r = if boot {
        NorJournal::open_marked(d, REGION, &mut rng, f).map(|_| ())
    } else {
        NorJournal::reset_marked(d, REGION, &mut rng, f).map(|_| ())
    };
    if f.killed {
        // Power went at the set, ahead of every erase: nothing after it ran.
        *d = before;
        return Err(());
    }
    r
}

/// Every cut an attempt can take: each device step in each mode, and each
/// marker write before and after it lands.
fn cuts_of(d: &SimDev, f: &Flag, boot: bool) -> Vec<Cut> {
    let mut dry = d.clone();
    let mut fd = f.clone();
    fd.writes = 0;
    dry.arm(u64::MAX, CutMode::Before);
    let _ = attempt(&mut dry, &mut fd, None, boot);
    let mut v = Vec::new();
    for k in 1..=dry.steps() {
        for mode in MODES {
            v.push(Cut::Dev(k, mode));
        }
    }
    for k in 1..=fd.writes {
        v.push(Cut::Flag(k, false));
        v.push(Cut::Flag(k, true));
    }
    v
}

/// A journal history on `base` and what a boot may find afterwards.
struct History {
    old_id: u32,
    old_next: u32,
    acked: BTreeMap<u32, Vec<u8>>,
}

fn history(prog: u32, seed: u64, evs: Vec<Vec<u8>>) -> (SimDev, History) {
    let mut base = dev_seeded(prog, seed);
    let mut m = Model::default();
    let (_, done) = run(&mut base, &evs, &mut m);
    assert!(done);
    let old_id = m.id.unwrap();
    let mut j = open(&mut base, SEED_ID2).unwrap();
    for e in events_small(7) {
        let sq = j.append(&mut base, &e).unwrap();
        m.acked.insert(sq, e);
    }
    let old_next = j.next();
    (
        base,
        History {
            old_id,
            old_next,
            acked: m.acked,
        },
    )
}

/// The final boot with everything working: the flag ends clear and the
/// journal is the old one whole (the reset never started) or a new one from
/// 0; never the old ID with a lower next.
fn boot_and_verify(mut d: SimDev, mut f: Flag, h: &History, what: &str) {
    d.reboot();
    f.reboot();
    let mut rng = Xs(SEED_ID2);
    let mut j = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f)
        .unwrap_or_else(|_| panic!("{what}: boot failed"));
    assert!(!f.on, "{what}: flag left set after a boot");
    if j.id() == h.old_id {
        assert!(j.next() >= h.old_next, "{what}: old ID, next {}", j.next());
        let mut buf = vec![0u8; MAX_EVENT];
        for (&sq, bytes) in &h.acked {
            if sq < j.first() {
                continue;
            }
            let n = j.read(&mut d, sq, &mut buf).unwrap().unwrap();
            assert_eq!(&buf[..n], &bytes[..], "{what}");
        }
    } else {
        assert_eq!(j.next(), 0, "{what}: a new journal starts at 0");
    }
    let sq = j.append(&mut d, b"after").unwrap();
    assert_eq!(sq, j.next() - 1, "{what}");
    assert_eq!(d.violations, 0, "{what}");
    d.reboot();
    let j2 = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_eq!((j2.id(), j2.next()), (j.id(), j.next()), "{what}: stable");
}

/// The case spec #358 describes: every header read fails during the reset,
/// power fails at every step of it and of the marker set and clear, reads
/// recover at the next boot; then the same again with the reads still
/// failing and a second cut in the boot's rerun. Whatever happens, the
/// final boot never brings back the old ID with a lower next.
fn marker_sweep(prog: u32, seed: u64, n: usize) {
    let (mut base, h) = history(prog, seed, events_small(n));
    base.fail_reads_all = true;
    let f0 = Flag::default();
    for cut1 in cuts_of(&base, &f0, false) {
        let (mut d1, mut f1) = (base.clone(), f0.clone());
        let r = attempt(&mut d1, &mut f1, Some(cut1), false);
        let what = std::format!("prog {prog} n {n} first {cut1:?}");
        // A cut at the clear (the last marker write, after the device is
        // done) leaves the reset complete.
        if matches!(cut1, Cut::Flag(2, _)) {
            assert!(r.is_ok(), "{what}");
        } else {
            assert!(r.is_err(), "{what}");
        }
        d1.reboot();
        f1.reboot();
        boot_and_verify(d1.clone(), f1.clone(), &h, &what);
        // The boot after the cut, reads still failing, cut again.
        d1.fail_reads_all = true;
        for cut2 in cuts_of(&d1, &f1, true).into_iter().map(Some).chain([None]) {
            let (mut d2, mut f2) = (d1.clone(), f1.clone());
            let _ = attempt(&mut d2, &mut f2, cut2, true);
            boot_and_verify(d2, f2, &h, &std::format!("{what} then {cut2:?}"));
        }
    }
}

#[test]
fn marked_reset_with_every_read_failing_survives_a_cut_at_every_step() {
    let mut r = Xs(SEED_RESTART);
    for n in [60usize, 90, 120, 150] {
        for _ in 0..3 {
            let seed = r.next_u64();
            marker_sweep(4, seed, n);
        }
    }
    marker_sweep(1, SEED_DEV, 90);
}

/// The test above can fail: without the marker the same cut brings the old
/// ID back with a lower next in some of the states (spec #358).
#[test]
fn unmarked_reset_with_every_read_failing_has_the_residual() {
    let mut r = Xs(SEED_RESTART);
    let mut bad = 0;
    let mut states = 0;
    for n in [60usize, 90, 120, 150] {
        for _ in 0..6 {
            let (mut base, h) = history(4, r.next_u64(), events_small(n));
            base.fail_reads_all = true;
            for mode in MODES {
                for k in 1..=3u64 {
                    let mut d = base.clone();
                    d.arm(k, mode);
                    let _ = NorJournal::reset(&mut d, REGION, &mut Xs(SEED_ID2));
                    d.reboot();
                    let j = open(&mut d, SEED_ID2).unwrap();
                    states += 1;
                    if j.id() == h.old_id && j.next() < h.old_next {
                        bad += 1;
                    }
                }
            }
        }
    }
    assert!(bad > 0, "no bad state in {states}");
}

/// A boot with the flag set reruns the reset before it reads anything: the
/// journal on the device is replaced even though it is perfectly readable.
#[test]
fn a_boot_with_the_flag_set_reruns_the_reset_first() {
    let (mut d, h) = history(4, SEED_DEV, events_small(90));
    let mut f = Flag {
        on: true,
        ..Flag::default()
    };
    let mut rng = Xs(SEED_ID2);
    let j = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert!(!f.on);
    assert_ne!(j.id(), h.old_id);
    assert_eq!((j.first(), j.next()), (0, 0));
    // The flag clear: the same journal comes back.
    let (mut d, h) = history(4, SEED_DEV, events_small(90));
    let mut f = Flag::default();
    let j = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_eq!((j.id(), j.next()), (h.old_id, h.old_next));
    // A boot reads the flag before any header: with reads failing and the
    // flag set, the reset still goes through and no read error is raised
    // until the open that follows it.
    let (mut d, h) = history(4, SEED_DEV, events_small(90));
    let mut f = Flag {
        on: true,
        ..Flag::default()
    };
    d.fail_reads_all = true;
    let r = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f);
    assert!(r.is_err(), "the open after the reset cannot read");
    assert!(!f.on, "the reset finished and cleared the flag");
    d.reboot();
    let j = open(&mut d, SEED_ID2).unwrap();
    assert_ne!(j.id(), h.old_id);
    assert_eq!(j.next(), 0);
}

/// Marker calls that fail, each worked around and noted. A flag that cannot
/// be set: the reset runs without it and finishes. One that cannot be
/// cleared: the reset stands, `Ok(false)` says so, the next open repeats it
/// and notes it again. One that cannot be read counts as pending.
#[test]
fn marker_failures_are_worked_around_and_noted() {
    let (base, h) = history(4, SEED_DEV, events_small(90));
    let mut rng = Xs(SEED_ID2);

    let (mut d, mut f) = (
        base.clone(),
        Flag {
            fail_set: true,
            ..Flag::default()
        },
    );
    assert_eq!(
        NorJournal::reset_marked(&mut d, REGION, &mut rng, &mut f),
        Ok(true)
    );
    assert_eq!(f.notes, [ResetNote::SetFailed]);
    assert!(!f.on);
    let j = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_ne!(j.id(), h.old_id);
    assert_eq!(j.next(), 0);

    let (mut d, mut f) = (
        base.clone(),
        Flag {
            fail_clear: true,
            ..Flag::default()
        },
    );
    assert_eq!(
        NorJournal::reset_marked(&mut d, REGION, &mut rng, &mut f),
        Ok(false)
    );
    assert_eq!(f.notes, [ResetNote::ClearFailed]);
    assert!(f.on);
    let j1 = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_ne!(j1.id(), h.old_id);
    assert!(f.on, "still cannot clear");
    assert_eq!(f.notes, [ResetNote::ClearFailed; 2], "noted at every boot");
    f.fail_clear = false;
    let j2 = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_ne!(
        j2.id(),
        j1.id(),
        "the reset is repeated while the flag is set"
    );
    assert!(!f.on);
    let j3 = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_eq!(j3.id(), j2.id());

    let (mut d, mut f) = (
        base.clone(),
        Flag {
            fail_get: true,
            ..Flag::default()
        },
    );
    let j = NorJournal::open_marked(&mut d, REGION, &mut rng, &mut f).unwrap();
    assert_eq!(f.notes, [ResetNote::ReadFailed]);
    assert_ne!(j.id(), h.old_id, "an unreadable flag is taken as pending");
    assert!(!f.on);
}

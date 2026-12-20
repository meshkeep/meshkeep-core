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
use super::journal_nor::{NorJournal, NorRegion};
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
    let mut j = open(d, SEED_ID2).unwrap_or_else(|_| panic!("{what}: open failed"));
    let (first, next) = (j.first(), j.next());
    let mut buf = vec![0u8; MAX_EVENT];
    if let Some(&last) = model.acked.keys().next_back() {
        assert_eq!(Some(j.id()), model.id, "{what}: same journal ID");
        assert!(next > last, "{what}: next {next} reuses acked {last}");
        assert!(
            first <= first_bound,
            "{what}: first {first} past bound {first_bound}: acknowledged events dropped"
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
    let j2 = open(&mut d, SEED_ID2).unwrap();
    assert_eq!((j2.id(), j2.first(), j2.next()), (id, f, n));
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
        let jr = open(&mut base, SEED_ID2).unwrap();
        assert_eq!((jr.id(), jr.next()), (old_id, old_next));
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
        restart_sweep(prog, seed, events(30));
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
        restart_sweep(4, seed, events_small(110));
    }
}

fn restart_sweep(prog: u32, seed: u64, evs: Vec<Vec<u8>>) {
    let mut base = dev_seeded(prog, seed);
    let mut m = Model::default();
    let (_, done) = run(&mut base, &evs, &mut m);
    assert!(done);
    let old_id = m.id.unwrap();
    let old_next = *m.acked.keys().next_back().unwrap() + 1;
    let jb = open(&mut base, SEED_ID2).unwrap();
    let new_id = old_id ^ 0x1234_5678;
    let mut dry = base.clone();
    dry.arm(u64::MAX, CutMode::Before);
    let mut jd = jb.clone();
    jd.restart(&mut dry, new_id).unwrap();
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
            assert!(j.restart(&mut d, new_id).is_err(), "cut {k} {mode:?}");
            let what = std::format!("restart prog {prog} cut {k} {mode:?}");
            verify(d.clone(), &what);
            if mode != CutMode::Before {
                continue;
            }
            // The erase that was due next is torn: only the end of a block
            // is erased, so a header and the leading records survive.
            let mut after = base.clone();
            after.arm(k, CutMode::After);
            let _ = jb.clone().restart(&mut after, new_id);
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

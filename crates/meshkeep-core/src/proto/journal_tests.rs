//! Journal tests on a memory store that can fail or lose power at any call
//! and tear an append at any byte. Seeds are fixed constants chosen before
//! the tests.

extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use rand_core::RngCore;

use super::journal::*;
use crate::depot::blockstore::crc32;

const SEED_JOURNAL: u64 = 0x1111_2222_3333_4444;
const SEED_REOPEN: u64 = 0x9999_8888_7777_6666;
const SEED_SIZE: u64 = 0x0F0F_0F0F_1234_5678;
const SEED_APPEND: u64 = 0xA5A5_5A5A_1234_5678;
const SEED_ROTATE: u64 = 0x0BAD_F00D_CAFE_BABE;
const SEED_LARGE: u64 = 0x1357_9BDF_2468_ACE0;
const SEED_FAIL: u64 = 0x55AA_33CC_77EE_1199;
const SEED_FAIL_ROT: u64 = 0x1234_ABCD_5678_EF90;
const SEED_CUT_NORMAL: u64 = 0xCAFE_D00D_0BAD_BEEF;
const SEED_CUT_ROTATE: u64 = 0xDEAD_BEEF_0BAD_F00D;

const SIZE: u32 = MIN_SIZE;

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
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

struct FixedRng {
    vals: Vec<u32>,
    next: usize,
}

impl FixedRng {
    fn new(vals: Vec<u32>) -> Self {
        Self { vals, next: 0 }
    }
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let v = self.vals[self.next % self.vals.len()];
        self.next += 1;
        v
    }
    fn next_u64(&mut self) -> u64 {
        u64::from(self.next_u32())
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CutMode {
    /// The call does nothing, then power fails.
    Before,
    /// The call completes, then power fails before the caller sees it.
    After,
    /// An append writes this many bytes, then power fails.
    Tear(usize),
}

#[derive(Clone, Copy, Debug)]
struct Cut {
    call: u64,
    mode: CutMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Len(u8),
    Read(u8, u32, usize),
    Append(u8, usize),
    Reset(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailMode {
    /// The call changes nothing.
    Atomic,
    /// An append writes this many bytes, then returns an error.
    Partial(usize),
}

enum Act {
    Run,
    Fail(FailMode),
    Cut(CutMode),
}

#[derive(Clone)]
struct MemJournal {
    files: [Vec<u8>; 2],
    calls: u64,
    fail_at: Option<(u64, FailMode)>,
    cut: Option<Cut>,
    dead: bool,
    ops: Vec<Op>,
}

impl MemJournal {
    fn new() -> Self {
        Self {
            files: [Vec::new(), Vec::new()],
            calls: 0,
            fail_at: None,
            cut: None,
            dead: false,
            ops: Vec::new(),
        }
    }

    fn clone_files(files: &[Vec<u8>; 2]) -> Self {
        let mut m = Self::new();
        m.files = files.clone();
        m
    }

    fn tick(&mut self, op: Op) -> Act {
        if self.dead {
            return Act::Fail(FailMode::Atomic);
        }
        self.calls += 1;
        self.ops.push(op);
        if let Some((at, mode)) = self.fail_at
            && at == self.calls
        {
            self.fail_at = None;
            return Act::Fail(mode);
        }
        if let Some(c) = self.cut
            && c.call == self.calls
        {
            return Act::Cut(c.mode);
        }
        Act::Run
    }

    fn arm_fail(&mut self, at: u64) {
        self.calls = 0;
        self.fail_at = Some((at, FailMode::Atomic));
        self.cut = None;
        self.dead = false;
    }

    fn arm_partial_fail(&mut self, at: u64, bytes: usize) {
        self.calls = 0;
        self.fail_at = Some((at, FailMode::Partial(bytes)));
        self.cut = None;
        self.dead = false;
    }

    fn arm_cut(&mut self, at: u64, mode: CutMode) {
        self.calls = 0;
        self.cut = Some(Cut { call: at, mode });
        self.fail_at = None;
        self.dead = false;
    }

    fn trace_reset(&mut self) {
        self.calls = 0;
        self.ops.clear();
        self.fail_at = None;
        self.cut = None;
        self.dead = false;
    }

    fn power_on(&mut self) {
        self.dead = false;
        self.calls = 0;
        self.fail_at = None;
        self.cut = None;
    }
}

impl JournalStore for MemJournal {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        if file > 1 {
            return Err(());
        }
        let act = self.tick(Op::Len(file));
        match act {
            Act::Run => Ok(self.files[usize::from(file)].len() as u32),
            Act::Fail(_) => Err(()),
            Act::Cut(_) => {
                self.dead = true;
                Err(())
            }
        }
    }

    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        if file > 1 {
            return Err(());
        }
        let act = self.tick(Op::Read(file, off, buf.len()));
        match act {
            Act::Run => {}
            Act::Fail(_) => return Err(()),
            Act::Cut(_) => {
                self.dead = true;
                return Err(());
            }
        }
        let fi = usize::from(file);
        let start = off as usize;
        let end = start.checked_add(buf.len()).ok_or(())?;
        if end > self.files[fi].len() {
            return Err(());
        }
        buf.copy_from_slice(&self.files[fi][start..end]);
        Ok(())
    }

    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        if file > 1 {
            return Err(());
        }
        let fi = usize::from(file);
        let act = self.tick(Op::Append(file, bytes.len()));
        match act {
            Act::Fail(FailMode::Atomic) => return Err(()),
            Act::Fail(FailMode::Partial(n)) => {
                let n = n.min(bytes.len());
                self.files[fi].extend_from_slice(&bytes[..n]);
                return Err(());
            }
            Act::Cut(CutMode::Before) => {
                self.dead = true;
                return Err(());
            }
            Act::Cut(CutMode::Tear(n)) => {
                let n = n.min(bytes.len());
                self.files[fi].extend_from_slice(&bytes[..n]);
                self.dead = true;
                return Err(());
            }
            Act::Cut(CutMode::After) => {
                self.files[fi].extend_from_slice(bytes);
                self.dead = true;
                return Err(());
            }
            Act::Run => {}
        }
        self.files[fi].extend_from_slice(bytes);
        Ok(())
    }

    fn reset(&mut self, file: u8) -> Result<(), ()> {
        if file > 1 {
            return Err(());
        }
        let fi = usize::from(file);
        let act = self.tick(Op::Reset(file));
        match act {
            Act::Fail(_) => return Err(()),
            Act::Cut(CutMode::Before) | Act::Cut(CutMode::Tear(_)) => {
                self.dead = true;
                return Err(());
            }
            Act::Cut(CutMode::After) => {
                self.files[fi].clear();
                self.dead = true;
                return Err(());
            }
            Act::Run => {}
        }
        self.files[fi].clear();
        Ok(())
    }
}

fn event_bytes(seq: u32, len: usize) -> Vec<u8> {
    let mut ev = vec![(seq as u8) ^ 0x5A; len];
    if len >= 4 {
        ev[..4].copy_from_slice(&seq.to_le_bytes());
    }
    if len >= 8 {
        ev[len - 4..].copy_from_slice(&seq.wrapping_mul(0x9E37_79B9).to_le_bytes());
    }
    ev
}

fn open_fresh(store: &mut MemJournal, seed: u64, size: u32) -> Journal {
    let mut rng = Xs(seed);
    Journal::open(store, size, &mut rng).unwrap()
}

#[test]
fn format_matches_spec() {
    let mut store = MemJournal::new();
    let mut rng = Xs(SEED_JOURNAL);
    let mut j = Journal::open(&mut store, SIZE, &mut rng).unwrap();
    let id = j.id();
    assert_eq!(id, 0xB494_B3CC);
    assert_eq!(j.first(), 0);
    assert_eq!(j.next(), 0);
    assert!(!j.fault());
    for file in 0..2 {
        let h = &store.files[file];
        assert_eq!(h.len(), HEADER_LEN as usize);
        assert_eq!(&h[..3], b"MKJ");
        assert_eq!(h[3], 1);
        assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()), id);
        assert_eq!(u32::from_le_bytes(h[8..12].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(h[12..16].try_into().unwrap()),
            crc32(&h[..12])
        );
    }
    let ev = b"hello";
    assert_eq!(j.append(&mut store, ev).unwrap(), 0);
    assert_eq!(j.next(), 1);
    let rec = &store.files[0][HEADER_LEN as usize..];
    let l = u16::from_le_bytes([rec[0], rec[1]]) as usize;
    assert_eq!(l, RECORD_OVERHEAD as usize + ev.len());
    assert_eq!(l, rec.len());
    assert_eq!(u32::from_le_bytes(rec[2..6].try_into().unwrap()), 0);
    assert_eq!(&rec[6..6 + ev.len()], ev);
    let mut crc_input = Vec::new();
    crc_input.extend_from_slice(&id.to_le_bytes());
    crc_input.extend_from_slice(&rec[..l - 4]);
    assert_eq!(
        u32::from_le_bytes(rec[l - 4..l].try_into().unwrap()),
        crc32(&crc_input)
    );
    // Header plus the "hello" record, checked against Python zlib.crc32.
    const ZLIB_VECTOR: [u8; 31] = [
        0x4d, 0x4b, 0x4a, 0x01, 0xcc, 0xb3, 0x94, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x34, 0x90, 0xb7,
        0xe1, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0xd5, 0x81, 0x68,
        0x82,
    ];
    assert_eq!(store.files[0].as_slice(), &ZLIB_VECTOR[..]);
    let mut out = [0u8; 16];
    assert_eq!(j.read(&mut store, 0, &mut out).unwrap(), Some(ev.len()));
    assert_eq!(&out[..ev.len()], ev);

    let mut j2 = Journal::open(&mut store, SIZE, &mut rng).unwrap();
    assert_eq!(j2.id(), id);
    assert_eq!(j2.first(), 0);
    assert_eq!(j2.next(), 1);
    let n = j2.read(&mut store, 0, &mut out).unwrap().unwrap();
    assert_eq!(&out[..n], ev);
}

#[test]
fn append_read_1000_events_across_rotations() {
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_APPEND, SIZE);
    let mut events: Vec<Vec<u8>> = Vec::new();
    let mut out = vec![0u8; MAX_EVENT];
    let mut rotations = 0u32;
    let mut last_first = j.first();
    for i in 0..1000u32 {
        let len = 1 + (i as usize % 57);
        let ev = event_bytes(i, len);
        let seq = j.append(&mut store, &ev).unwrap();
        assert_eq!(seq, i);
        let n = j.read(&mut store, seq, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &ev[..]);
        events.push(ev);
        if j.first() != last_first {
            rotations += 1;
            last_first = j.first();
        }
        if i % 97 == 0 {
            let first = j.first();
            let next = j.next();
            for s in first..next {
                let n = j.read(&mut store, s, &mut out).unwrap().unwrap();
                assert_eq!(&out[..n], &events[s as usize][..]);
            }
        }
        for file in 0..2 {
            assert!(store.files[file].len() as u32 <= SIZE / 2);
        }
    }
    assert!(rotations >= 20, "only {rotations} rotations");
    assert_eq!(j.next(), 1000);
    let first = j.first();
    let next = j.next();
    assert!(first > 0);
    for s in first..next {
        let n = j.read(&mut store, s, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &events[s as usize][..]);
    }
    assert_eq!(j.read(&mut store, first - 1, &mut out).unwrap(), None);
    assert_eq!(j.read(&mut store, next, &mut out).unwrap(), None);
    assert_eq!(j.read(&mut store, u32::MAX, &mut out).unwrap(), None);
}

#[test]
fn first_moves_by_whole_files() {
    let ev = event_bytes(0, 20);
    let rec_len = ev.len() as u32 + RECORD_OVERHEAD;
    let per_file = (SIZE / 2 - HEADER_LEN) / rec_len;
    assert_eq!(per_file, 34);
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_ROTATE, SIZE);
    let mut firsts = Vec::new();
    let mut out = [0u8; 64];
    for i in 0..(per_file * 4) {
        let ev = event_bytes(i, 20);
        assert_eq!(j.append(&mut store, &ev).unwrap(), i);
        let expected = if i < 2 * per_file {
            0
        } else {
            ((i - per_file) / per_file) * per_file
        };
        assert_eq!(j.first(), expected, "after {i}");
        if firsts.last() != Some(&j.first()) {
            firsts.push(j.first());
        }
        assert_eq!(j.read(&mut store, i, &mut out).unwrap(), Some(20));
    }
    assert_eq!(firsts, vec![0, 34, 68]);
    assert_eq!(j.next(), per_file * 4);
    assert_eq!(j.first(), 68);
    assert_eq!(j.read(&mut store, 33, &mut out).unwrap(), None);
    assert_eq!(j.read(&mut store, 34, &mut out).unwrap(), None);
    assert_eq!(j.read(&mut store, 67, &mut out).unwrap(), None);
    assert_eq!(j.read(&mut store, 68, &mut out).unwrap(), Some(20));
    assert_eq!(j.read(&mut store, 101, &mut out).unwrap(), Some(20));
    assert_eq!(j.read(&mut store, 135, &mut out).unwrap(), Some(20));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// The old journal is recovered and the new append is not present.
    Old,
    /// A complete record landed before the cut: the old journal is
    /// recovered and the new event is present though never acknowledged.
    OldWithNew,
    /// The journal is replaced with a new ID and no sequences.
    New,
}

#[allow(clippy::too_many_arguments)]
fn check_cut_result(
    store: &mut MemJournal,
    old_id: u32,
    old_next: u32,
    acked: &[(u32, Vec<u8>)],
    new_seq: u32,
    new_ev: &[u8],
    expected_new_id: u32,
    outcome: Outcome,
) {
    store.power_on();
    let mut rng = Xs(SEED_REOPEN);
    let mut j = Journal::open(store, SIZE, &mut rng).unwrap();
    let mut out = vec![0u8; MAX_EVENT];
    match outcome {
        Outcome::Old => {
            assert_eq!(j.id(), old_id);
            let first_kept = acked.first().map_or(0, |(s, _)| *s);
            assert_eq!(j.first(), first_kept);
            assert_eq!(j.next(), old_next);
            if first_kept > 0 {
                assert_eq!(j.read(store, first_kept - 1, &mut out).unwrap(), None);
            }
            for (seq, ev) in acked {
                let n = j
                    .read(store, *seq, &mut out)
                    .unwrap()
                    .expect("acknowledged sequence missing");
                assert_eq!(&out[..n], &ev[..], "sequence {seq} changed");
            }
            assert_eq!(j.read(store, new_seq, &mut out).unwrap(), None);
        }
        Outcome::OldWithNew => {
            assert_eq!(j.id(), old_id);
            let first_kept = acked.first().map_or(0, |(s, _)| *s);
            assert_eq!(j.first(), first_kept);
            assert_eq!(j.next(), old_next + 1);
            if first_kept > 0 {
                assert_eq!(j.read(store, first_kept - 1, &mut out).unwrap(), None);
            }
            for (seq, ev) in acked {
                let n = j
                    .read(store, *seq, &mut out)
                    .unwrap()
                    .expect("acknowledged sequence missing");
                assert_eq!(&out[..n], &ev[..], "sequence {seq} changed");
            }
            let n = j
                .read(store, new_seq, &mut out)
                .unwrap()
                .expect("complete unacknowledged record missing");
            assert_eq!(&out[..n], new_ev);
        }
        Outcome::New => {
            assert_new_journal(
                &mut j,
                store,
                &mut out,
                acked,
                new_seq,
                old_id,
                expected_new_id,
            );
        }
    }
}

fn assert_new_journal(
    j: &mut Journal,
    store: &mut MemJournal,
    out: &mut [u8],
    acked: &[(u32, Vec<u8>)],
    new_seq: u32,
    old_id: u32,
    expected_new_id: u32,
) {
    assert_eq!(j.id(), expected_new_id);
    assert_ne!(j.id(), old_id);
    assert_eq!(j.first(), 0);
    assert_eq!(j.next(), 0);
    for (seq, _) in acked {
        assert_eq!(j.read(store, *seq, out).unwrap(), None);
    }
    assert_eq!(j.read(store, new_seq, out).unwrap(), None);
}

#[allow(clippy::too_many_arguments)]
fn run_rotation_cut_sweep(
    label: &str,
    base_files: &[Vec<u8>; 2],
    other_file: u8,
    old_id: u32,
    old_next: u32,
    acked_all: &[(u32, Vec<u8>)],
    surviving: &[(u32, Vec<u8>)],
    new_seq: u32,
    new_ev: &[u8],
    expected_new_id: u32,
    header_len: usize,
    rec_len: usize,
) -> usize {
    let mut trace = MemJournal::clone_files(base_files);
    let mut trng = Xs(SEED_SIZE);
    let mut tj = Journal::open(&mut trace, SIZE, &mut trng).unwrap();
    assert_eq!(tj.id(), old_id);
    trace.trace_reset();
    assert_eq!(tj.append(&mut trace, new_ev).unwrap(), new_seq);
    assert_eq!(
        trace.ops,
        vec![
            Op::Reset(other_file),
            Op::Append(other_file, header_len),
            Op::Append(other_file, rec_len),
        ]
    );
    let mut points = 0usize;
    for (mode, outcome) in [
        (CutMode::Before, Outcome::Old),
        (CutMode::After, Outcome::New),
    ] {
        let mut s = MemJournal::clone_files(base_files);
        let mut orng = Xs(SEED_SIZE);
        let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
        s.arm_cut(1, mode);
        assert!(jj.append(&mut s, new_ev).is_err());
        check_cut_result(
            &mut s,
            old_id,
            old_next,
            acked_all,
            new_seq,
            new_ev,
            expected_new_id,
            outcome,
        );
        points += 1;
    }
    std::println!(
        "cut: rotation {label} call 1 (reset file {other_file}) modes Before, After (2 points)"
    );
    for tear in 0..header_len {
        let mut s = MemJournal::clone_files(base_files);
        let mut orng = Xs(SEED_SIZE);
        let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
        s.arm_cut(2, CutMode::Tear(tear));
        assert!(jj.append(&mut s, new_ev).is_err());
        check_cut_result(
            &mut s,
            old_id,
            old_next,
            acked_all,
            new_seq,
            new_ev,
            expected_new_id,
            Outcome::New,
        );
        points += 1;
    }
    {
        let mut s = MemJournal::clone_files(base_files);
        let mut orng = Xs(SEED_SIZE);
        let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
        s.arm_cut(2, CutMode::After);
        assert!(jj.append(&mut s, new_ev).is_err());
        check_cut_result(
            &mut s,
            old_id,
            old_next,
            surviving,
            new_seq,
            new_ev,
            expected_new_id,
            Outcome::Old,
        );
        points += 1;
    }
    std::println!(
        "cut: rotation {label} call 2 (header append file {other_file}) tears 0..{header_len} ({header_len} points), After (1 point)"
    );
    for tear in 0..rec_len {
        let mut s = MemJournal::clone_files(base_files);
        let mut orng = Xs(SEED_SIZE);
        let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
        s.arm_cut(3, CutMode::Tear(tear));
        assert!(jj.append(&mut s, new_ev).is_err());
        let outcome = if tear == 0 {
            Outcome::Old
        } else {
            Outcome::New
        };
        let events = if outcome == Outcome::Old {
            surviving
        } else {
            acked_all
        };
        check_cut_result(
            &mut s,
            old_id,
            old_next,
            events,
            new_seq,
            new_ev,
            expected_new_id,
            outcome,
        );
        points += 1;
    }
    {
        let mut s = MemJournal::clone_files(base_files);
        let mut orng = Xs(SEED_SIZE);
        let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
        s.arm_cut(3, CutMode::After);
        assert!(jj.append(&mut s, new_ev).is_err());
        check_cut_result(
            &mut s,
            old_id,
            old_next,
            surviving,
            new_seq,
            new_ev,
            expected_new_id,
            Outcome::OldWithNew,
        );
        points += 1;
    }
    std::println!(
        "cut: rotation {label} call 3 (record append file {other_file}) tears 0..{rec_len} ({rec_len} points), After (1 point)"
    );
    points
}

#[test]
fn power_cut_during_append_and_rotation() {
    let mut rng = Xs(SEED_REOPEN);
    let expected_new_id = rng.next_u32();
    let ev_len = 20usize;
    let rec_len = ev_len + RECORD_OVERHEAD as usize;
    let header_len = HEADER_LEN as usize;
    let mut normal_points = 0usize;
    let mut rotation_points = 0usize;

    // Normal append: one store call.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_CUT_NORMAL, SIZE);
        let old_id = j.id();
        assert_ne!(expected_new_id, old_id);
        let mut acked = Vec::new();
        for i in 0..5u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        let old_next = j.next();
        let base_files = store.files.clone();
        let new_ev = event_bytes(5, ev_len);

        let mut trace = MemJournal::clone_files(&base_files);
        let mut trng = Xs(SEED_REOPEN);
        let mut tj = Journal::open(&mut trace, SIZE, &mut trng).unwrap();
        trace.trace_reset();
        assert_eq!(tj.append(&mut trace, &new_ev).unwrap(), 5);
        assert_eq!(trace.ops, vec![Op::Append(0, rec_len)]);

        for tear in 0..rec_len {
            let mut s = MemJournal::clone_files(&base_files);
            let mut orng = Xs(SEED_SIZE);
            let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
            assert_eq!(jj.id(), old_id);
            s.arm_cut(1, CutMode::Tear(tear));
            assert!(jj.append(&mut s, &new_ev).is_err());
            let outcome = if tear == 0 {
                Outcome::Old
            } else {
                Outcome::New
            };
            check_cut_result(
                &mut s,
                old_id,
                old_next,
                &acked,
                5,
                &new_ev,
                expected_new_id,
                outcome,
            );
            normal_points += 1;
        }
        {
            let mut s = MemJournal::clone_files(&base_files);
            let mut orng = Xs(SEED_SIZE);
            let mut jj = Journal::open(&mut s, SIZE, &mut orng).unwrap();
            s.arm_cut(1, CutMode::After);
            assert!(jj.append(&mut s, &new_ev).is_err());
            check_cut_result(
                &mut s,
                old_id,
                old_next,
                &acked,
                5,
                &new_ev,
                expected_new_id,
                Outcome::OldWithNew,
            );
            normal_points += 1;
        }
        std::println!(
            "cut: normal append call 1 (append) tears 0..{rec_len} ({} points), After (1 point)",
            rec_len
        );
    }

    // Rotation from file 0 to file 1, then the mirror from file 1 back to
    // file 0, with the same cut sweep at every store call.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_CUT_ROTATE, SIZE);
        let old_id = j.id();
        assert_ne!(expected_new_id, old_id);
        let mut acked = Vec::new();
        for i in 0..34u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        assert_eq!(j.first(), 0);
        assert_eq!(j.next(), 34);
        let base_files = store.files.clone();
        let new_ev = event_bytes(34, ev_len);
        rotation_points += run_rotation_cut_sweep(
            "0->1",
            &base_files,
            1,
            old_id,
            34,
            &acked,
            &acked,
            34,
            &new_ev,
            expected_new_id,
            header_len,
            rec_len,
        );
    }
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_FAIL_ROT, SIZE);
        let old_id = j.id();
        assert_ne!(expected_new_id, old_id);
        let mut acked = Vec::new();
        for i in 0..68u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        assert_eq!(j.first(), 0);
        assert_eq!(j.next(), 68);
        let base_files = store.files.clone();
        let new_ev = event_bytes(68, ev_len);
        rotation_points += run_rotation_cut_sweep(
            "1->0",
            &base_files,
            0,
            old_id,
            68,
            &acked,
            &acked[34..],
            68,
            &new_ev,
            expected_new_id,
            header_len,
            rec_len,
        );
    }
    std::println!("cut points covered: {normal_points} normal append, {rotation_points} rotation");
    assert_eq!(normal_points, rec_len + 1);
    assert_eq!(rotation_points, 2 * (2 + (header_len + 1) + (rec_len + 1)));
}

#[test]
fn flipped_bit_anywhere_starts_new_journal() {
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_APPEND, SIZE);
    let old_id = j.id();
    let mut events = Vec::new();
    for i in 0..35u32 {
        let ev = event_bytes(i, 20);
        assert_eq!(j.append(&mut store, &ev).unwrap(), i);
        events.push(ev);
    }
    assert_eq!(j.first(), 0);
    assert_eq!(j.next(), 35);
    let base_files = store.files.clone();
    assert!(!base_files[0].is_empty() && !base_files[1].is_empty());

    let mut ok = MemJournal::clone_files(&base_files);
    let mut orng = Xs(SEED_REOPEN);
    let mut oj = Journal::open(&mut ok, SIZE, &mut orng).unwrap();
    assert_eq!(oj.id(), old_id);
    let mut out = vec![0u8; 64];
    for (seq, ev) in events.iter().enumerate() {
        let n = oj.read(&mut ok, seq as u32, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &ev[..]);
    }

    let mut reopen = Xs(SEED_REOPEN);
    let expected_new_id = reopen.next_u32();
    assert_ne!(expected_new_id, old_id);
    let mut flips = 0usize;
    for file in 0..2 {
        for i in 0..base_files[file].len() {
            for bit in 0..8u8 {
                let mut m = MemJournal::clone_files(&base_files);
                m.files[file][i] ^= 1 << bit;
                let mut r = Xs(SEED_REOPEN);
                let mut j2 = Journal::open(&mut m, SIZE, &mut r).unwrap();
                assert_ne!(j2.id(), old_id, "flip file {file} byte {i} bit {bit}");
                assert_eq!(j2.id(), expected_new_id);
                assert_eq!(j2.first(), 0);
                assert_eq!(j2.next(), 0);
                assert_eq!(j2.read(&mut m, 0, &mut out).unwrap(), None);
                assert_eq!(j2.read(&mut m, 34, &mut out).unwrap(), None);
                flips += 1;
            }
        }
    }
    std::println!("bit flips covered: {flips} across both files; each opened a new journal");
    assert_eq!(flips, (base_files[0].len() + base_files[1].len()) * 8);
}

#[test]
fn recovery_rejects_mismatched_ids_gaps_and_torn_tails() {
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_APPEND, SIZE);
    let old_id = j.id();
    for i in 0..35u32 {
        let ev = event_bytes(i, 20);
        assert_eq!(j.append(&mut store, &ev).unwrap(), i);
    }
    let base = store.files.clone();
    let expected_new_id = {
        let mut r = Xs(SEED_REOPEN);
        r.next_u32()
    };
    assert_ne!(expected_new_id, old_id);

    // Both headers have valid CRCs but different journal IDs.
    let mut files = base.clone();
    files[1][4..8].copy_from_slice(&(old_id ^ 1).to_le_bytes());
    let hc = crc32(&files[1][..12]);
    files[1][12..16].copy_from_slice(&hc.to_le_bytes());
    let mut m = MemJournal::clone_files(&files);
    let mut r = Xs(SEED_REOPEN);
    let j2 = Journal::open(&mut m, SIZE, &mut r).unwrap();
    assert_eq!(j2.id(), expected_new_id);
    assert_eq!(j2.next(), 0);

    // Valid headers and records, but a sequence gap between the files.
    let mut files = base.clone();
    let l = u16::from_le_bytes([files[1][16], files[1][17]]) as usize;
    let rec = &mut files[1][16..16 + l];
    rec[2..6].copy_from_slice(&35u32.to_le_bytes());
    let mut crc_input = Vec::new();
    crc_input.extend_from_slice(&old_id.to_le_bytes());
    crc_input.extend_from_slice(&rec[..l - 4]);
    let rc = crc32(&crc_input);
    rec[l - 4..l].copy_from_slice(&rc.to_le_bytes());
    let h = &mut files[1][..16];
    h[8..12].copy_from_slice(&35u32.to_le_bytes());
    let hc = crc32(&h[..12]);
    h[12..16].copy_from_slice(&hc.to_le_bytes());
    let mut m = MemJournal::clone_files(&files);
    let mut r = Xs(SEED_REOPEN);
    let j2 = Journal::open(&mut m, SIZE, &mut r).unwrap();
    assert_eq!(j2.id(), expected_new_id);
    assert_eq!(j2.next(), 0);

    // A torn tail in the newer file.
    let mut files = base.clone();
    files[1].pop();
    let mut m = MemJournal::clone_files(&files);
    let mut r = Xs(SEED_REOPEN);
    let j2 = Journal::open(&mut m, SIZE, &mut r).unwrap();
    assert_eq!(j2.id(), expected_new_id);
    assert_eq!(j2.next(), 0);
}

#[test]
fn largest_event_fits() {
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_LARGE, SIZE);
    let ev: Vec<u8> = (0..MAX_EVENT).map(|i| (i * 7 + 3) as u8).collect();
    let ev2: Vec<u8> = (0..MAX_EVENT).map(|i| (i * 11 + 5) as u8).collect();
    let ev3: Vec<u8> = (0..MAX_EVENT).map(|i| (i * 13 + 7) as u8).collect();
    let mut out = vec![0u8; MAX_EVENT];
    assert_eq!(j.append(&mut store, &ev).unwrap(), 0);
    assert_eq!(store.files[0].len(), (HEADER_LEN + MAX_RECORD) as usize);
    assert_eq!(j.append(&mut store, &ev2).unwrap(), 1);
    assert_eq!(j.first(), 0);
    for (seq, event) in [(0, &ev), (1, &ev2)] {
        let n = j.read(&mut store, seq, &mut out).unwrap().unwrap();
        assert_eq!(n, MAX_EVENT);
        assert_eq!(&out[..], &event[..]);
    }
    assert_eq!(j.append(&mut store, &ev3).unwrap(), 2);
    assert_eq!(j.first(), 1);
    assert_eq!(j.read(&mut store, 0, &mut out).unwrap(), None);
    for (seq, event) in [(1, &ev2), (2, &ev3)] {
        let n = j.read(&mut store, seq, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &event[..]);
    }
}

#[test]
fn size_too_small_refused() {
    // Each half needs its header and one largest record, so the minimum is
    // 2 * (16 + 1034) = 2100. Two headers plus one largest record across
    // the pair (1066) cannot hold the record in either half.
    assert_eq!(MIN_SIZE, 2100);
    for size in [
        0u32,
        1,
        HEADER_LEN,
        2 * HEADER_LEN,
        2 * HEADER_LEN + MAX_RECORD - 1,
        2 * HEADER_LEN + MAX_RECORD,
        MIN_SIZE - 1,
    ] {
        let mut store = MemJournal::new();
        let mut rng = Xs(SEED_SIZE);
        assert!(
            Journal::open(&mut store, size, &mut rng).is_err(),
            "size {size} accepted"
        );
        assert!(store.files[0].is_empty() && store.files[1].is_empty());
    }
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_SIZE, MIN_SIZE);
    let ev = vec![0x5Au8; MAX_EVENT];
    assert_eq!(j.append(&mut store, &ev).unwrap(), 0);
}

#[test]
fn failed_append_leaves_journal_and_retries() {
    let ev_len = 20usize;
    // Normal append failure.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_FAIL, SIZE);
        let id = j.id();
        let mut acked = Vec::new();
        for i in 0..4u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        let old_next = j.next();
        let new_ev = event_bytes(4, ev_len);
        let before = store.files.clone();
        store.arm_fail(1);
        assert!(j.append(&mut store, &new_ev).is_err());
        assert!(j.fault());
        assert_eq!(j.id(), id);
        assert_eq!(j.first(), 0);
        assert_eq!(j.next(), old_next);
        assert_eq!(store.files, before);
        let mut out = vec![0u8; 64];
        for (seq, ev) in &acked {
            let n = j.read(&mut store, *seq, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &ev[..]);
        }
        assert_eq!(j.read(&mut store, old_next, &mut out).unwrap(), None);
        assert_eq!(j.append(&mut store, &new_ev).unwrap(), old_next);
        assert!(!j.fault());
        let n = j.read(&mut store, old_next, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &new_ev[..]);
    }
    // Failure at each of the three rotation store calls, then retry.
    {
        let mut base = MemJournal::new();
        let mut j = open_fresh(&mut base, SEED_FAIL_ROT, SIZE);
        let mut acked = Vec::new();
        for i in 0..34u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut base, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        assert_eq!(j.next(), 34);
        let base_files = base.files.clone();
        for call in 1..=3u64 {
            let mut store = MemJournal::clone_files(&base_files);
            let mut orng = Xs(SEED_SIZE);
            let mut jj = Journal::open(&mut store, SIZE, &mut orng).unwrap();
            let new_ev = event_bytes(34, ev_len);
            store.arm_fail(call);
            assert!(jj.append(&mut store, &new_ev).is_err());
            assert!(jj.fault());
            assert_eq!(jj.next(), 34);
            assert_eq!(jj.first(), 0);
            let mut out = vec![0u8; 64];
            for (seq, ev) in &acked {
                let n = jj.read(&mut store, *seq, &mut out).unwrap().unwrap();
                assert_eq!(&out[..n], &ev[..]);
            }
            assert_eq!(jj.read(&mut store, 34, &mut out).unwrap(), None);
            assert_eq!(jj.append(&mut store, &new_ev).unwrap(), 34);
            assert!(!jj.fault());
            assert_eq!(jj.next(), 35);
            for (seq, ev) in &acked {
                let n = jj.read(&mut store, *seq, &mut out).unwrap().unwrap();
                assert_eq!(&out[..n], &ev[..]);
            }
            let n = jj.read(&mut store, 34, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &new_ev[..]);
            std::println!("failed rotation store call {call}: retried to sequence 34");
        }
    }
}

#[test]
fn partial_failed_append_is_repaired_on_retry() {
    let ev_len = 20usize;
    let mut out = vec![0u8; 64];

    // Partial write to the current file, which has records; the older file
    // is empty, so the repair keeps every acknowledged event.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_FAIL, SIZE);
        let id = j.id();
        let mut acked = Vec::new();
        for i in 0..4u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        let new_ev = event_bytes(4, ev_len);
        store.arm_partial_fail(1, 12);
        assert!(j.append(&mut store, &new_ev).is_err());
        assert!(j.fault());
        assert_eq!(j.id(), id);
        assert_eq!(j.next(), 4);
        for (seq, ev) in &acked {
            let n = j.read(&mut store, *seq, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &ev[..]);
        }
        assert_eq!(j.read(&mut store, 4, &mut out).unwrap(), None);
        assert_eq!(j.append(&mut store, &new_ev).unwrap(), 4);
        assert!(!j.fault());
        assert_eq!(j.first(), 0);
        assert_eq!(j.next(), 5);
        let mut all = acked.clone();
        all.push((4, new_ev.clone()));
        for (seq, ev) in &all {
            let n = j.read(&mut store, *seq, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &ev[..]);
        }
        let mut r = Xs(SEED_REOPEN);
        let mut j2 = Journal::open(&mut store, SIZE, &mut r).unwrap();
        assert_eq!(j2.id(), id);
        assert_eq!(j2.first(), 0);
        assert_eq!(j2.next(), 5);
        for (seq, ev) in &all {
            let n = j2.read(&mut store, *seq, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &ev[..]);
        }
        std::println!("partial failed append repaired: current file records copied to older file");
    }

    // Partial write to the rotation header (call 2) and rotation record
    // (call 3), each retried to success.
    for (arm_call, label) in [(2u64, "rotation header"), (3u64, "rotation record")] {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_ROTATE, SIZE);
        let id = j.id();
        let mut acked = Vec::new();
        for i in 0..34u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            acked.push((i, ev));
        }
        let new_ev = event_bytes(34, ev_len);
        store.arm_partial_fail(arm_call, 10);
        assert!(j.append(&mut store, &new_ev).is_err());
        assert!(j.fault());
        assert_eq!(j.first(), 0);
        assert_eq!(j.next(), 34);
        for (seq, ev) in &acked {
            let n = j.read(&mut store, *seq, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &ev[..]);
        }
        assert_eq!(j.read(&mut store, 34, &mut out).unwrap(), None);
        assert_eq!(j.append(&mut store, &new_ev).unwrap(), 34);
        assert!(!j.fault());
        assert_eq!(j.first(), 0);
        assert_eq!(j.next(), 35);
        for (seq, ev) in &acked {
            let n = j.read(&mut store, *seq, &mut out).unwrap().unwrap();
            assert_eq!(&out[..n], &ev[..]);
        }
        let n = j.read(&mut store, 34, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &new_ev[..]);
        let mut r = Xs(SEED_REOPEN);
        let mut j2 = Journal::open(&mut store, SIZE, &mut r).unwrap();
        assert_eq!(j2.id(), id);
        assert_eq!(j2.first(), 0);
        assert_eq!(j2.next(), 35);
        let n = j2.read(&mut store, 34, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &new_ev[..]);
        std::println!("partial failed append repaired: {label}");
    }

    // The older file already holds records: repairing a partial write on
    // the current file rotates, keeping the current file's records and
    // dropping the older whole file.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_LARGE, SIZE);
        let id = j.id();
        let mut events = Vec::new();
        for i in 0..35u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            events.push(ev);
        }
        let new_ev = event_bytes(35, ev_len);
        store.arm_partial_fail(1, 8);
        assert!(j.append(&mut store, &new_ev).is_err());
        assert!(j.fault());
        assert_eq!(j.next(), 35);
        assert_eq!(j.append(&mut store, &new_ev).unwrap(), 35);
        assert!(!j.fault());
        assert_eq!(j.first(), 34);
        assert_eq!(j.next(), 36);
        let n = j.read(&mut store, 34, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &events[34][..]);
        let n = j.read(&mut store, 35, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &new_ev[..]);
        assert_eq!(j.read(&mut store, 0, &mut out).unwrap(), None);
        let mut r = Xs(SEED_REOPEN);
        let mut j2 = Journal::open(&mut store, SIZE, &mut r).unwrap();
        assert_eq!(j2.id(), id);
        assert_eq!(j2.first(), 34);
        assert_eq!(j2.next(), 36);
        let n = j2.read(&mut store, 34, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &events[34][..]);
        let n = j2.read(&mut store, 35, &mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &new_ev[..]);
        assert_eq!(j2.read(&mut store, 0, &mut out).unwrap(), None);
        std::println!("partial failed append repaired: older file rotated, current records kept");
    }
}

#[allow(clippy::too_many_arguments)]
fn run_repair_failure_sweep(
    label: &str,
    j_after: &Journal,
    files_after: &[Vec<u8>; 2],
    new_seq: u32,
    new_ev: &[u8],
    expected: &[(u32, Vec<u8>)],
    expected_first: u32,
    expected_next: u32,
) -> usize {
    let id = j_after.id();
    let mut trace_store = MemJournal::clone_files(files_after);
    let mut trace_journal = j_after.clone();
    trace_store.trace_reset();
    assert_eq!(
        trace_journal.append(&mut trace_store, new_ev).unwrap(),
        new_seq
    );
    let calls = trace_store.ops.len();
    assert!(calls > 0);
    let mut out = vec![0u8; 64];
    for call in 1..=(calls as u64) {
        let mut store = MemJournal::clone_files(files_after);
        let mut j = j_after.clone();
        store.arm_fail(call);
        assert!(
            j.append(&mut store, new_ev).is_err(),
            "call {call} did not fail"
        );
        assert!(j.fault());
        assert_eq!(j.append(&mut store, new_ev).unwrap(), new_seq);
        assert!(!j.fault());
        assert_eq!(j.id(), id);
        assert_eq!(j.first(), expected_first);
        assert_eq!(j.next(), expected_next);
        for (seq, ev) in expected {
            let n = j
                .read(&mut store, *seq, &mut out)
                .unwrap()
                .expect("event lost after repair retry");
            assert_eq!(&out[..n], &ev[..]);
        }
        if expected_first > 0 {
            assert_eq!(
                j.read(&mut store, expected_first - 1, &mut out).unwrap(),
                None
            );
        }
        let mut r = Xs(SEED_REOPEN);
        let mut j2 = Journal::open(&mut store, SIZE, &mut r).unwrap();
        assert_eq!(j2.id(), id);
        assert_eq!(j2.first(), expected_first);
        assert_eq!(j2.next(), expected_next);
        for (seq, ev) in expected {
            let n = j2
                .read(&mut store, *seq, &mut out)
                .unwrap()
                .expect("event lost on reopen after repair retry");
            assert_eq!(&out[..n], &ev[..]);
        }
    }
    std::println!(
        "clean failure at each of {calls} repair calls ({label}): retried, {} events intact",
        expected.len()
    );
    calls
}

#[test]
fn clean_failure_at_every_repair_call_retries() {
    let ev_len = 20usize;
    let mut total = 0usize;

    // Copy-to-older repair after a partial failed append to a current file.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_FAIL, SIZE);
        let mut events = Vec::new();
        for i in 0..4u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            events.push((i, ev));
        }
        let new_ev = event_bytes(4, ev_len);
        store.arm_partial_fail(1, 12);
        assert!(j.append(&mut store, &new_ev).is_err());
        let mut expected = events;
        expected.push((4, new_ev.clone()));
        total += run_repair_failure_sweep(
            "current file copied to older",
            &j,
            &store.files,
            4,
            &new_ev,
            &expected,
            0,
            5,
        );
    }

    // Reset and re-header an empty current file after a partial rotation
    // record append.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_ROTATE, SIZE);
        let mut events = Vec::new();
        for i in 0..34u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            events.push((i, ev));
        }
        let new_ev = event_bytes(34, ev_len);
        store.arm_partial_fail(3, 10);
        assert!(j.append(&mut store, &new_ev).is_err());
        let mut expected = events;
        expected.push((34, new_ev.clone()));
        total += run_repair_failure_sweep(
            "empty current file re-headered",
            &j,
            &store.files,
            34,
            &new_ev,
            &expected,
            0,
            35,
        );
    }

    // Re-header the older file after a partial rotation header append.
    {
        let mut store = MemJournal::new();
        let mut j = open_fresh(&mut store, SEED_LARGE, SIZE);
        let mut events = Vec::new();
        for i in 0..34u32 {
            let ev = event_bytes(i, ev_len);
            assert_eq!(j.append(&mut store, &ev).unwrap(), i);
            events.push((i, ev));
        }
        let new_ev = event_bytes(34, ev_len);
        store.arm_partial_fail(2, 5);
        assert!(j.append(&mut store, &new_ev).is_err());
        let mut expected = events;
        expected.push((34, new_ev.clone()));
        total += run_repair_failure_sweep(
            "older file re-headered",
            &j,
            &store.files,
            34,
            &new_ev,
            &expected,
            0,
            35,
        );
    }
    assert!(total > 20);
}

#[test]
fn power_cut_during_open_new_journal() {
    // Start from a damaged old journal so the new ID and old sequences are
    // both checked.
    let mut base_store = MemJournal::new();
    let mut rng = Xs(SEED_JOURNAL);
    let mut bj = Journal::open(&mut base_store, SIZE, &mut rng).unwrap();
    let old_id = bj.id();
    for i in 0..2u32 {
        let ev = event_bytes(i, 20);
        assert_eq!(bj.append(&mut base_store, &ev).unwrap(), i);
    }
    let mut base_files = base_store.files.clone();
    let last = base_files[0].len() - 1;
    base_files[0][last] ^= 1;

    let mut trace = MemJournal::clone_files(&base_files);
    trace.trace_reset();
    let mut trng = Xs(SEED_REOPEN);
    let tj = Journal::open(&mut trace, SIZE, &mut trng).unwrap();
    assert_ne!(tj.id(), old_id);
    let mut creation = Vec::new();
    for (i, op) in trace.ops.iter().enumerate() {
        if matches!(op, Op::Reset(_) | Op::Append(_, _)) {
            creation.push(((i + 1) as u64, op.clone()));
        }
    }
    assert_eq!(creation.len(), 4);
    let header_len = HEADER_LEN as usize;
    let mut points = 0usize;

    for (call, op) in &creation {
        match op {
            Op::Reset(file) => {
                for mode in [CutMode::Before, CutMode::After] {
                    let mut s = MemJournal::clone_files(&base_files);
                    s.arm_cut(*call, mode);
                    let mut r0 = Xs(SEED_REOPEN);
                    assert!(Journal::open(&mut s, SIZE, &mut r0).is_err());
                    s.power_on();
                    let mut r1 = Xs(SEED_SIZE);
                    let mut j = Journal::open(&mut s, SIZE, &mut r1).unwrap();
                    assert_ne!(j.id(), old_id);
                    assert_ne!(j.id(), 0);
                    assert_eq!(j.first(), 0);
                    assert_eq!(j.next(), 0);
                    let mut out = [0u8; 32];
                    assert_eq!(j.read(&mut s, 0, &mut out).unwrap(), None);
                    let ev = vec![0x3Cu8; 12];
                    assert_eq!(j.append(&mut s, &ev).unwrap(), 0);
                    assert_eq!(j.read(&mut s, 0, &mut out).unwrap(), Some(12));
                    points += 1;
                }
                std::println!(
                    "cut: open new journal call {call} (reset file {file}) modes Before, After (2 points)"
                );
            }
            Op::Append(file, len) => {
                assert_eq!(*len, header_len);
                for tear in 0..header_len {
                    let mut s = MemJournal::clone_files(&base_files);
                    s.arm_cut(*call, CutMode::Tear(tear));
                    let mut r0 = Xs(SEED_REOPEN);
                    assert!(Journal::open(&mut s, SIZE, &mut r0).is_err());
                    s.power_on();
                    let mut r1 = Xs(SEED_SIZE);
                    let mut j = Journal::open(&mut s, SIZE, &mut r1).unwrap();
                    assert_ne!(j.id(), old_id);
                    assert_ne!(j.id(), 0);
                    assert_eq!(j.first(), 0);
                    assert_eq!(j.next(), 0);
                    let mut out = [0u8; 32];
                    assert_eq!(j.read(&mut s, 0, &mut out).unwrap(), None);
                    points += 1;
                }
                {
                    let mut s = MemJournal::clone_files(&base_files);
                    s.arm_cut(*call, CutMode::After);
                    let mut r0 = Xs(SEED_REOPEN);
                    assert!(Journal::open(&mut s, SIZE, &mut r0).is_err());
                    s.power_on();
                    let mut r1 = Xs(SEED_SIZE);
                    let mut j = Journal::open(&mut s, SIZE, &mut r1).unwrap();
                    assert_ne!(j.id(), old_id);
                    assert_ne!(j.id(), 0);
                    assert_eq!(j.first(), 0);
                    assert_eq!(j.next(), 0);
                    let mut out = [0u8; 32];
                    assert_eq!(j.read(&mut s, 0, &mut out).unwrap(), None);
                    points += 1;
                }
                std::println!(
                    "cut: open new journal call {call} (header append file {file}) tears 0..{header_len} ({header_len} points), After (1 point)"
                );
            }
            _ => unreachable!(),
        }
    }
    std::println!("open new journal cut points covered: {points}");
    assert_eq!(points, 2 * 2 + 2 * (header_len + 1));
}

#[test]
fn new_journal_id_skips_zero_and_old() {
    let mut empty = MemJournal::new();
    let mut rng = FixedRng::new(vec![0, 0x1234_5678]);
    let j = Journal::open(&mut empty, SIZE, &mut rng).unwrap();
    assert_eq!(j.id(), 0x1234_5678);

    let mut store = MemJournal::new();
    let mut r = Xs(SEED_JOURNAL);
    let mut j = Journal::open(&mut store, SIZE, &mut r).unwrap();
    let old_id = j.id();
    let ev = event_bytes(0, 20);
    assert_eq!(j.append(&mut store, &ev).unwrap(), 0);
    let last = store.files[0].len() - 1;
    store.files[0][last] ^= 1;
    let mut rng = FixedRng::new(vec![old_id, 0, 0xCAFE_BABE]);
    let mut j2 = Journal::open(&mut store, SIZE, &mut rng).unwrap();
    assert_eq!(j2.id(), 0xCAFE_BABE);
    assert_ne!(j2.id(), old_id);
    assert_eq!(j2.first(), 0);
    assert_eq!(j2.next(), 0);
    let mut out = [0u8; 32];
    assert_eq!(j2.read(&mut store, 0, &mut out).unwrap(), None);
}

#[test]
fn forward_read_uses_hint() {
    let mut store = MemJournal::new();
    let mut j = open_fresh(&mut store, SEED_JOURNAL, SIZE);
    let ev_len = 20usize;
    let rec_len = (ev_len + RECORD_OVERHEAD as usize) as u32;
    for i in 0..40u32 {
        let ev = event_bytes(i, ev_len);
        assert_eq!(j.append(&mut store, &ev).unwrap(), i);
    }
    assert_eq!(j.first(), 0);
    assert_eq!(j.next(), 40);
    let mut out = vec![0u8; 64];

    store.trace_reset();
    assert_eq!(j.read(&mut store, 0, &mut out).unwrap(), Some(ev_len));
    assert_eq!(
        store.ops,
        vec![
            Op::Read(0, HEADER_LEN, 6),
            Op::Read(0, HEADER_LEN + 6, ev_len),
            Op::Read(0, HEADER_LEN + 6 + ev_len as u32, 4),
        ]
    );

    store.trace_reset();
    let off1 = HEADER_LEN + rec_len;
    assert_eq!(j.read(&mut store, 1, &mut out).unwrap(), Some(ev_len));
    assert_eq!(store.ops.first(), Some(&Op::Read(0, off1, 6)));
    assert_eq!(store.ops.len(), 3);

    store.trace_reset();
    assert_eq!(j.read(&mut store, 33, &mut out).unwrap(), Some(ev_len));
    store.trace_reset();
    assert_eq!(j.read(&mut store, 34, &mut out).unwrap(), Some(ev_len));
    assert_eq!(store.ops.first(), Some(&Op::Read(1, HEADER_LEN, 6)));
    assert_eq!(store.ops.len(), 3);

    store.trace_reset();
    assert_eq!(j.read(&mut store, 35, &mut out).unwrap(), Some(ev_len));
    assert_eq!(
        store.ops.first(),
        Some(&Op::Read(1, HEADER_LEN + rec_len, 6))
    );
    assert_eq!(store.ops.len(), 3);

    assert_eq!(j.read(&mut store, 40, &mut out).unwrap(), None);
    let mut tiny = [0u8; 10];
    assert!(j.read(&mut store, 0, &mut tiny).is_err());
    assert!(!j.fault());
}

/// The companion firmware's read window (meshkeep-firmware jcache.h), ported
/// to check the core's read pattern through it.
struct Windowed {
    inner: MemJournal,
    cap: usize,
    file: Option<u8>,
    off: u32,
    buf: Vec<u8>,
}

impl JournalStore for Windowed {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        self.inner.len(file)
    }
    fn read(&mut self, file: u8, mut off: u32, out: &mut [u8]) -> Result<(), ()> {
        let mut done = 0;
        while done < out.len() {
            if self.file == Some(file) && off >= self.off && off < self.off + self.buf.len() as u32
            {
                let at = (off - self.off) as usize;
                let n = (self.buf.len() - at).min(out.len() - done);
                out[done..done + n].copy_from_slice(&self.buf[at..at + n]);
                done += n;
                off += n as u32;
                continue;
            }
            self.file = None;
            let flen = self.inner.len(file)?;
            if off >= flen {
                return Err(());
            }
            let want = ((flen - off) as usize).min(self.cap);
            let mut b = vec![0u8; want];
            self.inner.read(file, off, &mut b)?;
            self.buf = b;
            self.file = Some(file);
            self.off = off;
        }
        Ok(())
    }
    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        if self.file == Some(file) {
            self.file = None;
        }
        self.inner.append(file, bytes)
    }
    fn reset(&mut self, file: u8) -> Result<(), ()> {
        if self.file == Some(file) {
            self.file = None;
        }
        self.inner.reset(file)
    }
}

#[test]
fn exp_windowed_mid_journal_read() {
    for cap in [512usize, 2048] {
        let mut store = Windowed {
            inner: MemJournal::new(),
            cap,
            file: None,
            off: 0,
            buf: Vec::new(),
        };
        let mut rng = Xs(SEED_JOURNAL);
        let mut j = Journal::open(&mut store, 32 * 1024, &mut rng).unwrap();
        for s in 0..300u32 {
            j.append(&mut store, &event_bytes(s, 20 + (s as usize * 37) % 100))
                .unwrap();
        }
        let mut j2 = Journal::open(&mut store, 32 * 1024, &mut rng).unwrap();
        let mut out = [0u8; 256];
        for seq in [
            j2.first(),
            j2.first() + 1,
            j2.first() + 30,
            j2.first() + 150,
        ] {
            let r = j2.read(&mut store, seq, &mut out);
            std::eprintln!(
                "cap {cap} first {} seq {seq}: {:?} fault {}",
                j2.first(),
                r,
                j2.fault()
            );
        }
    }
}

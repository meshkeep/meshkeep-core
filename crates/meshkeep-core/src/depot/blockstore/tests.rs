//! Tests for the block store on a simulated device: power cut at every write
//! step, torn writes, bit flips, injected failures, wear, restart loops and
//! the keyed ceiling copies.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rand_core::RngCore;

use super::sim::{CutMode, Medium, SimDev};
use super::*;

const A: Slot = 0;
const B: Slot = 1;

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

const NOR: Geometry = Geometry {
    block_size: 4096,
    block_count: 8,
    prog_size: 4,
};

const CARD: Geometry = Geometry {
    block_size: 16384,
    block_count: 8,
    prog_size: 512,
};

type Bs = BlockStore<SimDev, Xs>;

fn open_on(dev: SimDev, seed: u64) -> (Bs, Recovery) {
    BlockStore::open(dev, Xs(seed), None).unwrap()
}

fn fresh(geo: Geometry, medium: Medium) -> Bs {
    let (s, r) = open_on(SimDev::new(geo, medium, 7), 11);
    assert_eq!(r, Recovery::NewLog(Vec::new()));
    s
}

fn nor() -> Bs {
    fresh(NOR, Medium::Nor)
}

fn h(n: u32) -> PacketHash {
    let b = n.to_be_bytes();
    PacketHash([b[2], b[3], b[0] ^ 3, b[1] ^ 5, b[2] ^ 9, b[3], b[0], 1])
}

const PAY: usize = 150;

fn payload(n: u32, len: usize) -> Vec<u8> {
    (0..len).map(|i| (n as usize + i) as u8).collect()
}

fn p() -> Path {
    Path::empty(2)
}

fn put(s: &mut Bs, slot: Slot, n: u32) -> Result<u32, StoreError> {
    s.append(slot, h(n), &payload(n, PAY), &p(), Millis::from(n) * 1000)
}

fn reopen(s: Bs, seed: u64) -> (Bs, Recovery) {
    let mut d = s.into_device();
    d.reboot();
    open_on(d, seed)
}

#[test]
fn crc32_is_the_zlib_one() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn geometry_is_checked() {
    let bad = |g: Geometry| {
        BlockStore::open(SimDev::new(g, Medium::Nor, 1), Xs(1), None)
            .err()
            .unwrap()
    };
    let g = |b, c, p| Geometry {
        block_size: b,
        block_count: c,
        prog_size: p,
    };
    assert_eq!(bad(g(4096, 4, 4)), StoreError::Geometry);
    assert_eq!(bad(g(3000, 16, 4)), StoreError::Geometry);
    assert_eq!(bad(g(2048, 16, 4)), StoreError::Geometry);
    assert_eq!(bad(g(4096, 16, 3)), StoreError::Geometry);
    assert_eq!(bad(g(4096, 16, 8192)), StoreError::Geometry);
}

#[test]
fn an_empty_device_is_a_new_log_and_a_blank_one_starts_at_sequence_one() {
    let s = nor();
    assert_eq!(s.live_segments(), 1);
    assert_eq!(s.restart_point(), START_SKIP_S);
    assert_eq!(s.time_ceiling(), 0);
    assert_eq!(s.fault(), None);
    assert_eq!(s.device().violations, 0);
}

#[test]
fn packets_round_trip_and_survive_a_restart() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let long = Path::from_wire(0x40 | 3, &[1, 2, 3, 4, 5, 6]).unwrap();
    for n in 1..=60 {
        let path = if n % 2 == 0 { &long } else { &p() };
        assert_eq!(
            s.append(A, h(n), &payload(n, 20 + n as usize), path, 5000),
            Ok(n)
        );
    }
    assert_eq!(s.contains(A, &h(7)), Ok(true));
    assert_eq!(s.contains(A, &h(900)), Ok(false));
    let mut buf = [0u8; 300];
    let len = s.get_by_prefix(A, &h(8).prefix(), &mut buf).unwrap();
    assert_eq!(len, Some(28));
    assert_eq!(&buf[..28], &payload(8, 28)[..]);
    assert_eq!(
        s.get_by_prefix(A, &h(8).prefix(), &mut buf[..5]),
        Err(StoreError::TooLong)
    );
    assert_eq!(s.append(A, h(7), &[1], &p(), 0), Err(StoreError::Duplicate));
    assert_eq!(
        s.append(A, h(1000), &[0; 400], &p(), 0),
        Err(StoreError::TooLong)
    );
    let (fp, held, newest) = (s.fingerprint(A), s.held(A), s.newest_index(A));
    let (mut s, r) = reopen(s, 3);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.epoch(A), Some(StoreEpoch(1)));
    assert_eq!(
        (s.fingerprint(A), s.held(A), s.newest_index(A)),
        (fp, held, newest)
    );
    assert_eq!(s.contains(A, &h(60)), Ok(true));
    let (list, more) = s.list_since(A, 0, 32).unwrap();
    assert_eq!((list.len(), more), (32, true));
    assert_eq!(list[0], (1, h(1).prefix()));
    let (list, more) = s.list_since(A, 32, 32).unwrap();
    assert_eq!((list.len(), more), (28, false));
    assert_eq!(s.list_since(A, 0, 0), Ok((Vec::new(), true)));
    assert_eq!(s.list_since(A, u32::MAX, 8), Ok((Vec::new(), false)));
    assert_eq!(s.device().violations, 0);
}

#[test]
fn fragment_collisions_cost_a_read_not_an_answer() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    // Same first two hash bytes, different packets.
    let mk = |n: u8| PacketHash([0xAB, 0xCD, n, n, n, n, n, 1]);
    for n in 1..=5 {
        s.append(A, mk(n), &[n; 10], &p(), 0).unwrap();
    }
    assert_eq!(s.contains(A, &mk(3)), Ok(true));
    assert_eq!(s.contains(A, &mk(9)), Ok(false));
    let mut buf = [0u8; 20];
    assert_eq!(s.get_by_prefix(A, &mk(4).prefix(), &mut buf), Ok(Some(10)));
    assert_eq!(buf[0], 4);
}

fn fill_until_eviction(s: &mut Bs, slot: Slot, start: u32) -> u32 {
    let mut n = start;
    loop {
        put(s, slot, n).unwrap();
        if !s.drain_evictions().is_empty() {
            return n;
        }
        n += 1;
    }
}

#[test]
fn eviction_is_whole_segments_oldest_first_and_full_stays() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(9)).unwrap();
    let mut n = 1;
    let mut dropped = Vec::new();
    while dropped.is_empty() {
        put(&mut s, if n % 2 == 0 { A } else { B }, n).unwrap();
        n += 1;
        dropped = s.drain_evictions();
    }
    assert!(s.is_full(A) && s.is_full(B));
    assert!(dropped.iter().any(|d| d.slot == A) && dropped.iter().any(|d| d.slot == B));
    assert_eq!(dropped.iter().find(|d| d.slot == A).unwrap().index, 1);
    assert_eq!(dropped.iter().find(|d| d.slot == B).unwrap().index, 1);
    // Held plus dropped is everything assigned.
    let da = dropped.iter().filter(|d| d.slot == A).count() as u32;
    assert_eq!(s.held(A) + da, s.newest_index(A));
    assert!(s.live_segments() <= 8 - s.reserve());
    // Fingerprint, oldest and list follow the eviction.
    let (list, _) = s.list_since(A, 0, 32).unwrap();
    assert_eq!(list[0].0, da + 1);
    let mut fp = 0;
    for &(_, pre) in &list {
        fp ^= u32::from_le_bytes(pre.0);
    }
    if s.held(A) <= 32 {
        assert_eq!(s.fingerprint(A), fp);
    }
    // The dropped hashes are no longer held; FULL survives a restart.
    assert_eq!(
        s.contains(A, &dropped.iter().find(|d| d.slot == A).unwrap().hash),
        Ok(false)
    );
    let (s2, r) = reopen(s, 4);
    assert_eq!(r, Recovery::Intact);
    assert!(s2.is_full(A) && s2.is_full(B));
}

#[test]
fn reserve_stays_free_and_the_log_never_outgrows_the_device() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    assert_eq!(s.reserve(), 2);
    for n in 1..=1500 {
        put(&mut s, A, n).unwrap();
        assert!(s.live_segments() <= 6, "n = {n}");
    }
    s.drain_evictions();
    assert_eq!(s.fault(), None);
    assert_eq!(s.device().violations, 0);
    assert!(s.usage_permille() <= 1000);
}

#[test]
fn reset_epoch_kills_old_records_and_clears_full() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let last = fill_until_eviction(&mut s, A, 1);
    assert!(s.is_full(A));
    assert_eq!(s.reset_epoch(A, StoreEpoch(1)), Err(StoreError::EpochInUse));
    s.reset_epoch(A, StoreEpoch(2)).unwrap();
    assert_eq!((s.held(A), s.newest_index(A), s.send_ceiling(A)), (0, 0, 0));
    assert!(!s.is_full(A));
    assert_eq!(s.contains(A, &h(last)), Ok(false));
    assert_eq!(put(&mut s, A, 5000), Ok(1));
    // A live record of the slot still carries epoch 1.
    s.remove_channel(A).unwrap();
    assert_eq!(s.add_channel(A, StoreEpoch(1)), Err(StoreError::EpochInUse));
    assert_eq!(s.add_channel(A, StoreEpoch(2)), Err(StoreError::EpochInUse));
    s.add_channel(A, StoreEpoch(3)).unwrap();
    assert_eq!(s.held(A), 0);
    let (s, r) = reopen(s, 4);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.epoch(A), Some(StoreEpoch(3)));
    assert_eq!(s.held(A), 0);
}

#[test]
fn channel_errors() {
    let mut s = nor();
    assert_eq!(put(&mut s, A, 1), Err(StoreError::UnknownChannel));
    assert_eq!(s.remove_channel(A), Err(StoreError::UnknownChannel));
    s.add_channel(A, StoreEpoch(1)).unwrap();
    assert_eq!(
        s.add_channel(A, StoreEpoch(2)),
        Err(StoreError::ChannelLimit)
    );
    for slot in 1..9 {
        s.add_channel(slot, StoreEpoch(10 + u16::from(slot)))
            .unwrap();
    }
    assert_eq!(
        s.add_channel(9, StoreEpoch(40)),
        Err(StoreError::ChannelLimit)
    );
    let (s, r) = reopen(s, 4);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.slots(), (0..9).collect::<Vec<u8>>());
}

#[test]
fn ceilings_are_raised_by_the_reserve_and_survive_restarts() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    assert_eq!(s.send_ceiling(A), 0);
    assert!(s.time_ceiling() < s.restart_point());
    let r = s.raise_ceilings(false, Some(A)).unwrap();
    // The start's time raise rides along.
    assert_eq!(r.send, Some(SEND_RESERVE));
    assert_eq!(r.time, START_SKIP_S + TIME_RESERVE_S);
    assert_eq!(s.send_ceiling(A), SEND_RESERVE);
    assert_eq!(s.raise_send_ceiling(A), Ok(2 * SEND_RESERVE));
    assert_eq!(s.raise_send_ceiling(B), Err(StoreError::UnknownChannel));
    let t = s.time_ceiling();
    let (mut s, r) = reopen(s, 4);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.send_ceiling(A), 2 * SEND_RESERVE);
    assert_eq!(s.time_ceiling(), t);
    assert_eq!(s.restart_point(), t + START_SKIP_S);
    assert!(s.time_ceiling() < s.restart_point());
    // The start's raise comes with the first append.
    put(&mut s, A, 1).unwrap();
    assert!(s.time_ceiling() >= s.restart_point());
    assert_eq!(s.time_ceiling(), t + START_SKIP_S + TIME_RESERVE_S);
    // An append at the ceiling raises it first.
    let c = s.time_ceiling();
    s.append(A, h(2), &[1], &p(), Millis::from(c) * 1000)
        .unwrap();
    assert_eq!(s.time_ceiling(), c + TIME_RESERVE_S);
    // A retry carries running time on.
    assert_eq!(s.recover(), Ok(Recovery::Intact));
}

#[test]
fn a_start_that_writes_nothing_uses_no_log_space() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1).unwrap();
    let used = s.head().used;
    let mut s = s;
    for i in 0..20 {
        let (s2, r) = reopen(s, 100 + i);
        assert_eq!(r, Recovery::Intact);
        assert_eq!(s2.head().used, used);
        s = s2;
    }
    assert_eq!(s.live_segments(), 1);
}

#[test]
fn a_transmitting_start_costs_two_checkpoints_and_after_a_torn_append_one_max_append_more() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1).unwrap();
    s.raise_send_ceiling(A).unwrap();
    let cp = s.lay.pad(checkpoint_bytes(1));
    let mut s = s;
    let mut ceil = s.send_ceiling(A);
    for i in 0..10 {
        let before = s.head().used;
        let (mut s2, r) = reopen(s, 200 + i);
        assert_eq!(r, Recovery::Intact);
        assert!(s2.send_ceiling(A) >= ceil);
        s2.raise_send_ceiling(A).unwrap();
        assert_eq!(s2.head().used - before, 2 * cp, "start {i}");
        ceil = s2.send_ceiling(A);
        s = s2;
    }
    // A torn append, then a start: at most MAX_APPEND beyond two checkpoints.
    let before = s.head().used;
    s.device_mut().arm(1, CutMode::Torn);
    assert!(put(&mut s, A, 2).is_err());
    let (mut s2, r) = reopen(s, 300);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s2.held(A), 1);
    s2.raise_send_ceiling(A).unwrap();
    let used = s2.head().used - before;
    assert!(used <= 2 * cp + s2.lay.max_append + s2.lay.prog, "{used}");
    assert_eq!(s2.device().violations, 0);
    // The torn range is never reused: new appends carry on past it.
    put(&mut s2, A, 3).unwrap();
    let (mut s3, r) = reopen(s2, 301);
    assert_eq!(r, Recovery::Intact);
    assert_eq!((s3.held(A), s3.contains(A, &h(3))), (2, Ok(true)));
}

#[test]
fn restart_loop_never_evicts_by_itself_and_counters_never_go_back() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for n in 1..=10 {
        put(&mut s, A, n).unwrap();
    }
    let (mut ceil, mut time, mut restart) = (0, 0, 0);
    let mut segs = s.live_segments();
    for i in 0..150 {
        let (mut s2, r) = reopen(s, 1000 + i);
        assert_eq!(r, Recovery::Intact);
        assert!(s2.send_ceiling(A) >= ceil);
        assert!(s2.restart_point() > time, "running time went back");
        assert!(s2.restart_point() >= restart);
        s2.raise_send_ceiling(A).unwrap();
        ceil = s2.send_ceiling(A);
        time = s2.time_ceiling();
        restart = s2.restart_point();
        assert_eq!(s2.held(A), 10, "start {i}");
        segs = segs.max(s2.live_segments());
        s = s2;
    }
    // 150 starts at 72 bytes is about 11 KB: a few segments, no wrap.
    assert!(segs <= 6);
    assert_eq!(s.device().violations, 0);
}

#[test]
fn wear_is_spread_over_every_block() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for n in 1..=3000 {
        put(&mut s, A, n).unwrap();
    }
    let e = &s.device().erases;
    let (min, max) = (*e.iter().min().unwrap(), *e.iter().max().unwrap());
    assert!(min > 0, "{e:?}");
    assert!(max - min <= 2, "{e:?}");
    assert_eq!(s.device().violations, 0);
}

// ----- failures -----

#[test]
fn a_failed_write_retries_once_in_a_fresh_segment_then_the_store_is_stuck() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1).unwrap();
    let fp = s.fingerprint(A);
    s.device_mut().fail_progs = 1;
    assert_eq!(put(&mut s, A, 2), Ok(2));
    assert_eq!(s.fault(), None);
    assert_eq!(s.live_segments(), 2);
    assert_ne!(s.fingerprint(A), fp);
    let fp = s.fingerprint(A);
    // Two failures: the packet is not held and nothing moved.
    s.device_mut().fail_progs = 2;
    assert_eq!(put(&mut s, A, 3), Err(StoreError::Write));
    assert_eq!(s.fault(), Some(Fault::Write));
    assert_eq!((s.held(A), s.newest_index(A), s.fingerprint(A)), (2, 2, fp));
    assert_eq!(put(&mut s, A, 3), Err(StoreError::Stuck));
    assert_eq!(s.raise_send_ceiling(A), Err(StoreError::Stuck));
    // Retries while writes still fail stay stuck, then it clears in the same
    // epoch with the same contents.
    s.device_mut().fail_progs_all = true;
    s.device_mut().fail_erases_all = true;
    assert!(s.recover().is_ok(), "recovery writes nothing until it must");
    assert_eq!(s.fault(), None);
    assert_eq!(put(&mut s, A, 3), Err(StoreError::Write));
    assert_eq!(s.fault(), Some(Fault::Write));
    s.device_mut().fail_progs_all = false;
    s.device_mut().fail_erases_all = false;
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    assert_eq!(s.epoch(A), Some(StoreEpoch(1)));
    assert_eq!(s.held(A), 2);
    assert_eq!(put(&mut s, A, 3), Ok(3));
    // Everything survives a restart, torn leftovers included.
    let (mut s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.held(A), 3);
    assert_eq!(s.contains(A, &h(3)), Ok(true));
}

#[test]
fn a_failed_write_that_tears_leaves_a_log_that_recovers() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for n in 1..=5 {
        put(&mut s, A, n).unwrap();
    }
    s.device_mut().fail_tears = true;
    s.device_mut().fail_progs = 1;
    put(&mut s, A, 6).unwrap();
    for n in 7..=40 {
        put(&mut s, A, n).unwrap();
    }
    let (s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.held(A), 40);
}

#[test]
fn too_few_usable_blocks_is_stuck() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    // Every erase fails: the fresh segment cannot be opened.
    s.device_mut().fail_erases_all = true;
    let mut n = 1;
    while put(&mut s, A, n).is_ok() {
        n += 1;
        assert!(n < 200);
    }
    assert_eq!(s.fault(), Some(Fault::Write));
    assert_eq!(s.live_segments(), 1);
    s.device_mut().fail_erases_all = false;
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    assert!(put(&mut s, A, 500).is_ok());
}

#[test]
fn reads_distinguish_not_held_from_failure() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1).unwrap();
    s.device_mut().fail_reads = 1;
    assert_eq!(s.contains(A, &h(1)), Ok(true));
    assert_eq!(s.fault(), None);
    s.device_mut().fail_reads = 2;
    assert_eq!(s.contains(A, &h(1)), Err(StoreError::Read));
    assert_eq!(s.fault(), Some(Fault::Read));
    assert_eq!(s.contains(A, &h(1)), Err(StoreError::Stuck));
    let mut buf = [0u8; 200];
    assert_eq!(
        s.get_by_prefix(A, &h(1).prefix(), &mut buf),
        Err(StoreError::Stuck)
    );
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    assert_eq!(s.contains(A, &h(1)), Ok(true));
    s.device_mut().fail_reads_all = true;
    assert_eq!(s.list_since(A, 0, 4), Err(StoreError::Read));
    s.device_mut().fail_reads_all = false;
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    // A start that cannot read the device is an error, not a new log.
    let mut d = s.into_device();
    d.fail_reads_all = true;
    assert_eq!(
        BlockStore::open(d, Xs(1), None).err(),
        Some(StoreError::Read)
    );
}

// ----- losing segments -----

fn loaded(blocks_of_data: u32) -> (Bs, u32) {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    let mut n = 1;
    while s.live_segments() < blocks_of_data {
        put(&mut s, if n % 2 == 0 { A } else { B }, n).unwrap();
        n += 1;
    }
    s.raise_send_ceiling(A).unwrap();
    (s, n)
}

#[test]
fn losing_the_head_is_a_new_log_with_time_and_epochs_that_cannot_repeat() {
    let (s, _) = loaded(4);
    let (t, head) = (s.time_ceiling(), s.head().block);
    let mut d = s.into_device();
    d.wipe_block(head);
    d.reboot();
    let (mut s, r) = open_on(d, 6);
    assert_eq!(r, Recovery::NewLog(vec![A, B]));
    assert_eq!(s.epoch(A), None);
    assert_eq!(s.slots(), Vec::<Slot>::new());
    assert!(s.restart_point() >= t + START_SKIP_S);
    // Provisioning again: a new log never carries the old epochs.
    s.add_channel(A, StoreEpoch(5)).unwrap();
    assert_eq!(s.held(A), 0);
    assert_eq!(s.send_ceiling(A), 0);
    assert_eq!(put(&mut s, A, 1), Ok(1));
    assert_eq!(s.device().violations, 0);
}

#[test]
fn losing_a_middle_segment_or_the_tail_is_a_new_log() {
    for which in 0..3 {
        let (mut s, _) = loaded(5);
        // Evict once so the tail is not the first block.
        fill_until_eviction(&mut s, A, 10_000);
        let blocks: Vec<u32> = s.segs.iter().map(|g| g.block).collect();
        let victim = match which {
            0 => blocks[0],
            1 => blocks[blocks.len() / 2],
            _ => blocks[blocks.len() - 2],
        };
        let mut d = s.into_device();
        d.wipe_block(victim);
        d.reboot();
        let (_, r) = open_on(d, 6);
        assert!(matches!(r, Recovery::NewLog(_)), "case {which}");
    }
}

#[test]
fn a_block_of_another_log_is_free_space() {
    let (s, _) = loaded(3);
    let (head_before, used) = (s.head().seq, s.head().used);
    let mut d = s.into_device();
    // A stale header of another store with a high sequence in a free block.
    let lay = Lay::new(NOR).unwrap();
    let mut hdr = header_bytes(&lay, 0x1234_5678, head_before + 50);
    hdr.resize(lay.hdr as usize, 0xff);
    let free = (0..8)
        .find(|b| d.peek(*b, 0, 4) == [0xff; 4])
        .expect("a free block");
    d.poke(free, 0, &hdr);
    d.reboot();
    let (s, r) = open_on(d, 6);
    assert_eq!(r, Recovery::Intact);
    assert_eq!((s.head().seq, s.head().used), (head_before, used));
}

#[test]
fn a_new_log_chooses_a_sequence_above_everything_on_the_device() {
    let (s, _) = loaded(3);
    let top = s.head().seq;
    let head = s.head().block;
    let mut d = s.into_device();
    d.wipe_block(head);
    d.reboot();
    let (s, r) = open_on(d, 6);
    assert!(matches!(r, Recovery::NewLog(_)));
    assert!(s.head().seq > top - 1);
    // Reopening the new log is intact and keeps its store id.
    let id = s.store_id;
    let (s, r) = reopen(s, 8);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.store_id, id);
}

// ----- the power cut matrix -----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Put(Slot, u32),
    RaiseSend(Slot),
    RaiseTime,
}

fn workload() -> Vec<Op> {
    let mut v = Vec::new();
    for k in 1..=170u32 {
        v.push(Op::Put(if k % 3 == 0 { B } else { A }, k));
        if k % 41 == 0 {
            v.push(Op::RaiseSend(A));
        }
        if k % 59 == 0 {
            v.push(Op::RaiseTime);
        }
        if k == 100 {
            v.push(Op::RaiseSend(B));
        }
    }
    v
}

/// What the caller was told is durable.
#[derive(Default, Clone)]
struct Model {
    /// (slot, index) -> hash number, appended `Ok` and not reported evicted.
    live: BTreeMap<(Slot, u32), u32>,
    /// every (slot, index) -> number ever attempted
    attempted: BTreeMap<(Slot, u32), u32>,
    send: BTreeMap<Slot, u32>,
    time: u32,
    inflight: Option<(Slot, u32)>,
}

fn setup(geo: Geometry, medium: Medium) -> Bs {
    let mut s = fresh(geo, medium);
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    s
}

/// Runs ops until one fails; applies results to the model. Returns whether
/// every op ran.
fn run(s: &mut Bs, ops: &[Op], m: &mut Model) -> bool {
    for &op in ops {
        match op {
            Op::Put(slot, n) => {
                let idx = s.newest_index(slot) + 1;
                m.inflight = Some((slot, n));
                m.attempted.insert((slot, idx), n);
                let r = put(s, slot, n);
                for d in s.drain_evictions() {
                    m.live.remove(&(d.slot, d.index));
                }
                match r {
                    Ok(i) => {
                        assert_eq!(i, idx);
                        m.live.insert((slot, i), n);
                        m.inflight = None;
                    }
                    Err(_) => return false,
                }
                m.time = m.time.max(s.time_ceiling());
            }
            Op::RaiseSend(slot) => match s.raise_send_ceiling(slot) {
                Ok(c) => {
                    m.send.insert(slot, c);
                    m.time = m.time.max(s.time_ceiling());
                }
                Err(_) => return false,
            },
            Op::RaiseTime => match s.raise_time_ceiling() {
                Ok(c) => m.time = m.time.max(c),
                Err(_) => return false,
            },
        }
    }
    true
}

/// After a cut and a restart: nothing durable is gone, nothing unflushed is
/// held, counters and time are above everything used.
fn check(s: &mut Bs, m: &Model, ctx: &str) {
    for slot in [A, B] {
        assert_eq!(
            s.epoch(slot),
            Some(StoreEpoch(u16::from(slot) + 1)),
            "{ctx}"
        );
        let held = s.held(slot);
        let newest = s.newest_index(slot);
        let oldest = newest + 1 - held;
        // Held is one contiguous run, and each record reads back intact.
        let mut fp = 0u32;
        let mut got = Vec::new();
        let mut since = oldest - 1;
        loop {
            let (list, more) = s.list_since(slot, since, 32).unwrap();
            for (i, pre) in &list {
                got.push((*i, *pre));
                fp ^= u32::from_le_bytes(pre.0);
            }
            if !more {
                break;
            }
            since = list.last().unwrap().0;
        }
        assert_eq!(got.len() as u32, held, "{ctx}");
        for (j, (i, pre)) in got.iter().enumerate() {
            assert_eq!(*i, oldest + j as u32, "{ctx}");
            let n = *m
                .attempted
                .get(&(slot, *i))
                .unwrap_or_else(|| panic!("{ctx}: held {slot}/{i} was never appended"));
            assert_eq!(*pre, h(n).prefix(), "{ctx}");
            let mut buf = [0u8; 200];
            let len = s.get_by_prefix(slot, pre, &mut buf).unwrap().unwrap();
            assert_eq!(&buf[..len], &payload(n, PAY)[..], "{ctx}");
        }
        assert_eq!(s.fingerprint(slot), fp, "{ctx}");
        // No durable record lost.
        for (&(sl, i), &n) in &m.live {
            if sl != slot {
                continue;
            }
            assert!(
                i >= oldest && i <= newest,
                "{ctx}: lost {sl}/{i} (held {oldest}..={newest})"
            );
            assert_eq!(s.contains(slot, &h(n)), Ok(true), "{ctx}");
        }
        if let Some(&c) = m.send.get(&slot) {
            assert!(
                s.send_ceiling(slot) >= c,
                "{ctx}: counter ceiling went back"
            );
        }
    }
    assert!(s.time_ceiling() >= m.time, "{ctx}: time ceiling went back");
    assert!(
        s.restart_point() > m.time,
        "{ctx}: running time could repeat"
    );
}

fn cut_matrix(geo: Geometry, medium: Medium) {
    let ops = workload();
    // Count the steps of a clean run.
    let mut s = setup(geo, medium);
    s.device_mut().arm(u64::MAX, CutMode::Before);
    let mut m = Model::default();
    assert!(run(&mut s, &ops, &mut m));
    let total = s.device().steps();
    assert!(total > 300, "{total}");
    assert!(s.live_segments() >= 4);
    let evicted = m.attempted.len() - m.live.len();
    assert!(evicted > 0, "the workload must evict");
    let mut cuts = 0;
    for step in 1..=total {
        for mode in [CutMode::Before, CutMode::Torn, CutMode::After] {
            let mut s = setup(geo, medium);
            s.device_mut().arm(step, mode);
            let mut m = Model::default();
            let done = run(&mut s, &ops, &mut m);
            assert!(!done, "step {step} {mode:?}");
            let ctx = alloc::format!("{medium:?} step {step} of {total} {mode:?}");
            let mut dev = s.into_device();
            assert_eq!(dev.violations, 0, "{ctx}");
            dev.reboot();
            let (mut s2, r) = open_on(dev, step ^ 0x55);
            assert_eq!(r, Recovery::Intact, "{ctx}");
            check(&mut s2, &m, &ctx);
            // Carry on: the store takes more work, and a second restart is
            // still sound.
            let tail: Vec<Op> = (1000..1030).map(|k| Op::Put(A, k)).collect();
            let mut m2 = Model {
                inflight: None,
                ..m.clone()
            };
            for (&k, &v) in &m.attempted {
                m2.attempted.insert(k, v);
            }
            for (j, op) in tail.iter().enumerate() {
                if let Op::Put(sl, n) = op {
                    m2.attempted.insert((*sl, s2.newest_index(*sl) + 1), *n);
                    let _ = j;
                }
                assert!(run(&mut s2, &[*op], &mut m2), "{ctx}");
            }
            m2.send.insert(A, s2.raise_send_ceiling(A).unwrap());
            for d in s2.drain_evictions() {
                m2.live.remove(&(d.slot, d.index));
            }
            let mut d2 = s2.into_device();
            assert_eq!(d2.violations, 0, "{ctx}");
            d2.reboot();
            let (mut s3, r) = open_on(d2, step ^ 0xaa);
            assert_eq!(r, Recovery::Intact, "{ctx} again");
            check(&mut s3, &m2, &alloc::format!("{ctx} again"));
            cuts += 1;
        }
    }
    assert_eq!(cuts, total * 3);
}

#[test]
fn power_cut_at_every_write_step_on_nor_flash() {
    cut_matrix(NOR, Medium::Nor);
}

#[test]
fn power_cut_at_every_write_step_on_a_card() {
    cut_matrix(CARD, Medium::Card);
}

#[test]
fn repeated_cuts_in_a_restart_loop_never_lose_a_durable_record() {
    // A cut after every few steps, many starts: the log must stay classifiable
    // and every acknowledged record held (single-cut-per-start model).
    for medium in [Medium::Nor, Medium::Card] {
        let geo = if medium == Medium::Nor { NOR } else { CARD };
        let mut s = setup(geo, medium);
        let mut m = Model::default();
        let mut rng = Xs(0x9e37_79b9_7f4a_7c15);
        let mut k = 1u32;
        let mut ceil_a = 0;
        for round in 0..400 {
            let mut ops = Vec::new();
            for _ in 0..(rng.next_u32() % 6) {
                ops.push(Op::Put(if k.is_multiple_of(3) { B } else { A }, k));
                k += 1;
            }
            if rng.next_u32().is_multiple_of(3) {
                ops.push(Op::RaiseSend(A));
            }
            let at = 1 + u64::from(rng.next_u32() % 14);
            let mode =
                [CutMode::Before, CutMode::Torn, CutMode::After][(rng.next_u32() % 3) as usize];
            s.device_mut().arm(at, mode);
            let _ = run(&mut s, &ops, &mut m);
            let mut d = s.into_device();
            assert_eq!(d.violations, 0, "{medium:?} round {round}");
            d.reboot();
            let (s2, r) = open_on(d, round);
            assert_eq!(r, Recovery::Intact, "{medium:?} round {round}");
            s = s2;
            check(&mut s, &m, &alloc::format!("{medium:?} round {round}"));
            let c = s.send_ceiling(A);
            assert!(c >= ceil_a);
            ceil_a = c;
            // The model forgets an in-flight record the log may or may not
            // hold: the next op must see a consistent index.
            m.inflight = None;
            m.attempted.retain(|&(sl, i), _| i <= s.newest_index(sl));
        }
    }
}

// ----- epoch and channel operations across cuts -----

#[test]
fn power_cut_during_provisioning_leaves_the_old_or_the_new_state() {
    for step in 1..=12u64 {
        for mode in [CutMode::Before, CutMode::Torn, CutMode::After] {
            let mut s = setup(NOR, Medium::Nor);
            for n in 1..=30 {
                put(&mut s, A, n).unwrap();
            }
            s.device_mut().arm(step, mode);
            let r1 = s.reset_epoch(A, StoreEpoch(10));
            let r2 = if r1.is_ok() {
                s.remove_channel(B)
            } else {
                Err(StoreError::Stuck)
            };
            let r3 = if r2.is_ok() {
                s.add_channel(B, StoreEpoch(11))
            } else {
                Err(StoreError::Stuck)
            };
            let mut d = s.into_device();
            d.reboot();
            let (s, r) = open_on(d, 9);
            assert_eq!(r, Recovery::Intact, "step {step} {mode:?}");
            let ctx = alloc::format!("step {step} {mode:?}");
            // Acknowledged changes are in; unacknowledged ones are in or out
            // as a whole, never half.
            let ea = s.epoch(A).unwrap();
            if r1.is_ok() {
                assert_eq!(ea, StoreEpoch(10), "{ctx}");
            }
            if ea == StoreEpoch(1) {
                assert_eq!(s.held(A), 30, "{ctx}");
            } else {
                assert_eq!(
                    (ea, s.held(A), s.newest_index(A)),
                    (StoreEpoch(10), 0, 0),
                    "{ctx}"
                );
            }
            if r3.is_ok() {
                assert_eq!(s.epoch(B), Some(StoreEpoch(11)), "{ctx}");
            } else if r2.is_ok() {
                assert!(matches!(s.epoch(B), None | Some(StoreEpoch(11))), "{ctx}");
            }
        }
    }
}

// ----- bit flips -----

#[test]
fn a_flipped_bit_is_never_served_and_never_loses_a_counter() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    let mut k = 1;
    while s.drain_evictions().is_empty() || s.live_segments() < 5 {
        put(&mut s, if k % 3 == 0 { B } else { A }, k).unwrap();
        k += 1;
    }
    s.raise_send_ceiling(A).unwrap();
    s.raise_send_ceiling(A).unwrap();
    let blocks: Vec<(u32, u32)> = s.segs.iter().map(|g| (g.block, g.used)).collect();
    let head = s.head().block;
    let head_end = s.head().used;
    let base = s.device().clone();
    let (mut orig, _) = reopen(s, 1);
    let mut want: BTreeMap<Slot, Vec<(u32, Prefix)>> = BTreeMap::new();
    let mut ceil = BTreeMap::new();
    for slot in [A, B] {
        let held = orig.held(slot);
        let mut out = Vec::new();
        let mut since = orig.newest_index(slot) - held;
        loop {
            let (l, more) = orig.list_since(slot, since, 32).unwrap();
            out.extend(l.iter().copied());
            if !more {
                break;
            }
            since = l.last().unwrap().0;
        }
        want.insert(slot, out);
        ceil.insert(slot, orig.send_ceiling(slot));
    }
    let tcl = orig.time_ceiling();
    let mut new_logs = 0;
    let mut intact = 0;
    let mut flips = 0;
    for (block, used) in blocks {
        let mut off = 0;
        while off < used {
            // Every 3rd byte, bit chosen from the offset.
            let mut d = base.clone();
            d.flip_bit(block, off, (off % 8) as u8);
            d.reboot();
            flips += 1;
            let (mut s, r) = open_on(d, 2);
            match r {
                Recovery::NewLog(_) => new_logs += 1,
                Recovery::Intact => {
                    intact += 1;
                    // Intact is allowed only if nothing durable changed, or
                    // the damage was in the head's final record (a torn tail
                    // looks the same: depot-store.md, Residual).
                    let in_last = block == head && off + 4 >= head_end.saturating_sub(180);
                    for slot in [A, B] {
                        let w = &want[&slot];
                        let held = s.held(slot);
                        let n = s.newest_index(slot);
                        let mut out = Vec::new();
                        let mut since = n - held;
                        loop {
                            let (l, more) = s.list_since(slot, since, 32).unwrap();
                            out.extend(l.iter().copied());
                            if !more {
                                break;
                            }
                            since = l.last().unwrap().0;
                        }
                        if out != *w {
                            assert!(in_last, "flip {block}/{off}: held set changed");
                            assert!(
                                out.len() + 1 >= w.len() && w.starts_with(&out),
                                "flip {block}/{off}"
                            );
                        }
                        assert!(
                            s.send_ceiling(slot) >= ceil[&slot],
                            "flip {block}/{off}: counter ceiling went back"
                        );
                    }
                    assert!(
                        s.time_ceiling() >= tcl,
                        "flip {block}/{off}: time went back"
                    );
                }
            }
            off += 3;
        }
    }
    assert!(
        flips > 800 && new_logs > 100 && intact > 50,
        "{flips} {new_logs} {intact}"
    );
}

// ----- the keyed ceiling copies (spec issue 155) -----

type Saved = (u32, Option<(Slot, u16, u32)>);

#[derive(Default)]
struct KeyedState {
    time: u32,
    send: BTreeMap<(Slot, u16), u32>,
    saves: Vec<Saved>,
    fail: bool,
}

#[derive(Clone, Default)]
struct Keyed(Rc<RefCell<KeyedState>>);

impl CeilingCopies for Keyed {
    fn time(&mut self) -> u32 {
        self.0.borrow().time
    }
    fn send(&mut self, slot: Slot, epoch: StoreEpoch) -> u32 {
        self.0
            .borrow()
            .send
            .get(&(slot, epoch.0))
            .copied()
            .unwrap_or(0)
    }
    fn save(
        &mut self,
        time: u32,
        send: Option<(Slot, StoreEpoch, u32)>,
    ) -> Result<(), StorageError> {
        let mut k = self.0.borrow_mut();
        if k.fail {
            return Err(StorageError);
        }
        k.time = k.time.max(time);
        if let Some((s, e, v)) = send {
            let x = k.send.entry((s, e.0)).or_insert(0);
            *x = (*x).max(v);
        }
        k.saves.push((time, send.map(|(s, e, v)| (s, e.0, v))));
        Ok(())
    }
}

fn open_keyed(dev: SimDev, k: &Keyed, seed: u64) -> (Bs, Recovery) {
    BlockStore::open(dev, Xs(seed), Some(Box::new(k.clone()))).unwrap()
}

#[test]
fn a_card_that_loses_trailing_synced_records_cannot_take_a_ceiling_back() {
    // Without the keyed copy: the log alone goes back.
    for with_copy in [false, true] {
        let k = Keyed::default();
        let dev = SimDev::new(CARD, Medium::Card, 3);
        let (mut s, _) = if with_copy {
            open_keyed(dev, &k, 1)
        } else {
            open_on(dev, 1)
        };
        s.add_channel(A, StoreEpoch(1)).unwrap();
        put(&mut s, A, 1).unwrap();
        let end = s.head().used;
        let head = s.head().block;
        assert_eq!(s.raise_send_ceiling(A), Ok(SEND_RESERVE));
        let t = s.time_ceiling();
        // The card loses everything after the packet: both checkpoints of
        // the raise and the start's resume are gone, as a torn tail.
        let mut d = s.into_device();
        let len = d.geometry().block_size - end;
        d.poke(head, end, &vec![0xa5; len as usize - 512]);
        d.reboot();
        let (s, r) = if with_copy {
            open_keyed(d, &k, 2)
        } else {
            open_on(d, 2)
        };
        assert_eq!(r, Recovery::Intact);
        assert_eq!(s.held(A), 1);
        if with_copy {
            assert_eq!(s.send_ceiling(A), SEND_RESERVE);
            assert!(s.restart_point() > t);
        } else {
            assert!(
                s.send_ceiling(A) < SEND_RESERVE,
                "the log alone is not enough"
            );
        }
    }
}

#[test]
fn the_keyed_copy_is_written_before_the_checkpoints_and_a_stop_between_steps_is_safe() {
    // Steps of one raise: save, cp1 prog, cp1 sync, cp2 prog, cp2 sync.
    for step in 0..=4u64 {
        let k = Keyed::default();
        let mut s = BlockStore::open(
            SimDev::new(CARD, Medium::Card, 3),
            Xs(1),
            Some(Box::new(k.clone())),
        )
        .unwrap()
        .0;
        s.add_channel(A, StoreEpoch(1)).unwrap();
        put(&mut s, A, 1).unwrap();
        // Start's raise done; now one more send raise under test.
        let before = s.send_ceiling(A);
        let saves = k.0.borrow().saves.len();
        let r = if step == 0 {
            // Stop before anything: the keyed write fails.
            k.0.borrow_mut().fail = true;
            let r = s.raise_send_ceiling(A);
            k.0.borrow_mut().fail = false;
            assert_eq!(r, Err(StoreError::Write));
            assert_eq!(k.0.borrow().saves.len(), saves);
            r
        } else {
            s.device_mut().arm(step, CutMode::Before);
            let r = s.raise_send_ceiling(A);
            assert!(r.is_err());
            // The keyed write came first.
            assert_eq!(k.0.borrow().saves.len(), saves + 1, "step {step}");
            assert_eq!(
                k.0.borrow().saves.last().unwrap().1,
                Some((A, 1, before + SEND_RESERVE))
            );
            r
        };
        assert!(r.is_err());
        let mut d = s.into_device();
        d.reboot();
        let (mut s2, rec) = open_keyed(d, &k, 4);
        assert_eq!(rec, Recovery::Intact);
        // Nothing is ever below the highest value any step could have let
        // out; at step 0 nothing was released.
        let c = s2.send_ceiling(A);
        assert!(c >= before, "step {step}");
        if step > 0 {
            assert_eq!(
                c,
                before + SEND_RESERVE,
                "the keyed copy covers it, step {step}"
            );
        }
        assert_eq!(s2.held(A), 1);
        let n = s2.raise_send_ceiling(A).unwrap();
        assert!(n > c);
    }
}

// ----- hold-back, fingerprint and the segment end check -----

fn list_fp(s: &mut Bs, slot: Slot) -> u32 {
    let held = s.held(slot);
    let mut since = s.newest_index(slot) - held;
    let mut fp = 0;
    loop {
        let (l, more) = s.list_since(slot, since, 32).unwrap();
        for (_, pre) in &l {
            fp ^= u32::from_le_bytes(pre.0);
        }
        if !more {
            break;
        }
        since = l.last().unwrap().0;
    }
    fp
}

#[test]
fn evicted_block_is_held_back_after_a_hole() {
    // A failed erase leaves a bad block; after a restart it is a hole inside
    // the live region, so ring order can reach the evicted tail.
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    while s.live_segments() < 3 {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    let segs = s.live_segments();
    s.device_mut().fail_erases = 1;
    while s.live_segments() == segs {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    assert_eq!(s.bad.len(), 1);
    for _ in 0..60 {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    let (s, r) = reopen(s, 3);
    assert_eq!(r, Recovery::Intact);
    let base = s.device().clone();
    let mut reached = 0;
    for step in 1..=150u64 {
        for mode in [CutMode::Before, CutMode::Torn, CutMode::After] {
            let mut d = base.clone();
            d.reboot();
            let (mut s, _) = open_on(d, 1);
            s.device_mut().arm(step, mode);
            let mut acked = Vec::new();
            let mut k = n;
            while let Ok(i) = put(&mut s, A, k) {
                acked.push((i, k));
                k += 1;
                if k > n + 600 {
                    break;
                }
            }
            let mut d = s.into_device();
            d.reboot();
            let (mut s2, r) = open_on(d, 2);
            if r != Recovery::Intact {
                reached += 1;
                continue;
            }
            for (_, k) in acked.iter().rev().take(5) {
                assert_eq!(s2.contains(A, &h(*k)), Ok(true));
            }
        }
    }
    assert_eq!(reached, 0, "cuts that gave a new log");
}

#[test]
fn fingerprint_stays_exact_when_a_damaged_segment_is_evicted() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    while s.live_segments() < 4 {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    // Damage a record in the middle of the tail segment.
    let tail = s.segs.front().unwrap().block;
    let off = s.lay.hdr + 5 * 192;
    s.device_mut().flip_bit(tail, off + 30, 1);
    while s.drain_evictions().is_empty() {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    let fp = list_fp(&mut s, A);
    assert_eq!(s.fingerprint(A), fp, "fingerprint after the segment went");
}

#[test]
fn evicted_block_is_held_back_when_a_retry_wraps_to_it() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    while s.live_segments() < 3 {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    let segs = s.live_segments();
    s.device_mut().fail_erases = 1;
    while s.live_segments() == segs {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    for _ in 0..60 {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    let (s, r) = reopen(s, 3);
    assert_eq!(r, Recovery::Intact);
    let base = s.device().clone();
    let mut bad = Vec::new();
    for pre in 0..120u32 {
        for step in 1..=8u64 {
            for mode in [CutMode::Torn, CutMode::After] {
                let mut d = base.clone();
                d.reboot();
                let (mut s, _) = open_on(d, 1);
                let mut k = n;
                for _ in 0..pre {
                    put(&mut s, A, k).unwrap();
                    k += 1;
                }
                let before = s.live_segments();
                s.device_mut().fail_erases = 1;
                s.device_mut().arm(step, mode);
                let mut j = 0;
                while put(&mut s, A, k).is_ok() && j < 60 {
                    k += 1;
                    j += 1;
                }
                let _ = before;
                let mut d = s.into_device();
                d.reboot();
                let (_, r) = open_on(d, 2);
                if r != Recovery::Intact {
                    bad.push((pre, step, mode));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn a_segment_that_ends_before_its_recorded_gap_is_a_new_log() {
    // The last record of a non-head segment is a packet of B and B has no
    // later records, so only the end vs gap-from check can see it go.
    let make = |damage: bool| {
        let mut s = nor();
        s.add_channel(A, StoreEpoch(1)).unwrap();
        s.add_channel(B, StoreEpoch(2)).unwrap();
        let mut n = 1;
        loop {
            let used = s.head().used;
            let rec = s.lay.pad(RECORD_OVERHEAD + PAY as u32);
            let last = used + rec <= s.lay.limit && used + 2 * rec > s.lay.limit;
            if last && s.live_segments() >= 2 {
                break;
            }
            put(&mut s, A, n).unwrap();
            n += 1;
        }
        let (block, off) = (s.head().block, s.head().used);
        put(&mut s, B, n).unwrap();
        n += 1;
        for _ in 0..3 {
            put(&mut s, A, n).unwrap();
            n += 1;
        }
        assert!(s.segs.iter().any(|g| g.block == block && g.used > off));
        let mut d = s.into_device();
        if damage {
            d.flip_bit(block, off + 40, 2);
        }
        d.reboot();
        open_on(d, 5).1
    };
    assert_eq!(make(false), Recovery::Intact);
    assert!(matches!(make(true), Recovery::NewLog(_)));
}

#[test]
fn usable_blocks_below_reserve_plus_two_after_an_erase_failure_is_stuck_at_once() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    while s.head().used + 2 * s.lay.pad(RECORD_OVERHEAD + PAY as u32) <= s.lay.limit {
        put(&mut s, A, n).unwrap();
        n += 1;
    }
    let head = s.head().block;
    let ring: Vec<u32> = (1..=5).map(|k| (head + k) % 8).collect();
    s.bad.extend(ring[1..5].iter().copied());
    s.device_mut().fail_erases = 1;
    let mut r = put(&mut s, A, n);
    if r.is_ok() {
        r = put(&mut s, A, n + 1);
    }
    assert_eq!(r, Err(StoreError::Write));
    assert_eq!(s.fault(), Some(Fault::Write));
    assert_eq!(s.device().erases.iter().sum::<u32>(), 1, "no retry");
}

#[test]
fn the_index_bound_counts_minimum_records_at_the_program_unit() {
    let g = Geometry {
        block_size: 4096,
        block_count: 16,
        prog_size: 4,
    };
    let bound = index_bound(g, 9);
    // 63 records per segment at prog 4: 62 bytes padded to 64.
    let seg = size_of::<Seg>() as u64;
    let cap = |n: u64| n + n / 2 + 36;
    let want = cap(16 * 63) * 2 + cap(16 * 9) * 16 + (16 + 8 + 4) * seg + 16 * (17 * 4 + 4 * 8);
    assert_eq!(bound, want);
    // Fewer channels, a smaller bound; 0 means 9.
    assert!(index_bound(g, 3) < index_bound(g, 9));
    assert!(index_bound(g, 1) < index_bound(g, 3));
    assert_eq!(index_bound(g, 0), bound);
    // A coarser program unit pads the minimum record up: fewer records.
    let coarse = Geometry { prog_size: 64, ..g };
    assert!(index_bound(coarse, 9) < bound);
    // A geometry the store refuses has no bound.
    assert_eq!(
        index_bound(
            Geometry {
                block_size: 100,
                ..g
            },
            9
        ),
        0
    );
}

/// Heap bytes the index holds: the capacity of every list it owns.
fn index_bytes(s: &Bs) -> u64 {
    let chans: usize = s
        .chans
        .iter()
        .map(|c| {
            c.frags.capacity() * size_of::<u16>() + c.counts.capacity() * size_of::<SegCount>()
        })
        .sum();
    let segs: usize = s
        .segs
        .iter()
        .map(|g| {
            assert!(g.skips.len() <= MAX_SKIPS);
            g.epochs.capacity() * size_of::<(Slot, StoreEpoch)>()
                + g.skips.capacity() * size_of::<(u32, u32)>()
        })
        .sum();
    (chans + segs + s.segs.capacity() * size_of::<Seg>()) as u64
}

/// Fills a store with minimum-size packets, wrapping the log several times,
/// and checks after every append that the index never exceeds the bound.
/// `pick` chooses the channel for each append from `chans` provisioned;
/// `reset_every`, when set, gives the picked channel a new epoch that often.
fn fill_with_minimum_records(
    g: Geometry,
    medium: Medium,
    chans: u8,
    reset_every: Option<u32>,
    pick: impl Fn(u32) -> u8,
) {
    let mut s = fresh(g, medium);
    s.set_max_channels(usize::from(chans)).unwrap();
    for slot in 0..chans {
        s.add_channel(slot, StoreEpoch(u16::from(slot) + 1))
            .unwrap();
    }
    let bound = index_bound(g, usize::from(chans));
    let mut peak = 0;
    let mut epoch = 100;
    let target =
        5 * g.block_count * (g.block_size / s.lay.pad(RECORD_OVERHEAD + MIN_PAYLOAD as u32));
    for n in 1..=target {
        let slot = pick(n) % chans;
        if let Some(k) = reset_every
            && n % k == 0
        {
            epoch += 1;
            s.reset_epoch(slot, StoreEpoch(epoch)).unwrap();
        }
        s.append(
            slot,
            h(n),
            &payload(n, MIN_PAYLOAD),
            &p(),
            Millis::from(n) * 1000,
        )
        .unwrap();
        let held = index_bytes(&s);
        peak = peak.max(held);
        assert!(held <= bound, "append {n}: {held} > {bound}");
    }
    assert!(s.live_segments() >= 2, "the log never wrapped");
    // The bound is not vacuous when nothing is reset.
    if reset_every.is_none() {
        assert!(peak * 4 >= bound, "peak {peak} of {bound}");
    }
}

/// A fixed-seed pseudo-random channel picker, chosen before the test.
fn picker(seed: u64) -> impl Fn(u32) -> u8 {
    move |n| {
        let mut x = seed ^ u64::from(n).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 29;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        (x >> 33) as u8
    }
}

fn fill_patterns(g: Geometry, medium: Medium) {
    for chans in [1, 3, 9] {
        fill_with_minimum_records(g, medium, chans, None, |_| 0);
        fill_with_minimum_records(g, medium, chans, None, |n| n as u8);
        fill_with_minimum_records(g, medium, chans, None, picker(0x5EED_0243));
        // One channel fills, is evicted by another, then the first returns.
        fill_with_minimum_records(g, medium, chans, None, |n| (n / 400) as u8);
        // Epoch resets as often as a few per segment.
        fill_with_minimum_records(g, medium, chans, Some(7), picker(0x5EED_0244));
    }
}

#[test]
fn the_index_never_exceeds_its_bound_on_the_small_nor_geometry() {
    let nor = Geometry {
        block_size: 4096,
        block_count: 16,
        prog_size: 4,
    };
    fill_patterns(nor, Medium::Nor);
}

#[test]
fn the_index_never_exceeds_its_bound_on_the_card_geometry() {
    let card = Geometry {
        block_size: 65536,
        block_count: 16,
        prog_size: 512,
    };
    fill_patterns(card, Medium::Card);
}

#[test]
fn a_store_at_its_channel_limit_refuses_one_more() {
    let mut s = nor();
    s.set_max_channels(2).unwrap();
    s.add_channel(0, StoreEpoch(1)).unwrap();
    s.add_channel(1, StoreEpoch(2)).unwrap();
    assert_eq!(
        s.add_channel(2, StoreEpoch(3)),
        Err(StoreError::ChannelLimit)
    );
}

#[test]
fn lowering_max_channels_below_the_live_channels_is_refused() {
    let mut s = nor();
    s.set_max_channels(2).unwrap();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    assert_eq!(s.set_max_channels(1), Err(StoreError::ChannelLimit));
    assert!(s.add_channel(2, StoreEpoch(3)).is_err());
    let (mut s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.set_max_channels(1), Err(StoreError::ChannelLimit));
    s.set_max_channels(2).unwrap();
    s.set_max_channels(0).unwrap();
}

#[test]
fn the_index_never_exceeds_its_bound_on_a_512_block_depot() {
    let g = Geometry {
        block_size: 4096,
        block_count: 512,
        prog_size: 4,
    };
    fill_with_minimum_records(g, Medium::Nor, 9, None, |n| n as u8);
}

// A failed sync leaves the program pending; the next sync makes it durable.
// The record is repeated in a fresh segment, and the abandoned copy past the
// retired head's recorded end must not cost the log (spec #266, #208).

#[test]
fn a_failed_sync_on_an_append_keeps_the_log() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1).unwrap();
    s.device_mut().fail_syncs = 1;
    assert_eq!(put(&mut s, A, 2), Ok(2));
    let (mut s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!((s.held(A), s.newest_index(A)), (2, 2));
    assert_eq!(s.contains(A, &h(2)), Ok(true));
    assert_eq!(put(&mut s, A, 3), Ok(3));
}

#[test]
fn a_failed_sync_on_a_checkpoint_keeps_the_log() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1).unwrap();
    s.device_mut().fail_syncs = 1;
    let r = s.raise_ceilings(false, Some(A)).unwrap();
    let send = r.send.unwrap();
    let (s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.held(A), 1);
    assert!(s.send_ceiling(A) >= send);
}

/// `fails` failed syncs before each append in turn, on every kind of write
/// the append can cause (record, checkpoint, new segment, mark): the log
/// stays, every acknowledged packet is held once and the indices run on. Two
/// failures fault the store; a retry clears it and the append is repeated.
fn failed_sync_at_each_append(geo: Geometry, medium: Medium, fails: u32) {
    let per = geo.block_size / (180u32.div_ceil(geo.prog_size) * geo.prog_size);
    let total = per * 3;
    for j in 1..=total {
        let mut s = fresh(geo, medium);
        s.add_channel(A, StoreEpoch(1)).unwrap();
        for n in 1..=total {
            if n == j {
                s.device_mut().fail_syncs = fails;
            }
            if put(&mut s, A, n) != Ok(n) {
                assert_eq!(s.fault(), Some(Fault::Write), "j {j} n {n}");
                assert_eq!(s.recover(), Ok(Recovery::Intact), "j {j} n {n}");
                assert_eq!(put(&mut s, A, n), Ok(n), "j {j} n {n}");
            }
        }
        let (mut s, r) = reopen(s, 5);
        assert_eq!(r, Recovery::Intact, "j {j}");
        assert_eq!((s.held(A), s.newest_index(A)), (total, total), "j {j}");
        for n in 1..=total {
            assert_eq!(s.contains(A, &h(n)), Ok(true), "j {j} n {n}");
        }
        assert_eq!(put(&mut s, A, total + 1), Ok(total + 1), "j {j}");
        let (_, r) = reopen(s, 6);
        assert_eq!(r, Recovery::Intact, "j {j}");
    }
}

#[test]
fn a_failed_sync_at_any_append_keeps_the_log_on_nor_flash() {
    failed_sync_at_each_append(NOR, Medium::Nor, 1);
    failed_sync_at_each_append(NOR, Medium::Nor, 2);
}

#[test]
fn a_failed_sync_at_any_append_keeps_the_log_on_a_card() {
    failed_sync_at_each_append(CARD, Medium::Card, 1);
    failed_sync_at_each_append(CARD, Medium::Card, 2);
}

/// FULL means the channel lost a record to eviction, in every store: an
/// eviction that takes only another channel's records leaves it unset.
fn full_is_per_channel<S: Store>(s: &mut S) {
    let put = |s: &mut S, slot: Slot, n: u32| {
        s.append(slot, h(n), &payload(n, PAY), &p(), Millis::from(n) * 1000)
            .unwrap()
    };
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    // More than a segment of A, so the tail segment holds only A.
    let mut n = 1;
    while n <= 40 {
        put(s, A, n);
        n += 1;
    }
    put(s, B, n);
    n += 1;
    assert!(s.drain_evictions().is_empty());
    let mut dropped = Vec::new();
    while dropped.is_empty() {
        put(s, A, n);
        n += 1;
        dropped = s.drain_evictions();
    }
    assert!(dropped.iter().all(|d| d.slot == A));
    assert!(s.is_full(A));
    assert!(!s.is_full(B));
    assert_eq!(s.held(B), 1);
    // Once B's record goes too, B is FULL.
    while s.held(B) == 1 {
        put(s, A, n);
        n += 1;
    }
    assert!(s.is_full(B));
}

#[test]
fn full_is_per_channel_in_the_block_store_and_the_model_store() {
    let mut s = nor();
    full_is_per_channel(&mut s);
    let (s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert!(s.is_full(A) && s.is_full(B));
    let mut m = super::super::store::MemStore::new(NOR.block_count, NOR.block_size).unwrap();
    full_is_per_channel(&mut m);
}

#[test]
fn index_u32_max_is_held_listed_and_then_exhausted() {
    let mut s = nor();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.chans[0].newest = u32::MAX - 1;
    assert_eq!(put(&mut s, A, 1), Ok(u32::MAX));
    assert_eq!(put(&mut s, A, 2), Err(StoreError::IndexExhausted));
    let (mut s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!((s.held(A), s.newest_index(A)), (1, u32::MAX));
    assert_eq!(s.contains(A, &h(1)), Ok(true));
    let (v, more) = s.list_since(A, 0, 8).unwrap();
    assert_eq!((v.len(), v[0].0, more), (1, u32::MAX, false));
    assert_eq!(s.list_since(A, u32::MAX, 8).unwrap(), (Vec::new(), false));
    assert_eq!(put(&mut s, A, 2), Err(StoreError::IndexExhausted));
    assert_eq!(s.held(A), 1);
}

/// After an open's sync fails, its header may still land and supersede the
/// head, so no later write may go in the old head.
fn failed_open_then_append(provision: impl Fn(&mut Bs) -> Result<(), StoreError>) {
    let mut s = nor();
    s.set_max_channels(2).unwrap();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    put(&mut s, A, 1).unwrap();
    put(&mut s, B, 2).unwrap();
    assert!(provision(&mut s).is_err());
    assert_eq!(put(&mut s, A, 3), Ok(2));
    let (mut s, r) = reopen(s, 5);
    assert_eq!(r, Recovery::Intact);
    assert_eq!(s.contains(A, &h(3)), Ok(true));
    assert_eq!(s.newest_index(A), 2);
}

#[test]
fn a_failed_open_on_reset_epoch_keeps_later_appends() {
    failed_open_then_append(|s| {
        s.device_mut().fail_syncs = 1;
        s.reset_epoch(B, StoreEpoch(3))
    });
}

#[test]
fn a_failed_open_on_add_channel_keeps_later_appends() {
    failed_open_then_append(|s| {
        s.remove_channel(B)?;
        s.device_mut().fail_syncs = 1;
        s.add_channel(2, StoreEpoch(3))
    });
}

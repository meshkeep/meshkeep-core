//! Tests of the file-backed depot store: power loss at every write boundary,
//! torn tail against earlier damage, restarts, eviction, send counters, the
//! time ceiling and successor marks.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_core::depot::store::{
    Fault, Recovery, SEND_RESERVE, START_SKIP_S, Slot, Store, StoreError, TIME_RESERVE_S,
};
use meshkeep_core::{PacketHash, Path, Prefix, StoreEpoch};
use meshkeep_host::filestore::{Config, Device, FileStore, MemDevice};

const CFG: Config = Config {
    block_size: 4096,
    block_count: 8,
    prog_size: 256,
};
const LEN: usize = 4096 * 8;
const A: Slot = 0;
const B: Slot = 1;

fn ids() -> Box<dyn FnMut() -> u32> {
    let mut n = 0x5100_0000u32;
    Box::new(move || {
        n += 1;
        n
    })
}

fn h(n: u16) -> PacketHash {
    let b = n.to_be_bytes();
    PacketHash([b[0], b[1], b[0] ^ 1, b[1] ^ 2, b[0], 0, 0, 1])
}

fn pref(n: u16) -> Prefix {
    h(n).prefix()
}

fn p() -> Path {
    Path::empty(2)
}

/// A packet's record is 27 bytes plus path and payload, padded to 256.
fn padded(payload: usize) -> u32 {
    (27 + payload as u32).div_ceil(256) * 256
}

type MemStore = FileStore<MemDevice>;

fn mem() -> MemStore {
    FileStore::open_device(MemDevice::new(LEN), CFG, ids())
        .unwrap()
        .0
}

fn reopen(s: MemStore) -> (MemStore, Recovery) {
    let dev = MemDevice::from_image(s.into_device().data);
    FileStore::open_device(dev, CFG, ids()).unwrap()
}

fn put<D: Device>(s: &mut FileStore<D>, slot: Slot, n: u16, len: usize) -> Result<u32, StoreError> {
    s.append(slot, h(n), &vec![n as u8; len], &p(), n as u64 * 1000)
}

/// File position of the record just appended.
fn last_rec<D: Device>(s: &FileStore<D>, len: usize) -> u64 {
    let (b, used) = s.head_position().unwrap();
    s.file_pos(b, used - padded(len))
}

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        Tmp(std::env::temp_dir().join(format!("mkstore-{}-{n}.sto", std::process::id())))
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn open_file(path: &std::path::Path) -> (FileStore, Recovery) {
    FileStore::open(path, CFG, ids()).unwrap()
}

fn listed<D: Device>(s: &mut FileStore<D>, slot: Slot) -> Vec<(u32, Prefix)> {
    let mut out = Vec::new();
    loop {
        let since = out.last().map_or(0, |e: &(u32, Prefix)| e.0);
        let (v, more) = s.list_since(slot, since, 32).unwrap();
        out.extend(v);
        if !more {
            return out;
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
struct ChanSnap {
    slot: Slot,
    epoch: StoreEpoch,
    newest: u32,
    held: u32,
    fp: u32,
    oldest: Option<u64>,
    full: bool,
    ceiling: u32,
    list: Vec<(u32, Prefix)>,
}

fn snap<D: Device>(s: &mut FileStore<D>, slots: &[Slot]) -> Vec<ChanSnap> {
    slots
        .iter()
        .filter_map(|&slot| {
            let epoch = s.epoch(slot)?;
            Some(ChanSnap {
                slot,
                epoch,
                newest: s.newest_index(slot),
                held: s.held(slot),
                fp: s.fingerprint(slot),
                oldest: s.oldest_arrival(slot),
                full: s.is_full(slot),
                ceiling: s.send_ceiling(slot),
                list: listed(s, slot),
            })
        })
        .collect()
}

// -- acceptance ---------------------------------------------------------------

#[test]
fn truncating_inside_the_last_record_keeps_the_first_nineteen() {
    let src = Tmp::new();
    let (start, end, full_len): (u64, u64, u64);
    {
        let (mut s, rec) = open_file(&src.0);
        assert_eq!(rec, Recovery::NewLog(vec![]));
        s.add_channel(A, StoreEpoch(7)).unwrap();
        for n in 1..=19 {
            put(&mut s, A, n, 100).unwrap();
        }
        put(&mut s, A, 20, 100).unwrap();
        start = last_rec(&s, 100);
        full_len = 27 + 100;
        end = start + full_len;
    }
    let image = fs::read(&src.0).unwrap();
    let work = Tmp::new();
    for cut in start..=end {
        let mut bytes = image[..cut as usize].to_vec();
        // A file cut short reads as zeros beyond its end.
        bytes.resize(image.len(), 0);
        fs::write(&work.0, &bytes).unwrap();
        let (mut s, rec) = open_file(&work.0);
        assert_eq!(rec, Recovery::Intact, "cut {cut}");
        assert_eq!(s.epoch(A), Some(StoreEpoch(7)));
        let expect = if cut == end { 20 } else { 19 };
        assert_eq!(s.held(A), expect, "cut {cut}");
        assert_eq!(s.newest_index(A), expect);
        let mut buf = [0u8; 200];
        for n in 1..=expect as u16 {
            assert_eq!(s.get_by_prefix(A, &pref(n), &mut buf), Ok(Some(100)));
            assert!(buf[..100].iter().all(|&b| b == n as u8));
        }
        // The torn tail is discarded in the same epoch and the log goes on.
        if cut != end {
            assert_eq!(put(&mut s, A, 20, 100), Ok(20));
        }
    }
}

#[test]
fn damage_to_a_durable_record_starts_a_new_epoch() {
    let src = Tmp::new();
    let mut mid = 0;
    let last;
    {
        let (mut s, _) = open_file(&src.0);
        s.add_channel(A, StoreEpoch(7)).unwrap();
        for n in 1..=20 {
            put(&mut s, A, n, 100).unwrap();
            if n == 10 {
                mid = last_rec(&s, 100);
            }
        }
        last = last_rec(&s, 100);
    }
    let image = fs::read(&src.0).unwrap();
    let work = Tmp::new();

    // A byte in the middle: unrecoverable, the channel is gone.
    let mut bytes = image.clone();
    bytes[mid as usize + 40] ^= 0x10;
    fs::write(&work.0, &bytes).unwrap();
    let (mut s, rec) = open_file(&work.0);
    assert_eq!(rec, Recovery::NewLog(vec![A]));
    assert_eq!(s.epoch(A), None);
    assert_eq!(s.held(A), 0);
    // The new log takes the channel again, in a new epoch.
    s.add_channel(A, StoreEpoch(8)).unwrap();
    assert_eq!(put(&mut s, A, 1, 100), Ok(1));
    drop(s);
    let (s, rec) = open_file(&work.0);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!((s.epoch(A), s.held(A)), (Some(StoreEpoch(8)), 1));

    // A byte in the last record is a torn tail: same epoch, 19 held.
    let mut bytes = image.clone();
    bytes[last as usize + 40] ^= 0x10;
    fs::write(&work.0, &bytes).unwrap();
    let (s, rec) = open_file(&work.0);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!((s.epoch(A), s.held(A)), (Some(StoreEpoch(7)), 19));

    // A damaged header leaves no log.
    let mut bytes = image;
    bytes[9] ^= 0x01;
    fs::write(&work.0, &bytes).unwrap();
    let (s, rec) = open_file(&work.0);
    assert!(matches!(rec, Recovery::NewLog(_)));
    assert_eq!(s.epoch(A), None);
}

#[test]
fn reopen_keeps_everything_the_announcement_reports() {
    let src = Tmp::new();
    let before;
    {
        let (mut s, _) = open_file(&src.0);
        s.add_channel(A, StoreEpoch(7)).unwrap();
        s.add_channel(B, StoreEpoch(9)).unwrap();
        // Enough to evict several segments.
        for n in 1..=150u16 {
            put(&mut s, if n % 3 == 0 { B } else { A }, n, 100).unwrap();
        }
        s.raise_send_ceiling(A).unwrap();
        s.raise_send_ceiling(A).unwrap();
        s.raise_send_ceiling(B).unwrap();
        before = snap(&mut s, &[A, B]);
        assert!(before[0].full && before[1].full);
        assert!(before[0].held < 80);
    }
    let (mut s, rec) = open_file(&src.0);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(snap(&mut s, &[A, B]), before);
    assert_eq!(s.send_ceiling(A), 2 * SEND_RESERVE);
    // And again, after a write.
    put(&mut s, A, 1000, 50).unwrap();
    let before = snap(&mut s, &[A, B]);
    drop(s);
    let (mut s, _) = open_file(&src.0);
    assert_eq!(snap(&mut s, &[A, B]), before);
}

// -- eviction -------------------------------------------------------------------

#[test]
fn eviction_is_by_segment_across_channels_and_keeps_the_reserve() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    let mut dropped = Vec::new();
    for n in 1..=150u16 {
        put(&mut s, if n % 2 == 0 { A } else { B }, n, 100).unwrap();
        dropped.extend(s.drain_evictions());
        assert!(s.live_segments() + s.reserve() <= CFG.block_count + 1);
        assert!(s.usage_permille() <= 1000);
    }
    assert!(!dropped.is_empty());
    // Both channels lose records, oldest first, and arrival indices stay a
    // contiguous run per channel.
    for slot in [A, B] {
        let gone: Vec<u32> = dropped
            .iter()
            .filter(|d| d.slot == slot)
            .map(|d| d.index)
            .collect();
        assert!(!gone.is_empty(), "slot {slot}");
        assert_eq!(gone, (1..=gone.len() as u32).collect::<Vec<_>>());
        assert!(s.is_full(slot));
        let l = listed(&mut s, slot);
        assert_eq!(l.len() as u32, s.held(slot));
        assert_eq!(l[0].0, gone.len() as u32 + 1);
        assert!(l.windows(2).all(|w| w[1].0 == w[0].0 + 1));
        assert_eq!(l.last().unwrap().0, s.newest_index(slot));
        let fp = l.iter().fold(0, |a, e| a ^ u32::from_le_bytes(e.1.0));
        assert_eq!(s.fingerprint(slot), fp);
        assert!(s.oldest_arrival(slot).is_some());
    }
    // A dropped packet is "not held", a held one is returned.
    let d = dropped[0];
    let mut buf = [0u8; 200];
    assert_eq!(
        s.get_by_prefix(d.slot, &d.hash.prefix(), &mut buf),
        Ok(None)
    );
    assert!(!s.contains(d.slot, &d.hash).unwrap());
    let (mut s2, rec) = reopen(s);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s2.contains(d.slot, &d.hash), Ok(false));
}

#[test]
fn removed_and_reset_channels_leave_dead_space_until_evicted() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    for n in 1..=6 {
        put(&mut s, A, n, 100).unwrap();
        put(&mut s, B, 100 + n, 100).unwrap();
    }
    s.reset_epoch(A, StoreEpoch(3)).unwrap();
    assert_eq!((s.held(A), s.newest_index(A), s.send_ceiling(A)), (0, 0, 0));
    assert_eq!(s.reset_epoch(A, StoreEpoch(1)), Err(StoreError::EpochInUse));
    assert_eq!(
        s.add_channel(A, StoreEpoch(5)),
        Err(StoreError::ChannelLimit)
    );
    s.remove_channel(B).unwrap();
    let (mut s, rec) = reopen(s);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s.epoch(A), Some(StoreEpoch(3)));
    assert_eq!(s.epoch(B), None);
    assert_eq!(s.held(A), 0);
    // The removed channel's epoch is still carried by its records.
    assert_eq!(s.add_channel(B, StoreEpoch(2)), Err(StoreError::EpochInUse));
    s.add_channel(B, StoreEpoch(4)).unwrap();
    assert_eq!(put(&mut s, B, 1, 10), Ok(1));
}

// -- power loss ---------------------------------------------------------------

enum Call {
    Add(Slot, u16),
    Put(Slot, u16, usize),
    Raise(Slot),
    Reset(Slot, u16),
    Remove(Slot),
}

fn scenario() -> Vec<Call> {
    let mut v = vec![Call::Add(A, 1), Call::Add(B, 2)];
    for n in 1..=96u16 {
        v.push(Call::Put(if n % 3 == 0 { B } else { A }, n, 100));
        if n % 24 == 0 {
            v.push(Call::Raise(A));
        }
        if n == 50 {
            v.push(Call::Reset(B, 3));
        }
    }
    v.push(Call::Remove(B));
    v.push(Call::Put(A, 97, 100));
    v
}

fn apply<D: Device>(s: &mut FileStore<D>, c: &Call) {
    match *c {
        Call::Add(slot, e) => s.add_channel(slot, StoreEpoch(e)).unwrap(),
        Call::Put(slot, n, len) => {
            put(s, slot, n, len).unwrap();
        }
        Call::Raise(slot) => {
            s.raise_send_ceiling(slot).unwrap();
        }
        Call::Reset(slot, e) => s.reset_epoch(slot, StoreEpoch(e)).unwrap(),
        Call::Remove(slot) => s.remove_channel(slot).unwrap(),
    }
}

fn find(v: &[ChanSnap], slot: Slot) -> Option<&ChanSnap> {
    v.iter().find(|c| c.slot == slot)
}

/// What a recovered store may look like after a cut inside call `j + 1`:
/// the state before it, the state after it, or (when the call evicted
/// before writing its record) the earlier state minus the evicted segment.
fn check_recovered(rec: &[ChanSnap], before: &[ChanSnap], after: &[ChanSnap], at: &str) {
    if rec == before || rec == after {
        return;
    }
    for slot in [A, B] {
        let (b, a, r) = (find(before, slot), find(after, slot), find(rec, slot));
        let Some(r) = r else {
            // Gone: only a call that removed or never added it.
            assert!(a.is_none() || b.is_none(), "{at}: slot {slot} lost");
            continue;
        };
        let known = [b, a].into_iter().flatten().collect::<Vec<_>>();
        assert!(known.iter().any(|k| k.epoch == r.epoch), "{at}: epoch");
        let same_epoch: Vec<&&ChanSnap> = known.iter().filter(|k| k.epoch == r.epoch).collect();
        let lo = same_epoch.iter().map(|k| k.newest).min().unwrap();
        let hi = same_epoch.iter().map(|k| k.newest).max().unwrap();
        assert!((lo..=hi).contains(&r.newest), "{at}: newest {}", r.newest);
        let clo = same_epoch.iter().map(|k| k.ceiling).min().unwrap();
        let chi = same_epoch.iter().map(|k| k.ceiling).max().unwrap();
        assert!((clo..=chi).contains(&r.ceiling), "{at}: ceiling");
        assert!(r.list.windows(2).all(|w| w[1].0 == w[0].0 + 1), "{at}: run");
        if let Some(l) = r.list.last() {
            assert_eq!(l.0, r.newest, "{at}: newest entry");
        }
        for e in &r.list {
            assert!(
                same_epoch.iter().any(|k| k.list.contains(e)),
                "{at}: entry {e:?} was never held"
            );
        }
        // Whatever both states hold survives.
        if let (Some(b), Some(a)) = (b, a)
            && b.epoch == r.epoch
            && a.epoch == r.epoch
        {
            for e in b.list.iter().filter(|e| a.list.contains(e)) {
                assert!(r.list.contains(e), "{at}: lost {e:?}");
            }
        }
        let fp = r.list.iter().fold(0, |x, e| x ^ u32::from_le_bytes(e.1.0));
        assert_eq!(r.fp, fp, "{at}: fingerprint");
        assert_eq!(r.held as usize, r.list.len(), "{at}: held");
    }
}

/// Cuts power inside each device write of a scripted run, at many offsets,
/// with the rest of the write left as it was (`garbage` false) or smashed.
fn power_loss_sweep(garbage: bool, stride: usize) {
    let (mut s, rec) = FileStore::open_device(MemDevice::new(LEN), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::NewLog(vec![]));
    let base_writes = s.device().writes.len();
    let calls = scenario();
    // Writes made once call j has returned, and the state it left.
    let mut done = vec![base_writes];
    let mut snaps = vec![snap(&mut s, &[A, B])];
    for c in &calls {
        apply(&mut s, c);
        done.push(s.device().writes.len());
        snaps.push(snap(&mut s, &[A, B]));
    }
    let writes = s.device().writes.clone();
    // The number of cuts that dropped a held packet and so were checked
    // against the weaker rule.
    let mut checked = 0;
    let mut image = vec![0u8; LEN];
    let mut j = 0;
    for (i, (pos, data)) in writes.iter().enumerate() {
        while j + 1 < done.len() && done[j + 1] <= i {
            j += 1;
        }
        let n = data.len();
        let mut cuts: Vec<usize> = (0..=n.min(66)).collect();
        cuts.extend((66..n).step_by(stride));
        cuts.extend([n.saturating_sub(2), n.saturating_sub(1), n]);
        cuts.sort_unstable();
        cuts.dedup();
        if i >= base_writes {
            for k in cuts {
                let mut img = image.clone();
                let at = *pos as usize;
                img[at..at + k].copy_from_slice(&data[..k]);
                if garbage {
                    img[at + k..at + n].fill(0xA5);
                }
                let (mut r, rec) =
                    FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
                let at_s = format!("write {i} cut {k}");
                assert_eq!(rec, Recovery::Intact, "{at_s}");
                let got = snap(&mut r, &[A, B]);
                let after = snaps.get(j + 1).unwrap_or(&snaps[j]);
                check_recovered(&got, &snaps[j], after, &at_s);
                checked += 1;
                // The store takes writes again in the same epoch.
                if let Some(c) = got.iter().find(|c| c.slot == A) {
                    let n = c.newest;
                    assert_eq!(put(&mut r, A, 1000, 20), Ok(n + 1), "{at_s}: append");
                    assert_eq!(r.epoch(A), Some(c.epoch));
                    assert!(r.send_ceiling(A) >= c.ceiling);
                }
            }
        }
        image[*pos as usize..*pos as usize + n].copy_from_slice(data);
    }
    assert!(checked > 1000, "{checked}");
}

#[test]
fn power_loss_at_every_write_boundary_leaves_a_classifiable_log() {
    power_loss_sweep(false, 23);
}

#[test]
fn power_loss_with_a_smashed_write_leaves_a_classifiable_log() {
    power_loss_sweep(true, 47);
}

#[test]
fn damage_to_any_earlier_byte_of_a_synced_log_is_a_new_epoch_or_a_torn_tail() {
    // Flip one byte at every record start and header of a log of three
    // segments: damage in the last record only is a torn tail, damage
    // anywhere earlier starts a new epoch. Nothing is silently accepted.
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut starts = Vec::new();
    for n in 1..=40u16 {
        put(&mut s, A, n, 100).unwrap();
        starts.push(last_rec(&s, 100));
    }
    let image = s.into_device().data;
    let last = *starts.last().unwrap();
    for &pos in &starts {
        for delta in [0u64, 2, 3, 100] {
            let mut img = image.clone();
            img[(pos + delta) as usize] ^= 0x01;
            let (s, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
            if pos == last {
                assert_eq!(rec, Recovery::Intact, "pos {pos} +{delta}");
                assert_eq!(s.held(A), 39);
                assert_eq!(s.epoch(A), Some(StoreEpoch(1)));
            } else {
                assert_eq!(rec, Recovery::NewLog(vec![A]), "pos {pos} +{delta}");
                assert_eq!(s.epoch(A), None);
            }
        }
    }
}

// -- restarts and counters ------------------------------------------------------

#[test]
fn a_start_that_stores_and_sends_nothing_writes_nothing() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for n in 1..=3 {
        put(&mut s, A, n, 100).unwrap();
    }
    let mut image = s.into_device().data;
    let before = image.clone();
    for _ in 0..300 {
        let (mut s, rec) =
            FileStore::open_device(MemDevice::from_image(image), CFG, ids()).unwrap();
        assert_eq!(rec, Recovery::Intact);
        assert_eq!(s.held(A), 3);
        assert!(s.drain_evictions().is_empty());
        assert!(s.device().writes.is_empty());
        image = s.into_device().data;
    }
    assert_eq!(image, before);
}

#[test]
fn a_restart_loop_costs_two_checkpoints_a_start_and_never_repeats_a_counter() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for n in 1..=3 {
        put(&mut s, A, n, 100).unwrap();
    }
    let mut image = s.into_device().data;
    let starts = 150u32;
    let mut sent_up_to = 0;
    let mut evicted = 0;
    let mut segments = 0;
    for start in 0..starts {
        let (mut s, rec) =
            FileStore::open_device(MemDevice::from_image(image), CFG, ids()).unwrap();
        assert_eq!(rec, Recovery::Intact);
        // The first value of this start is above every value ever sent.
        assert!(s.send_ceiling(A) >= sent_up_to, "start {start}");
        let ceiling = s.raise_send_ceiling(A).unwrap();
        assert!(ceiling > sent_up_to);
        sent_up_to = ceiling;
        assert_eq!(s.send_ceiling(A), (start + 1) * SEND_RESERVE);
        // Two records, two writes; plus a header, its checkpoint and the old
        // head's successor mark when a segment opens.
        let w = &s.device().writes;
        let headers = w.iter().filter(|(_, d)| d.starts_with(b"MKST")).count();
        assert_eq!(w.len(), 2 + 3 * headers, "start {start}");
        segments += headers;
        evicted += s.drain_evictions().len();
        let mut dev = s.into_device();
        // Lose the second checkpoint on some starts: the first still holds
        // the ceiling.
        if start % 2 == 1 {
            let (pos, d) = dev.writes.last().unwrap().clone();
            dev.data[pos as usize..pos as usize + d.len()].fill(0);
        }
        image = dev.data;
    }
    // 150 starts of two 256-byte records: 77 KB, about 22 segments, not 150.
    assert!(segments <= 24, "{segments} segments");
    assert!(evicted <= 3);
    let (s, _) = FileStore::open_device(MemDevice::from_image(image), CFG, ids()).unwrap();
    assert!(s.send_ceiling(A) >= sent_up_to);
}

#[test]
fn restarts_after_a_torn_append_do_not_eat_the_log() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 100).unwrap();
    let mut image = s.into_device().data;
    for round in 0..25u16 {
        let (mut s, rec) =
            FileStore::open_device(MemDevice::from_image(image), CFG, ids()).unwrap();
        assert_eq!(rec, Recovery::Intact);
        assert_eq!(s.held(A), 1 + round as u32);
        // Each start costs the start's time raise (two checkpoints, the
        // first being the resume checkpoint) and the packet, 768 bytes, of
        // the 3328 a segment holds after its header, checkpoint and mark
        // slot; the torn fragments cost nothing.
        assert!(
            s.live_segments() <= 2 + round as u32 * 768 / 3328,
            "round {round}"
        );
        assert_eq!(put(&mut s, A, 2 + round, 100), Ok(2 + round as u32));
        // The next append is cut off after 40 bytes.
        let (b, used) = s.head_position().unwrap();
        let pos = s.file_pos(b, used) as usize;
        let mut dev = s.into_device();
        let frag = [0x7Fu8; 40];
        dev.data[pos..pos + 40].copy_from_slice(&frag);
        image = dev.data;
    }
}

#[test]
fn a_lost_ceiling_record_never_lets_a_sent_value_repeat() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let c1 = s.raise_send_ceiling(A).unwrap();
    // The second checkpoint lost: the first still carries the ceiling.
    let writes = s.device().writes.clone();
    let image = s.into_device().data;
    let n = writes.len();
    let kill = |img: &mut Vec<u8>, w: usize| {
        let (pos, d) = &writes[w];
        img[*pos as usize..*pos as usize + d.len()].fill(0);
    };
    let mut img = image.clone();
    kill(&mut img, n - 1);
    let (s, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s.send_ceiling(A), c1);
    // Both lost: the earlier ceiling stands, and nothing above it was sent.
    let mut img = image.clone();
    kill(&mut img, n - 1);
    kill(&mut img, n - 2);
    let (s, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s.send_ceiling(A), 0);
    // Only the first lost leaves a hole before a valid record: damage.
    let mut img = image.clone();
    kill(&mut img, n - 2);
    let (_, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::NewLog(vec![A]));
    // A new epoch restarts the counter.
    let (mut s, _) = FileStore::open_device(MemDevice::from_image(image), CFG, ids()).unwrap();
    s.reset_epoch(A, StoreEpoch(2)).unwrap();
    assert_eq!(s.send_ceiling(A), 0);
    assert_eq!(s.raise_send_ceiling(A), Ok(SEND_RESERVE));
    let (s, _) = reopen(s);
    assert_eq!(s.send_ceiling(A), SEND_RESERVE);
}

// -- failures -------------------------------------------------------------------

#[test]
fn a_failed_write_is_repeated_once_in_a_fresh_segment() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 100).unwrap();
    let segs = s.live_segments();
    s.fail_next_writes(1);
    assert_eq!(put(&mut s, A, 2, 100), Ok(2));
    assert_eq!(s.live_segments(), segs + 1);
    assert_eq!(s.fault(), None);
    let (mut s, rec) = reopen(s);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s.held(A), 2);
    assert_eq!(listed(&mut s, A).len(), 2);
}

#[test]
fn a_second_failed_write_faults_until_recovery() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 100).unwrap();
    s.set_fail_writes(true);
    assert_eq!(put(&mut s, A, 2, 100), Err(StoreError::Write));
    assert_eq!(s.fault(), Some(Fault::Write));
    assert_eq!(put(&mut s, A, 3, 100), Err(StoreError::Stuck));
    assert_eq!(s.raise_send_ceiling(A), Err(StoreError::Stuck));
    // Still failing: still stuck. Then the device recovers.
    s.set_fail_writes(false);
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    assert_eq!(s.fault(), None);
    assert_eq!((s.held(A), s.newest_index(A)), (1, 1));
    assert_eq!(put(&mut s, A, 2, 100), Ok(2));
}

#[test]
fn reads_distinguish_not_held_from_failure() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 100).unwrap();
    let mut buf = [0u8; 200];
    assert_eq!(s.get_by_prefix(A, &pref(2), &mut buf), Ok(None));
    assert_eq!(
        s.get_by_prefix(A, &pref(1), &mut buf[..10]),
        Err(StoreError::TooLong)
    );
    // One failed read is retried.
    s.fail_next_reads(1);
    assert_eq!(s.get_by_prefix(A, &pref(1), &mut buf), Ok(Some(100)));
    // Two in a row fault the store, never "not held".
    s.fail_next_reads(2);
    assert_eq!(
        s.get_by_prefix(A, &pref(1), &mut buf),
        Err(StoreError::Read)
    );
    assert_eq!(s.fault(), Some(Fault::Read));
    assert_eq!(
        s.get_by_prefix(A, &pref(1), &mut buf),
        Err(StoreError::Stuck)
    );
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    assert_eq!(s.get_by_prefix(A, &pref(1), &mut buf), Ok(Some(100)));
}

#[test]
fn a_record_that_fails_its_crc_when_read_is_unrecoverable_unless_it_is_in_the_tail() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut at = Vec::new();
    for n in 1..=40u16 {
        put(&mut s, A, n, 100).unwrap();
        at.push(last_rec(&s, 100));
    }
    assert!(s.live_segments() >= 3);
    let mut buf = [0u8; 200];
    let corrupt = |s: &mut MemStore, pos: u64| s.device_mut().data[pos as usize + 60] ^= 0x04;

    // A middle segment, not the tail: a new log.
    corrupt(&mut s, at[20]);
    assert_eq!(
        s.get_by_prefix(A, &pref(21), &mut buf),
        Err(StoreError::Corrupt)
    );
    assert_eq!(s.fault(), Some(Fault::Corrupt));
    assert_eq!(s.recover(), Ok(Recovery::NewLog(vec![A])));
    assert_eq!(s.epoch(A), None);

    // In the tail segment: just evicted.
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for n in 1..=40u16 {
        put(&mut s, A, n, 100).unwrap();
    }
    let held = s.held(A);
    // Header, the new log's checkpoint and the channel's, the start's time
    // raise (two checkpoints), then record 1.
    let first = s.file_pos(0, 1280);
    corrupt(&mut s, first);
    assert_eq!(s.get_by_prefix(A, &pref(1), &mut buf), Ok(None));
    assert_eq!(s.fault(), None);
    assert!(s.held(A) < held);
    let gone = s.drain_evictions();
    assert!(gone.iter().any(|d| d.index == 1));
    assert!(!s.contains(A, &h(1)).unwrap());
}

#[test]
fn argument_errors_and_geometry() {
    let mut s = mem();
    assert_eq!(put(&mut s, A, 1, 10), Err(StoreError::UnknownChannel));
    s.add_channel(A, StoreEpoch(1)).unwrap();
    assert_eq!(
        s.add_channel(A, StoreEpoch(2)),
        Err(StoreError::ChannelLimit)
    );
    put(&mut s, A, 1, 10).unwrap();
    assert_eq!(put(&mut s, A, 1, 10), Err(StoreError::Duplicate));
    assert_eq!(put(&mut s, A, 2, 5000), Err(StoreError::TooLong));
    assert_eq!(s.remove_channel(B), Err(StoreError::UnknownChannel));
    let bad = Config {
        block_size: 100,
        ..CFG
    };
    assert!(FileStore::open_device(MemDevice::new(LEN), bad, ids()).is_err());
    // Nine channels fit a checkpoint; a tenth is refused.
    for slot in 1..9u8 {
        s.add_channel(slot, StoreEpoch(10 + slot as u16)).unwrap();
    }
    assert_eq!(
        s.add_channel(9, StoreEpoch(30)),
        Err(StoreError::ChannelLimit)
    );
    let (s, rec) = reopen(s);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s.epoch(8), Some(StoreEpoch(18)));
}

#[test]
fn another_geometry_is_a_new_log() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 10).unwrap();
    let other = Config {
        prog_size: 128,
        ..CFG
    };
    let dev = MemDevice::from_image(s.into_device().data);
    let (s, rec) = FileStore::open_device(dev, other, ids()).unwrap();
    assert!(matches!(rec, Recovery::NewLog(_)));
    assert_eq!(s.epoch(A), None);
}

// -- failed syncs and writes, hostile files -------------------------------------

/// Appends 40 packets (few enough that nothing is evicted), with the device failing from the `skip`-th sync (or
/// write) onwards for `n` operations. Returns the acknowledged packets and
/// the store.
fn run_with_failures(syncs: bool, skip: u32, n: u32) -> (MemStore, Vec<u16>) {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    if syncs {
        s.fail_syncs_after(skip, n);
    } else {
        s.fail_writes_after(skip, n);
    }
    let mut acked = Vec::new();
    for k in 1..=40u16 {
        match put(&mut s, A, k, 100) {
            Ok(_) => acked.push(k),
            Err(_) => {
                // The caller retries a faulted store every so often.
                assert_eq!(s.recover(), Ok(Recovery::Intact));
            }
        }
        if s.fault().is_some() {
            assert_eq!(s.recover(), Ok(Recovery::Intact));
        }
    }
    (s, acked)
}

fn check_restart_keeps(s: MemStore, acked: &[u16], at: &str) {
    let (mut r, rec) = reopen(s);
    assert_eq!(rec, Recovery::Intact, "{at}");
    assert_eq!(r.epoch(A), Some(StoreEpoch(1)), "{at}");
    let held = listed(&mut r, A);
    let want: Vec<Prefix> = acked.iter().map(|&k| pref(k)).collect();
    // Every acknowledged packet is held; a packet whose write was reported
    // failed may also be (it landed), but nothing else.
    for w in &want {
        assert!(held.iter().any(|e| e.1 == *w), "{at}: lost {w:?}");
    }
    assert!(held.windows(2).all(|w| w[1].0 == w[0].0 + 1), "{at}");
    assert!(held.len() <= 40, "{at}");
}

#[test]
fn a_failed_sync_leaves_the_store_recoverable() {
    for k in 0..70 {
        let (s, acked) = run_with_failures(true, k, 1);
        check_restart_keeps(s, &acked, &format!("sync {k}"));
        let (s, acked) = run_with_failures(true, k, 2);
        check_restart_keeps(s, &acked, &format!("syncs {k}+2"));
    }
}

#[test]
fn a_failed_write_never_repeats_a_sequence_number() {
    for k in 0..90 {
        let (s, acked) = run_with_failures(false, k, 1);
        check_restart_keeps(s, &acked, &format!("write {k}"));
        let (s, acked) = run_with_failures(false, k, 2);
        check_restart_keeps(s, &acked, &format!("writes {k}+2"));
    }
}

/// The firmware store does not blank a record whose sync failed: it stays
/// valid past the retired segment's end, repeated in the next segment. Such
/// a log, copied off a card, must read intact here too.
#[test]
fn a_record_left_past_a_retired_segments_end_is_ignored() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    for k in 1..=3 {
        put(&mut s, A, k, 100).unwrap();
    }
    s.fail_syncs_after(0, 1);
    put(&mut s, A, 4, 100).unwrap();
    put(&mut s, A, 5, 100).unwrap();
    let mut dev = s.into_device();
    // Undo the blanking: the last write of zeros goes back to the record
    // written there before it.
    let (zi, zpos) = dev
        .writes
        .iter()
        .enumerate()
        .rev()
        .find(|(_, (_, b))| b.len() == 256 && b.iter().all(|&x| x == 0))
        .map(|(i, (pos, _))| (i, *pos))
        .unwrap();
    let rec = dev.writes[..zi]
        .iter()
        .rev()
        .find(|(pos, _)| *pos == zpos)
        .map(|(_, b)| b.clone())
        .unwrap();
    let at = zpos as usize;
    dev.data[at..at + rec.len()].copy_from_slice(&rec);
    let (mut r, rec) = FileStore::open_device(MemDevice::from_image(dev.data), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    let held: Vec<Prefix> = listed(&mut r, A).into_iter().map(|(_, p)| p).collect();
    assert_eq!(held, (1..=5).map(pref).collect::<Vec<_>>());
}

fn headers_of(img: &[u8]) -> Vec<u32> {
    (0..CFG.block_count as usize)
        .filter(|b| &img[b * 4096..b * 4096 + 4] == b"MKST")
        .map(|b| u32::from_le_bytes(img[b * 4096 + 12..b * 4096 + 16].try_into().unwrap()))
        .collect()
}

#[test]
fn no_sequence_number_is_on_the_device_twice() {
    for k in 0..90 {
        let (s, _) = run_with_failures(false, k, 1);
        let mut seqs = headers_of(&s.into_device().data);
        seqs.sort_unstable();
        let n = seqs.len();
        seqs.dedup();
        assert_eq!(seqs.len(), n, "write {k}");
    }
}

/// A tiny deterministic generator for the fuzz seeds below.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

fn open_never_panics(img: Vec<u8>) {
    let r = FileStore::open_device(MemDevice::from_image(img), CFG, ids());
    if let Ok((mut s, _)) = r {
        // And the opened store is usable.
        let _ = s.add_channel(A, StoreEpoch(0x77));
        let _ = put(&mut s, A, 1, 10);
        let _ = listed(&mut s, A);
    }
}

#[test]
fn opening_any_file_content_never_panics() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    for n in 1..=45u16 {
        put(&mut s, if n % 2 == 0 { A } else { B }, n, 100).unwrap();
    }
    let good = s.into_device().data;
    let mut rng = Lcg(0x4d4b_0001);
    // Random bytes, zeros and ones.
    open_never_panics(vec![0; LEN]);
    open_never_panics(vec![0xFF; LEN]);
    for _ in 0..40 {
        open_never_panics((0..LEN).map(|_| rng.next() as u8).collect());
    }
    // A valid store with a few random bytes changed.
    for _ in 0..400 {
        let mut img = good.clone();
        for _ in 0..1 + rng.next() % 6 {
            let at = rng.next() as usize % LEN;
            img[at] = rng.next() as u8;
        }
        open_never_panics(img);
    }
    // Every block header with a hostile sequence, tail or length, and a
    // matching CRC where the CRC is the only check in the way.
    let hostile = [0u32, 1, 0x7FFF_FFFF, 0xFFFF_FFFE, 0xFFFF_FFFF];
    for b in 0..CFG.block_count as usize {
        for &seq in &hostile {
            let mut img = good.clone();
            let h = &mut img[b * 4096..b * 4096 + 20];
            h[12..16].copy_from_slice(&seq.to_le_bytes());
            let crc = crc32_ieee(&h[..16]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            open_never_panics(img);
        }
    }
    // A header at the top of the sequence range on an otherwise empty file.
    let mut img = vec![0u8; LEN];
    let mut h = Vec::new();
    h.extend_from_slice(b"MKST");
    h.extend_from_slice(&[1, 12, 8, 0]);
    h.extend_from_slice(&7u32.to_le_bytes());
    h.extend_from_slice(&u32::MAX.to_le_bytes());
    let crc = crc32_ieee(&h);
    h.extend_from_slice(&crc.to_le_bytes());
    img[..20].copy_from_slice(&h);
    let (s, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert!(matches!(rec, Recovery::NewLog(_)));
    assert_eq!(s.fault(), None);
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

// -- time ceiling and successor marks --------------------------------------------

/// Offset of the mark slot in a segment: the last program unit.
const MARK_AT: u32 = 4096 - 256;

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Block of the segment with sequence `seq`.
fn block_of(img: &[u8], seq: u32) -> usize {
    (0..8)
        .find(|&b| &img[b * 4096..b * 4096 + 4] == b"MKST" && le32(&img[b * 4096 + 12..]) == seq)
        .unwrap()
}

#[test]
fn checkpoint_is_24_plus_11n_and_carries_the_time_ceiling() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    let ceiling = s.raise_time_ceiling().unwrap();
    assert_eq!(ceiling, START_SKIP_S + TIME_RESERVE_S);
    let (pos, rec) = s.device().writes.last().unwrap().clone();
    assert_eq!(le16(&rec), 24 + 11 * 2);
    assert_eq!(rec[2], 2, "kind");
    assert_eq!(rec[3], 2, "channels");
    assert_eq!(le32(&rec[8..]), ceiling, "time ceiling at offset 8");
    // Channel entries: slot, epoch, newest index, send ceiling.
    assert_eq!(rec[20], A);
    assert_eq!(le16(&rec[21..]), 1);
    assert_eq!(rec[31], B);
    assert_eq!(le16(&rec[32..]), 2);
    assert!(pos > 0);
}

#[test]
fn a_new_segment_marks_the_old_head_after_it_is_opened() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    while s.live_segments() < 2 {
        put(&mut s, A, n, 100).unwrap();
        n += 1;
    }
    let w = &s.device().writes;
    let hdr = w.iter().rposition(|(_, d)| d.starts_with(b"MKST")).unwrap();
    // Header, its checkpoint, then the old head's mark, then the packet.
    let (pos, mark) = &w[hdr + 2];
    let head = s.head_position().unwrap().0;
    assert_eq!(*pos, s.file_pos(0, MARK_AT));
    assert_eq!(le16(mark), 15);
    assert_eq!(mark[2], 3, "kind");
    assert_eq!(le32(&mark[3..]), 2, "successor sequence");
    assert_eq!(le32(&mark[7..]), head, "successor block");
    assert_eq!(w.len(), hdr + 4);
    // Records stop before the mark slot.
    let img = s.device().data.clone();
    let (r, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(r.held(A), u32::from(n) - 1);
}

#[test]
fn attack_lost_head_segment_is_a_new_log() {
    // #121: the head is erased or unreadable. Its predecessor's mark shows
    // it was opened, so the older segment is not taken for an intact head:
    // its packets would be silently gone and counters would resume below
    // values already sent.
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.add_channel(B, StoreEpoch(2)).unwrap();
    let mut n = 1;
    while s.live_segments() < 3 {
        put(&mut s, A, n, 100).unwrap();
        n += 1;
    }
    let sent = s.raise_send_ceiling(A).unwrap();
    let ceiling = s.time_ceiling();
    let head = s.head_position().unwrap().0 as usize;
    let mut img = s.into_device().data;
    for (what, fill) in [("erased", 0xFFu8), ("zeroed", 0x00)] {
        let mut lost = img.clone();
        lost[head * 4096..head * 4096 + 4096].fill(fill);
        let (mut r, rec) = FileStore::open_device(MemDevice::from_image(lost), CFG, ids()).unwrap();
        assert_eq!(rec, Recovery::NewLog(vec![A, B]), "{what}");
        assert_eq!(r.epoch(A), None);
        // Running time resumes from the highest ceiling left, never above
        // what was durable.
        assert!(r.restart_point() <= ceiling + START_SKIP_S, "{what}");
        r.add_channel(A, StoreEpoch(3)).unwrap();
        assert_eq!(r.send_ceiling(A), 0);
        assert!(sent > 0);
    }
    // Only the header lost: the same.
    img[head * 4096 + 9] ^= 1;
    let (_, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::NewLog(vec![A, B]));
}

#[test]
fn a_cut_before_the_mark_loses_nothing_and_the_next_start_marks() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    while s.live_segments() < 2 {
        put(&mut s, A, n, 100).unwrap();
        n += 1;
    }
    let held = s.held(A);
    // Undo the mark and the packet after it: power was cut between opening
    // the new segment and marking the old head.
    let w = s.device().writes.clone();
    let hdr = w.iter().rposition(|(_, d)| d.starts_with(b"MKST")).unwrap();
    let mut img = s.into_device().data;
    for (pos, d) in &w[hdr + 2..] {
        img[*pos as usize..*pos as usize + d.len()].fill(0);
    }
    let (mut r, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(r.held(A), held - 1);
    assert_eq!(r.epoch(A), Some(StoreEpoch(1)));
    // The first write of the start marks the predecessor.
    put(&mut r, A, 500, 100).unwrap();
    let (pos, mark) = r.device().writes[0].clone();
    assert_eq!(pos, r.file_pos(0, MARK_AT));
    assert_eq!(mark[2], 3);
    // And a later loss of the head is then seen.
    let head = r.head_position().unwrap().0 as usize;
    let mut img = r.into_device().data;
    img[head * 4096..head * 4096 + 4096].fill(0);
    let (_, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::NewLog(vec![A]));
}

#[test]
fn a_failed_mark_opens_one_more_segment() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut n = 1;
    // Fill the first segment, then fail the write after the next header and
    // its checkpoint: the mark.
    while s.head_position().unwrap().1 + 256 <= MARK_AT {
        put(&mut s, A, n, 100).unwrap();
        n += 1;
    }
    s.fail_writes_after(2, 1);
    put(&mut s, A, n, 100).unwrap();
    // Seq 2 was opened but not marked; seq 3 was opened and seq 2 marked.
    let img = s.device().data.clone();
    let b2 = block_of(&img, 2);
    let mark = &img[b2 * 4096 + MARK_AT as usize..];
    assert_eq!(mark[2], 3);
    assert_eq!(le32(&mark[3..]), 3);
    let (r, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(r.held(A), u32::from(n));
}

#[test]
fn attack_lost_trailing_checkpoint_never_lowers_the_restart_point() {
    // B2: a time raise is two checkpoints. Losing the newest one (as a
    // microSD card may) leaves the other, so the restart point is still
    // above every time the depot reported under that ceiling.
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 100).unwrap();
    let c = s.raise_time_ceiling().unwrap();
    let w = s.device().writes.clone();
    let mut img = s.into_device().data;
    let (pos, d) = &w[w.len() - 1];
    img[*pos as usize..*pos as usize + d.len()].fill(0);
    let (r, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(r.restart_point(), c + START_SKIP_S);
    assert!(r.time_ceiling() < r.restart_point());
}

#[test]
fn every_start_resumes_above_every_ceiling_before_it() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut image = s.into_device().data;
    let mut highest = 0;
    for start in 0..40u32 {
        let (mut s, rec) =
            FileStore::open_device(MemDevice::from_image(image), CFG, ids()).unwrap();
        assert_eq!(rec, Recovery::Intact);
        assert!(s.restart_point() > highest, "start {start}");
        assert!(s.time_ceiling() < s.restart_point());
        // Some starts report time and run on, some report nothing.
        for _ in 0..(start % 3) {
            highest = s.raise_time_ceiling().unwrap();
        }
        if start % 5 == 0 {
            // A start that appends raises before using any time.
            let r = s.restart_point();
            put(&mut s, A, start as u16 + 1, 20).unwrap();
            assert!(s.time_ceiling() >= r + TIME_RESERVE_S);
            highest = s.time_ceiling();
        }
        image = s.into_device().data;
    }
}

#[test]
fn appends_raise_the_time_ceiling_when_their_time_reaches_it() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.append(A, h(1), &[1; 20], &p(), 1000).unwrap();
    let c = s.time_ceiling();
    assert_eq!(c, START_SKIP_S + TIME_RESERVE_S);
    let before = s.device().writes.len();
    // Below the ceiling: one write, the packet.
    s.append(A, h(2), &[2; 20], &p(), u64::from(c - 1) * 1000)
        .unwrap();
    assert_eq!(s.device().writes.len(), before + 1);
    // At it: two checkpoints, then the packet.
    s.append(A, h(3), &[3; 20], &p(), u64::from(c) * 1000)
        .unwrap();
    assert_eq!(s.device().writes.len(), before + 4);
    assert_eq!(s.time_ceiling(), c + TIME_RESERVE_S);
    // A stuck store raises nothing and stores nothing.
    s.fail_next_writes(2);
    let c2 = s.time_ceiling();
    assert!(
        s.append(A, h(4), &[4; 20], &p(), u64::from(c2) * 1000)
            .is_err()
    );
    assert_eq!(s.time_ceiling(), c2);
    // A retry carries running time on: no new restart point.
    let r = s.restart_point();
    assert_eq!(s.recover(), Ok(Recovery::Intact));
    assert_eq!((s.restart_point(), s.time_ceiling()), (r, c2));
}

#[test]
fn a_new_log_resumes_from_the_highest_time_ceiling_found() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    let mut at = Vec::new();
    for n in 1..=30u16 {
        put(&mut s, A, n, 100).unwrap();
        at.push(last_rec(&s, 100));
    }
    for _ in 0..3 {
        s.raise_time_ceiling().unwrap();
    }
    let c = s.time_ceiling();
    let mut img = s.into_device().data;
    img[at[5] as usize + 40] ^= 0x10;
    let (r, rec) = FileStore::open_device(MemDevice::from_image(img), CFG, ids()).unwrap();
    assert_eq!(rec, Recovery::NewLog(vec![A]));
    assert_eq!(r.restart_point(), c + START_SKIP_S);
    // The new log's own checkpoint carries it on.
    let (r, rec) = reopen(r);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(r.restart_point(), c + START_SKIP_S);
}

// -- content hash (ADR 0032) --------------------------------------------------

/// The depot passes the content hash and the canonical form; a reopened log
/// keeps both, and a copy of the packet with any MAC bytes names the same
/// record.
#[test]
fn records_keep_the_content_hash_and_canonical_payload_across_a_reopen() {
    use meshkeep_core::{ChannelSecret, MemberKeys, canonicalize, channel, content_hash};
    let keys = MemberKeys::derive(&ChannelSecret([7; 16]));
    let genuine = channel::seal(&keys, &[1; 40]).unwrap();
    let mut canonical = genuine.clone();
    canonicalize(&mut canonical);
    let hash = content_hash(&genuine);

    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    s.append(A, hash, &canonical, &p(), 1000).unwrap();
    let (mut s, rec) = reopen(s);
    assert_eq!(rec, Recovery::Intact);

    let mut variant = genuine.clone();
    variant[1] ^= 0x5a;
    assert!(s.contains(A, &content_hash(&variant)).unwrap());
    assert_eq!(
        s.append(A, content_hash(&variant), &variant, &p(), 2000),
        Err(StoreError::Duplicate)
    );
    assert_eq!(s.held(A), 1);
    assert_eq!(
        s.fingerprint(A),
        u32::from_le_bytes(hash.0[..4].try_into().unwrap())
    );

    let mut buf = [0u8; 184];
    let n = s
        .get_by_prefix(A, &hash.prefix(), &mut buf)
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], &canonical[..]);
    assert_eq!(&channel::open(&keys, &buf[..n]).unwrap()[..], &[1u8; 40]);
    assert_eq!(channel::restore_mac(&keys, &buf[..n]).unwrap(), genuine);
}

#[test]
fn failed_report_write_can_be_retried_after_reopening_the_log() {
    let mut s = mem();
    s.add_channel(A, StoreEpoch(1)).unwrap();
    put(&mut s, A, 1, 100).unwrap();
    s.set_fail_writes(true);
    assert_eq!(put(&mut s, A, 2, 100), Err(StoreError::Write));
    let (mut s, _) = reopen(s);
    assert!(s.contains(A, &h(1)).unwrap());
    assert!(!s.contains(A, &h(2)).unwrap());
    put(&mut s, A, 2, 100).unwrap();
    let (mut s, _) = reopen(s);
    assert_eq!(s.held(A), 2);
    assert!(s.contains(A, &h(2)).unwrap());
}

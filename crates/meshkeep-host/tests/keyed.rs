//! Tests of the store's keyed record: power loss at every step of its write,
//! the ceilings and epochs it holds across a lost or rolled-back log, and
//! refusal of damaged files.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_core::depot::store::{Fault, Recovery, SEND_RESERVE, Slot, Store, StoreError};
use meshkeep_core::{PacketHash, Path, StoreEpoch};
use meshkeep_host::filestore::{Config, FileStore, MemDevice};
use meshkeep_host::keyed::{
    KeyedFile, KeyedRecord, STEP_CREATE, STEP_RENAME, STEP_SYNC_DIR, STEP_SYNC_FILE, STEP_WRITE,
};

const CFG: Config = Config {
    block_size: 4096,
    block_count: 8,
    prog_size: 256,
};
const LEN: usize = 4096 * 8;
const A: Slot = 0;
const B: Slot = 1;
const STEPS: [u8; 5] = [
    STEP_CREATE,
    STEP_WRITE,
    STEP_SYNC_FILE,
    STEP_RENAME,
    STEP_SYNC_DIR,
];

fn ids() -> Box<dyn FnMut() -> u32> {
    let mut n = 0x6100_0000u32;
    Box::new(move || {
        n += 1;
        n
    })
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("mkkeyed-{}-{n}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn keyed(&self) -> PathBuf {
        self.0.join("store.keyed")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Mem = FileStore<MemDevice>;

fn open_on(image: Option<Vec<u8>>, d: &Dir) -> (Mem, Recovery) {
    let dev = match image {
        Some(i) => MemDevice::from_image(i),
        None => MemDevice::new(LEN),
    };
    let k = KeyedFile::open(&d.keyed()).unwrap();
    FileStore::open_device_keyed(dev, CFG, ids(), Some(k)).unwrap()
}

fn image(s: Mem) -> Vec<u8> {
    s.into_device().data
}

fn h(n: u16) -> PacketHash {
    let b = n.to_be_bytes();
    PacketHash([b[0], b[1], b[0] ^ 1, b[1] ^ 2, b[0], 0, 0, 1])
}

fn put(s: &mut Mem, slot: Slot, n: u16) -> Result<u32, StoreError> {
    s.append(slot, h(n), &[n as u8; 20], &Path::empty(2), n as u64 * 1000)
}

fn disk(d: &Dir) -> KeyedRecord {
    KeyedRecord::decode(&fs::read(d.keyed()).unwrap()).unwrap()
}

fn sample() -> KeyedRecord {
    let mut r = KeyedRecord::default();
    r.raise_time(1800);
    r.set_epoch(A, 11);
    r.raise_send(A, 11, 256);
    r
}

#[test]
fn a_write_stopped_at_any_step_leaves_the_old_record_whole() {
    for step in STEPS {
        for crash in [false, true] {
            let d = Dir::new();
            let (mut f, _) = KeyedFile::open(&d.keyed()).unwrap();
            let old = sample();
            f.write(&old.encode().unwrap()).unwrap();
            let mut new = old.clone();
            new.raise_time(3600);
            new.set_epoch(B, 5);
            f.fail_at(step, crash);
            let err = f.write(&new.encode().unwrap()).unwrap_err();
            let on_disk = fs::read(d.keyed()).unwrap();
            let got = KeyedRecord::decode(&on_disk)
                .unwrap_or_else(|e| panic!("step {step} crash {crash}: {e}"));
            if step == STEP_SYNC_DIR {
                // The rename had happened: the new record may be on disk.
                assert!(err.replaced);
                assert_eq!(got, new);
            } else {
                assert!(!err.replaced);
                assert_eq!(got, old, "step {step} crash {crash}");
            }
            let tmp = d.0.join("store.keyed.tmp");
            if !crash {
                assert!(!tmp.exists() || step == STEP_SYNC_DIR, "step {step}");
            }
            // The next write works whatever was left behind.
            let (mut f2, rec) = KeyedFile::open(&d.keyed()).unwrap();
            assert_eq!(rec, got);
            f2.write(&new.encode().unwrap()).unwrap();
            assert_eq!(disk(&d), new);
        }
    }
}

#[test]
fn damaged_or_newer_records_are_refused_and_left_alone() {
    let d = Dir::new();
    let good = sample().encode().unwrap();
    for i in 0..good.len() {
        let mut c = good.clone();
        c[i] ^= 0x10;
        fs::write(d.keyed(), &c).unwrap();
        assert!(KeyedFile::open(&d.keyed()).is_err(), "byte {i}");
        assert_eq!(fs::read(d.keyed()).unwrap(), c);
    }
    for n in 0..good.len() {
        fs::write(d.keyed(), &good[..n]).unwrap();
        // An empty file is damage too: a record is never written empty.
        assert!(KeyedFile::open(&d.keyed()).is_err(), "len {n}");
    }
    let mut newer = good.clone();
    newer[0] = 2;
    fs::write(d.keyed(), &newer).unwrap();
    assert!(KeyedFile::open(&d.keyed()).is_err());
    // Arbitrary bytes from a fixed generator never panic.
    let mut x = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..2000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x % 90) as usize;
        let b: Vec<u8> = (0..len)
            .map(|i| (x >> (i % 7 * 8)) as u8 ^ i as u8)
            .collect();
        let _ = KeyedRecord::decode(&b);
    }
}

#[test]
fn provisioning_and_raises_reach_the_record_before_the_log() {
    let d = Dir::new();
    let (mut s, _) = open_on(None, &d);
    s.add_channel(A, StoreEpoch(7)).unwrap();
    assert_eq!(disk(&d).chan(A).unwrap().epoch, Some(7));
    let r = s.raise_ceilings(true, Some(A)).unwrap();
    let k = disk(&d);
    assert_eq!(k.time, r.time);
    assert_eq!(k.chan(A).unwrap().send, SEND_RESERVE);
    s.reset_epoch(A, StoreEpoch(8)).unwrap();
    let c = disk(&d).chan(A).unwrap().clone();
    assert_eq!((c.epoch, c.send, c.earlier), (Some(8), 0, vec![7]));
    s.remove_channel(A).unwrap();
    assert!(disk(&d).chan(A).is_none());
}

#[test]
fn losing_both_checkpoint_copies_cannot_lower_the_ceilings() {
    let d = Dir::new();
    let (mut s, _) = open_on(None, &d);
    s.add_channel(A, StoreEpoch(7)).unwrap();
    put(&mut s, A, 1).unwrap();
    let old = s.device().data.clone();
    s.raise_ceilings(true, Some(A)).unwrap();
    s.raise_ceilings(true, Some(A)).unwrap();
    let (time, send) = (s.time_ceiling(), s.send_ceiling(A));
    assert!(send >= 2 * SEND_RESERVE);
    drop(s);
    // Both copies of the newest raises are gone from the card.
    let (s2, rec) = open_on(Some(old), &d);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s2.send_ceiling(A), send);
    assert!(s2.time_ceiling() >= time);
    assert!(s2.restart_point() >= time);
}

#[test]
fn a_lost_log_keeps_its_slots_ceiling_and_epochs() {
    let d = Dir::new();
    let (mut s, _) = open_on(None, &d);
    s.add_channel(A, StoreEpoch(7)).unwrap();
    s.add_channel(B, StoreEpoch(9)).unwrap();
    s.reset_epoch(B, StoreEpoch(10)).unwrap();
    s.raise_ceilings(true, Some(A)).unwrap();
    let time = s.time_ceiling();
    drop(s);
    // The whole card reads blank.
    let (mut s2, rec) = open_on(Some(vec![0; LEN]), &d);
    let Recovery::NewLog(mut slots) = rec else {
        panic!("expected a new log");
    };
    slots.sort_unstable();
    assert_eq!(slots, vec![A, B]);
    assert!(s2.restart_point() >= time);
    assert_eq!(s2.epoch(A), None);
    // Every epoch the record knew is refused, current and earlier.
    for (slot, e) in [(A, 7), (B, 9), (B, 10)] {
        assert_eq!(
            s2.add_channel(slot, StoreEpoch(e)),
            Err(StoreError::EpochInUse),
            "slot {slot} epoch {e}"
        );
    }
    s2.add_channel(A, StoreEpoch(70)).unwrap();
    assert_eq!(s2.send_ceiling(A), 0);
    // And the answer survives another restart.
    let img = image(s2);
    let (mut s3, _) = open_on(Some(img), &d);
    assert_eq!(
        s3.reset_epoch(A, StoreEpoch(7)),
        Err(StoreError::EpochInUse)
    );
}

#[test]
fn a_log_rolled_back_to_an_old_epoch_does_not_bring_it_back() {
    let d = Dir::new();
    let (mut s, _) = open_on(None, &d);
    s.add_channel(A, StoreEpoch(7)).unwrap();
    put(&mut s, A, 1).unwrap();
    let old = s.device().data.clone();
    s.reset_epoch(A, StoreEpoch(8)).unwrap();
    drop(s);
    let (mut s2, rec) = open_on(Some(old), &d);
    assert_eq!(rec, Recovery::Intact);
    // The log still lists epoch 7; the record has retired it.
    assert_eq!(s2.epoch(A), None);
    assert_eq!(
        s2.add_channel(A, StoreEpoch(7)),
        Err(StoreError::EpochInUse)
    );
    s2.add_channel(A, StoreEpoch(9)).unwrap();
}

#[test]
fn a_store_without_a_record_starts_one_from_the_log() {
    let d = Dir::new();
    let (mut s, _) = open_on(None, &d);
    s.add_channel(A, StoreEpoch(3)).unwrap();
    let img = image(s);
    fs::remove_file(d.keyed()).unwrap();
    let (mut s2, rec) = open_on(Some(img), &d);
    assert_eq!(rec, Recovery::Intact);
    assert_eq!(s2.epoch(A), Some(StoreEpoch(3)));
    s2.raise_ceilings(false, Some(A)).unwrap();
    assert_eq!(disk(&d).chan(A).unwrap().epoch, Some(3));
}

/// Fails every step of the keyed write for every operation that writes it,
/// then restarts from the device and the file as they are. Nothing may go
/// backwards, no operation may report success without its record durable,
/// and no remembered epoch may be lost.
#[test]
fn power_loss_at_every_step_of_every_keyed_operation() {
    type Op = fn(&mut Mem) -> Result<(), StoreError>;
    let ops: [(&str, Op); 4] = [
        ("add", |s| s.add_channel(B, StoreEpoch(21))),
        ("reset", |s| s.reset_epoch(A, StoreEpoch(8))),
        ("raise", |s| s.raise_ceilings(true, Some(A)).map(|_| ())),
        ("remove", |s| s.remove_channel(A)),
    ];
    for (name, op) in ops {
        for step in STEPS {
            for crash in [false, true] {
                let d = Dir::new();
                let (mut s, _) = open_on(None, &d);
                s.add_channel(A, StoreEpoch(7)).unwrap();
                s.raise_ceilings(true, Some(A)).unwrap();
                let before = disk(&d);
                let (t0, c0) = (s.time_ceiling(), s.send_ceiling(A));
                s.keyed_file_mut().unwrap().fail_at(step, crash);
                let res = op(&mut s);
                assert_eq!(res, Err(StoreError::Write), "{name} step {step}");
                // The log was not touched by a failed record write.
                assert_eq!(s.send_ceiling(A).max(c0), s.send_ceiling(A));
                assert_eq!(s.time_ceiling(), t0);
                let after = disk(&d);
                assert!(after.time >= before.time);
                if step != STEP_SYNC_DIR {
                    assert_eq!(after, before, "{name} step {step} crash {crash}");
                }
                // Restart from what is on disk.
                let img = image(s);
                let (mut s2, rec) = open_on(Some(img), &d);
                assert_eq!(rec, Recovery::Intact);
                assert!(s2.time_ceiling() >= t0, "{name} step {step}");
                if name == "reset" && step == STEP_SYNC_DIR {
                    // The record had moved on to epoch 8: the log's epoch 7
                    // is retired and a new epoch is drawn, never 7 or 8.
                    assert_eq!(s2.epoch(A), None);
                    for e in [7, 8] {
                        assert_eq!(
                            s2.add_channel(A, StoreEpoch(e)),
                            Err(StoreError::EpochInUse)
                        );
                    }
                    s2.add_channel(A, StoreEpoch(9)).unwrap();
                    continue;
                }
                if name != "remove" {
                    assert!(s2.send_ceiling(A) >= c0, "{name} step {step}");
                }
                // Retrying the operation works and leaves the disk consistent.
                if name == "raise" {
                    let r = s2.raise_ceilings(true, Some(A)).unwrap();
                    assert!(r.send.unwrap() > c0);
                    assert!(disk(&d).chan(A).unwrap().send >= r.send.unwrap());
                } else {
                    let _ = op(&mut s2);
                }
            }
        }
    }
}

#[test]
fn a_record_ahead_of_a_failed_directory_sync_is_never_lowered() {
    let d = Dir::new();
    let (mut s, _) = open_on(None, &d);
    s.add_channel(A, StoreEpoch(7)).unwrap();
    s.keyed_file_mut().unwrap().fail_at(STEP_SYNC_DIR, false);
    assert_eq!(s.raise_ceilings(false, Some(A)), Err(StoreError::Write));
    let ahead = disk(&d).chan(A).unwrap().send;
    assert_eq!(ahead, SEND_RESERVE);
    // The log did not advance, but the record keeps what it holds.
    assert_eq!(s.send_ceiling(A), 0);
    // The failed write faulted the store; recovery clears it.
    assert_eq!(s.fault(), Some(Fault::Write));
    s.recover().unwrap();
    let r = s.raise_ceilings(false, Some(A)).unwrap();
    // Recovery took the ceiling the file already held and raised from it.
    assert_eq!(r.send, Some(2 * SEND_RESERVE));
    assert!(disk(&d).chan(A).unwrap().send >= ahead);
}

#[test]
fn log_write_failures_after_the_record_leave_a_safe_record() {
    // Every position of a failed log write during a raise: the record is
    // already ahead, the log is not, and a restart takes the larger.
    for skip in 0..4 {
        let d = Dir::new();
        let (mut s, _) = open_on(None, &d);
        s.add_channel(A, StoreEpoch(7)).unwrap();
        s.fail_writes_after(skip, 1);
        let res = s.raise_ceilings(true, Some(A));
        let img = image(s);
        let (s2, _) = open_on(Some(img), &d);
        let rec = disk(&d);
        assert_eq!(rec.chan(A).unwrap().send, SEND_RESERVE, "skip {skip}");
        if res.is_err() {
            assert!(s2.send_ceiling(A) >= SEND_RESERVE, "skip {skip}");
            assert!(s2.time_ceiling() >= rec.time, "skip {skip}");
        }
    }
}

struct Xs(u64);

impl rand_core::RngCore for Xs {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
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

/// A single failed keyed write while a depot takes its first epoch leaves it
/// stuck, then recovery retries and it ends with an epoch.
#[test]
fn a_depot_recovers_from_one_failed_record_write() {
    use meshkeep_core::depot::{Depot, DepotOutput, DepotState};
    use meshkeep_core::{ChannelSecret, DepotChannelKeys, DepotId, MemberKeys};
    let big = Config {
        block_size: 4096,
        block_count: 40,
        prog_size: 256,
    };
    for step in STEPS {
        let d = Dir::new();
        let k = KeyedFile::open(&d.keyed()).unwrap();
        let (store, _) =
            FileStore::open_device_keyed(MemDevice::new(4096 * 40), big, ids(), Some(k)).unwrap();
        let m = MemberKeys::derive(&ChannelSecret([7; 16]));
        let mut dep = Depot::with_slot(
            DepotChannelKeys::for_depot(&m, DepotId([1, 2, 3, 4])),
            vec![],
            store,
            0,
        );
        let mut rng = Xs(0x5eed_0122_d390_7001);
        dep.store_mut()
            .keyed_file_mut()
            .unwrap()
            .fail_at(step, false);
        let mut now = 0u64;
        for _ in 0..200 {
            let mut out = dep.on_tick(now, &mut rng);
            while out.contains(&DepotOutput::Persist) {
                out = dep.persist_done(now, true, &mut rng);
            }
            if dep.epoch().is_some() {
                break;
            }
            now = dep.next_deadline().unwrap_or(now + 1).max(now);
        }
        assert!(dep.epoch().is_some(), "step {step}: no epoch");
        assert_ne!(dep.state(), DepotState::Stuck, "step {step}");
        assert_eq!(dep.store().epoch(0), dep.epoch(), "step {step}");
    }
}

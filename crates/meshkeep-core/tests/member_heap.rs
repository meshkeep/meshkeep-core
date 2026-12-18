//! Peak heap of two radio-profile members with four depots each, under a
//! counting global allocator (S03, plan D8).

#![cfg(feature = "alloc")]

extern crate alloc;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use meshkeep_core::channel;
#[cfg(feature = "raptorq")]
use meshkeep_core::fec::coded;
use meshkeep_core::identity::content_hash;
use meshkeep_core::keys::{ChannelSecret, MemberKeys};
use meshkeep_core::link::{self, Announce, LinkHeader, LinkKind, List, Op, Request};
use meshkeep_core::member::{
    Member, MemberConfig, MemberEvent, MemberLimits, MemberOutput, MemberTerms,
};
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::raw::{PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, Route};
use meshkeep_core::record::{self, Content, RecordHeader};
use meshkeep_core::sync::SyncState;
use meshkeep_core::time::{Millis, Now};
use meshkeep_core::types::{DepotId, Path, Prefix, StoreEpoch};
use rand_core::RngCore;

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            if new_size >= layout.size() {
                let add = new_size - layout.size();
                let now = CURRENT.fetch_add(add, Ordering::Relaxed) + add;
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        out
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

// The harness may run tests in parallel; each measurement owns the global
// allocator counters while it runs.
static MEASURE_LOCK: Mutex<()> = Mutex::new(());

const SESSION_SEED_A: u64 = 0x5030_5eed_0000_0003;
const SESSION_SEED_B: u64 = 0x5030_5eed_0000_0004;
const PREFIX: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
const WALL0: u32 = 1_800_000_000;

struct Xorshift(u64);

impl RngCore for Xorshift {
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

fn keys() -> MemberKeys {
    MemberKeys::derive(&ChannelSecret(core::array::from_fn(|i| i as u8 + 1)))
}

fn empty_path() -> Path {
    Path::from_wire(0, &[]).unwrap()
}

mod session_harness {
    #![allow(dead_code)]
    use super::*;
    include!("support/session_harness.rs");
}
use session_harness::*;

#[test]
fn two_radio_members_four_depots_each_typical_session_peak_heap() {
    let _guard = MEASURE_LOCK.lock().unwrap();
    let baseline = CURRENT.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
    let mut a = Session::new(MemberLimits::radio(), SESSION_SEED_A);
    let mut b = Session::new(MemberLimits::radio(), SESSION_SEED_B);
    let oa = a.run();
    let ob = b.run();
    assert_eq!(oa.message_texts.len(), 500);
    assert_eq!(ob.message_texts.len(), 500);
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(baseline);
    println!("typical session peak heap, two members with four depots each: {peak} bytes");
    assert!(
        peak < TYPICAL_PEAK_LIMIT,
        "peak {peak} >= limit {TYPICAL_PEAK_LIMIT}"
    );
    assert!(a.m.status().started);
    assert!(b.m.status().started);
    drop(a);
    drop(b);
}

#[test]
fn two_radio_members_four_depots_each_worst_case_peak_heap() {
    let _guard = MEASURE_LOCK.lock().unwrap();
    // Harness inputs are built before the baseline and shared by both
    // members, so the counted peak is member allocations only.
    let inputs = WorstInputs::build();
    let baseline = CURRENT.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
    let mut a = WorstSession::new(MemberLimits::radio(), SESSION_SEED_A);
    let mut b = WorstSession::new(MemberLimits::radio(), SESSION_SEED_B);
    a.run(&inputs);
    b.run(&inputs);
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(baseline);
    println!("worst-case peak heap, two members with four depots each: {peak} bytes");
    assert!(
        peak < WORST_CASE_PEAK_LIMIT,
        "peak {peak} >= limit {WORST_CASE_PEAK_LIMIT}"
    );
    assert!(!a.fetched_held_window);
    assert!(!b.fetched_held_window);
    #[cfg(feature = "raptorq")]
    {
        assert_eq!(a.message_events, 302);
        assert_eq!(b.message_events, 302);
    }
    #[cfg(not(feature = "raptorq"))]
    {
        assert_eq!(a.message_events, 300);
        assert_eq!(b.message_events, 300);
    }
    assert!(a.m.status().started);
    assert!(b.m.status().started);
    drop(a);
    drop(b);
}

// Typical-session figure only (shared harness buffers included); not the D8
// worst case. Measured peak: 210545 bytes all features (160521 bytes with
// --no-default-features --features alloc). The limit is that measurement plus
// 25%, rounded up.
const TYPICAL_PEAK_LIMIT: usize = 263_182;

// Worst-case figure for D8: member allocations only, with every bounded table
// at its radio limit on all four depots of both members. Measured peak:
// 222432 bytes all features (169808 bytes with --no-default-features
// --features alloc). The limit is that measurement plus 25%.
const WORST_CASE_PEAK_LIMIT: usize = 278_040;

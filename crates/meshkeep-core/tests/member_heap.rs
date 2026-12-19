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

fn decode_small_request(
    raw: &RawPacket,
    depots: &[(DepotId, StoreEpoch, u32)],
) -> Option<(DepotId, LinkHeader, Request)> {
    if raw.payload_type != PT_RAW_CUSTOM {
        return None;
    }
    for (d, _, _) in depots {
        if let Ok((hdr, req)) = Request::open(&keys().link(*d), &raw.payload) {
            return Some((*d, hdr, req));
        }
    }
    None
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

// ---------------------------------------------------------------------------
// The nRF52840 companion profile (spec #343). The Wio Tracker L1 companion has
// about 31 KB of heap budget; with the 32-message radio profile the core ran
// out and panicked as its tables filled. Here one member with eight pinned
// depots (an invite's most) has every table at its `radio_small` limit, is
// refused sends while all four slots are unstored, then has its messages
// Stored at all eight depots and is sent many times its outbox capacity so
// full outboxes make room. Nothing may panic and the peak must stay under
// the limit below.

fn small_depots() -> [DepotId; 8] {
    core::array::from_fn(|i| DepotId([0xe1 + i as u8, 0, 0, 0x43]))
}

struct SmallSession {
    // Boxed, so the member itself is counted as on a radio, where the node
    // holding it lives on the heap.
    m: Box<Member>,
    rng: Xorshift,
    mono: Millis,
    depots: [(DepotId, StoreEpoch, u32); 8],
    /// Prefixes of the outbox floods seen on air, for the depots to store.
    own_prefixes: heapless::Vec<Prefix, 16>,
    refused: usize,
    stored: usize,
    retired: usize,
}

impl SmallSession {
    fn new() -> Self {
        let ids = small_depots();
        let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&ids));
        cfg.limits = MemberLimits::radio_small();
        let mut s = Self {
            m: Box::new(Member::new(cfg)),
            rng: Xorshift(SESSION_SEED_A),
            mono: 1000,
            depots: core::array::from_fn(|i| (ids[i], StoreEpoch(0x2100 + i as u16), 0)),
            own_prefixes: heapless::Vec::new(),
            refused: 0,
            stored: 0,
            retired: 0,
        };
        let now = s.now();
        s.m.start(now, &mut s.rng).unwrap();
        s.drain(None);
        s
    }

    fn now(&self) -> Now {
        Now::new(self.mono, Some(WALL0 + (self.mono / 1000) as u32))
    }

    fn step(&mut self) {
        self.mono += 1000;
        let now = self.now();
        self.m.tick(now, &mut self.rng);
    }

    /// Outputs and transmits; a list request is answered with `store` when
    /// given.
    fn drain(&mut self, store: Option<&[Prefix]>) {
        for _ in 0..10_000 {
            let mut any = false;
            while let Some(o) = self.m.poll_output() {
                any = true;
                match o {
                    MemberOutput::Persist { .. } => self.m.persist_done(self.now(), true),
                    MemberOutput::Event(MemberEvent::Refused { .. }) => self.refused += 1,
                    MemberOutput::Event(MemberEvent::State {
                        state: OutboxState::Stored(_),
                        ..
                    }) => self.stored += 1,
                    MemberOutput::Event(MemberEvent::State {
                        state: OutboxState::Retired { .. },
                        ..
                    }) => self.retired += 1,
                    MemberOutput::Event(_) => {}
                }
            }
            let now = self.now();
            if let Some(t) = self.m.poll_transmit(now) {
                any = true;
                if let Some(h) = t.handle {
                    self.m.transmitted(now, h, &mut self.rng);
                }
                let raw = RawPacket::decode(&t.raw).unwrap();
                if raw.payload_type == PT_GRP_DATA
                    && matches!(raw.route, Route::Flood | Route::ScopedFlood { .. })
                {
                    let p = content_hash(&raw.payload).prefix();
                    if !self.own_prefixes.contains(&p) {
                        let _ = self.own_prefixes.push(p);
                    }
                }
                if raw.payload_type == PT_RAW_CUSTOM
                    && let Some(store) = store
                    && let Some((id, hdr, req)) = decode_small_request(&raw, &self.depots)
                    && let Op::List { since, max } = req.op
                    && let Some(&(d, e, _)) = self.depots.iter().find(|x| x.0 == id)
                {
                    let reply = depot_list_reply(d, e, hdr.n, store, since, max);
                    let bytes = reply.encode().unwrap();
                    let now = self.now();
                    self.m.on_rx(now, &bytes, &mut self.rng);
                }
            }
            if !any {
                break;
            }
        }
    }

    fn announce(&mut self, k: usize, newest: u32, prefixes: &[Prefix], via: &Path) {
        self.depots[k].2 += 1;
        let (d, e, n) = self.depots[k];
        let ann = depot_announce_with_via(d, e, n, newest, prefixes, via, &empty_path());
        let bytes = ann.encode().unwrap();
        let now = self.now();
        self.m.on_rx(now, &bytes, &mut self.rng);
    }

    fn run(&mut self, inputs: &WorstInputs, prefixes: &[Prefix]) {
        // Heard and gap tables: 300 distinct channel packets.
        for bytes in &inputs.regular {
            self.step();
            let now = self.now();
            self.m.on_rx(now, bytes, &mut self.rng);
            self.drain(None);
        }
        // Six times the outbox capacity, nothing Stored yet: the sends past
        // 4 are refused.
        let own = |k: u32| {
            let mut text = alloc::format!("own {k:02} ");
            while text.len() < 101 {
                text.push('z');
            }
            text
        };
        for k in 0..24u32 {
            self.step();
            let now = self.now();
            let _ = self.m.send(now, &own(k), &mut self.rng).unwrap();
            self.drain(None);
        }
        // Every depot: confirm its epoch by a list of 300 held, then
        // announce new prefixes and paths until every table is full. Each
        // depot also stores the flooded own pieces and announces them, so
        // the outbox messages reach Stored at all eight depots.
        let first_own = self.own_prefixes.clone();
        for k in 0..8 {
            self.announce(k, 300, &prefixes[284..300], &empty_path());
            for _ in 0..300 {
                self.drain(Some(prefixes));
                self.step();
            }
            if !first_own.is_empty() {
                self.announce(k, 300, &first_own, &empty_path());
                self.drain(Some(prefixes));
            }
            for p in 0..8u8 {
                let via = Path::from_wire(0x01, &[p + 1]).unwrap();
                self.announce(k, 300, &[], &via);
                self.drain(None);
            }
            for n in 0..6u8 {
                let pre: Vec<Prefix> = (0..16u8)
                    .map(|j| Prefix([0xa0 | k as u8, n, j, 0x5a]))
                    .collect();
                self.announce(k, 300, &pre, &empty_path());
                self.drain(None);
            }
        }
        self.own_prefixes.clear();
        // With the outbox full of Stored copies, each new send makes the
        // oldest Stored copy give way and takes its room; the depots store
        // and announce the new piece, so the next send does the same.
        for k in 24..48u32 {
            self.step();
            let now = self.now();
            let _ = self.m.send(now, &own(k), &mut self.rng).unwrap();
            self.drain(Some(prefixes));
            let own_prefixes = self.own_prefixes.clone();
            if !own_prefixes.is_empty() {
                for d in 0..8 {
                    self.announce(d, 300, &own_prefixes, &empty_path());
                }
                self.drain(Some(prefixes));
                self.own_prefixes.clear();
            }
        }
    }
}

#[test]
fn small_radio_profile_with_eight_depots_fills_every_table_without_panic() {
    let _guard = MEASURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let inputs = WorstInputs::build();
    let prefixes = inputs.prefixes.clone();
    let baseline = CURRENT.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
    let mut s = SmallSession::new();
    s.run(&inputs, &prefixes);
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(baseline);
    println!(
        "radio_small worst case, one member with eight depots: peak {peak} bytes, {} refused, {} Stored events, {} retired, outbox {}",
        s.refused,
        s.stored,
        s.retired,
        s.m.status().outbox_messages
    );
    assert!(s.refused > 0, "the outbox refused nothing");
    assert!(s.stored > 0, "no message reached Stored");
    assert!(s.retired > 0, "a full outbox never made room");
    assert!(s.m.status().outbox_messages as usize <= MemberLimits::radio_small().outbox);
    assert!(s.m.status().started);
    // The constant is for firmware builds, which link no RaptorQ.
    #[cfg(not(feature = "raptorq"))]
    assert!(
        peak <= meshkeep_core::member::RADIO_SMALL_WORST_HEAP,
        "peak {peak} > RADIO_SMALL_WORST_HEAP"
    );
    drop(s);
}

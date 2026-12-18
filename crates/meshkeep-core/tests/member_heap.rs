//! Peak heap of two radio-profile members, four depots each, through the
//! 500-message scripted session (S03, plan D8). The counting allocator sees
//! every allocation in the test binary.

#![cfg(feature = "alloc")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use meshkeep_core::channel;
use meshkeep_core::identity::content_hash;
use meshkeep_core::keys::{ChannelSecret, MemberKeys};
use meshkeep_core::link::{self, Announce, LinkHeader, LinkKind, List, Op, Request};
use meshkeep_core::member::{
    Member, MemberConfig, MemberEvent, MemberLimits, MemberOutput, MemberTerms,
};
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

const SESSION_SEED_A: u64 = 0x5030_5eed_0000_0003;
const SESSION_SEED_B: u64 = 0x5030_5eed_0000_0004;
const D1: DepotId = DepotId([0xd1, 0x00, 0x00, 0x03]);
const D2: DepotId = DepotId([0xd2, 0x00, 0x00, 0x03]);
const D3: DepotId = DepotId([0xd3, 0x00, 0x00, 0x03]);
const D4: DepotId = DepotId([0xd4, 0x00, 0x00, 0x03]);
const SESSION_DEPOTS: [DepotId; 4] = [D1, D2, D3, D4];
const SESSION_EPOCHS: [StoreEpoch; 4] = [
    StoreEpoch(0x1103),
    StoreEpoch(0x1203),
    StoreEpoch(0x1303),
    StoreEpoch(0x1403),
];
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

struct SessionDepot {
    id: DepotId,
    epoch: StoreEpoch,
    counter: u32,
    store: Vec<Prefix>,
    newest: u32,
}

impl SessionDepot {
    fn new(i: usize, store: Vec<Prefix>, newest: u32) -> Self {
        Self {
            id: SESSION_DEPOTS[i],
            epoch: SESSION_EPOCHS[i],
            counter: 0,
            store,
            newest,
        }
    }

    fn announce(&mut self, prefixes: &[Prefix]) -> RawPacket {
        self.counter += 1;
        let mut pv: heapless::Vec<Prefix, 16> = heapless::Vec::new();
        for p in prefixes.iter().take(16) {
            let _ = pv.push(*p);
        }
        let ann = Announce {
            depot_time: 5000,
            oldest_age: 0,
            held: self.newest.min(u16::MAX as u32) as u16,
            newest_index: self.newest,
            fingerprint: 0,
            via: empty_path(),
            prefixes: pv,
        };
        let hdr = LinkHeader {
            kind: LinkKind::Announce,
            depot: self.id,
            epoch: self.epoch,
            n: self.counter.to_le_bytes(),
        };
        let payload =
            link::seal(&keys().link(self.id), &hdr, 0, &ann.encode_body(), true, 0).unwrap();
        RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: empty_path(),
            payload,
        }
    }

    fn list_reply(&self, tag: [u8; 4], since: u32, max: u8) -> RawPacket {
        let mut prefixes: heapless::Vec<Prefix, 32> = heapless::Vec::new();
        let mut through = since;
        for (i, p) in self.store.iter().enumerate() {
            let index = i as u32 + 1;
            if index > since && prefixes.len() < usize::from(max) {
                if prefixes.push(*p).is_err() {
                    break;
                }
                through = index;
            }
        }
        let list = List {
            more: through < self.store.len() as u32,
            through,
            prefixes,
        };
        let hdr = LinkHeader {
            kind: LinkKind::List,
            depot: self.id,
            epoch: self.epoch,
            n: tag,
        };
        let payload =
            link::seal(&keys().link(self.id), &hdr, 0, &list.encode_body(), true, 0).unwrap();
        RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: empty_path(),
            payload,
        }
    }
}

fn session_message(i: u32) -> (RawPacket, Prefix) {
    let stream = i / 100;
    let seq = i % 100;
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: [0x40 + stream as u8, 0x11, 0x22, 0x33],
        sender_epoch: 0x2200 + stream as u16,
        sequence: seq,
        timestamp: WALL0 + i,
    };
    let text = std::format!("msg {i}");
    let content = Content::Text(heapless::String::try_from(text.as_str()).unwrap());
    let rec = record::build(&keys(), &hdr, &content).unwrap();
    let payload = channel::seal(&keys(), &rec).unwrap();
    let prefix = content_hash(&payload).prefix();
    let raw = RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload,
    };
    (raw, prefix)
}

fn decode_session_request(raw: &RawPacket) -> Option<(DepotId, LinkHeader, Request)> {
    if raw.payload_type != PT_RAW_CUSTOM {
        return None;
    }
    for id in SESSION_DEPOTS {
        if let Ok((hdr, req)) = Request::open(&keys().link(id), &raw.payload) {
            return Some((id, hdr, req));
        }
    }
    None
}

struct HeapSession {
    m: Member,
    rng: Xorshift,
    mono: Millis,
    sent: Vec<RawPacket>,
    message_events: usize,
    own_ids: Vec<meshkeep_core::MessageId>,
    prefixes: Vec<Prefix>,
    gets: Vec<Prefix>,
}

impl HeapSession {
    fn new(limits: MemberLimits, seed: u64) -> Self {
        let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&SESSION_DEPOTS));
        cfg.limits = limits;
        cfg.outbox_timers.check0 = 24 * 3_600_000;
        let mut s = Self {
            m: Member::new(cfg),
            rng: Xorshift(seed),
            mono: 1000,
            sent: Vec::new(),
            message_events: 0,
            own_ids: Vec::new(),
            prefixes: Vec::with_capacity(500),
            gets: Vec::new(),
        };
        let now = s.now();
        s.m.start(now, &mut s.rng).unwrap();
        s.drain(true);
        s
    }

    fn now(&self) -> Now {
        Now::new(self.mono, Some(WALL0 + (self.mono / 1000) as u32))
    }

    fn feed(&mut self, raw: &RawPacket) {
        let now = self.now();
        let bytes = raw.encode().unwrap();
        assert!(self.m.on_rx(now, &bytes, &mut self.rng));
    }

    fn drain(&mut self, report: bool) {
        for _ in 0..10_000 {
            let mut any = false;
            while let Some(o) = self.m.poll_output() {
                any = true;
                match o {
                    MemberOutput::Event(MemberEvent::Message { .. }) => {
                        self.message_events += 1;
                    }
                    MemberOutput::Event(_) => {}
                    MemberOutput::Persist { .. } => {
                        let now = self.now();
                        self.m.persist_done(now, true);
                    }
                }
            }
            let now = self.now();
            if let Some(t) = self.m.poll_transmit(now) {
                any = true;
                self.sent.push(RawPacket::decode(&t.raw).unwrap());
                if report && let Some(h) = t.handle {
                    self.m.transmitted(now, h, &mut self.rng);
                }
            }
            if !any {
                break;
            }
        }
    }

    fn process_requests(
        &mut self,
        seen: &mut usize,
        depots: &mut [SessionDepot; 4],
        gets: &mut Vec<Prefix>,
        answer_lists: bool,
    ) {
        while *seen < self.sent.len() {
            let raw = self.sent[*seen].clone();
            *seen += 1;
            let Some((id, hdr, req)) = decode_session_request(&raw) else {
                continue;
            };
            if let Op::Get { prefixes } = &req.op {
                gets.extend(prefixes.iter().copied());
            }
            if answer_lists && let Op::List { since, max } = req.op {
                let reply = depots
                    .iter()
                    .find(|d| d.id == id)
                    .map(|d| d.list_reply(hdr.n, since, max));
                if let Some(reply) = reply {
                    self.feed(&reply);
                    self.drain(true);
                }
            }
        }
    }

    fn run(&mut self) {
        let mut own_count = 0u32;
        for i in 0..500u32 {
            let (raw, prefix) = session_message(i);
            self.prefixes.push(prefix);
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
            self.drain(true);
            self.feed(&raw);
            self.drain(true);
            if i % 50 == 49 {
                // Replayed while its content hash is still remembered.
                let (again, _) = session_message(i - 20);
                self.feed(&again);
                self.drain(true);
            }
            if i % 16 == 15 && own_count < 30 {
                let text = std::format!("own {own_count}");
                let now = self.now();
                let id = self.m.send(now, &text, &mut self.rng).unwrap().unwrap();
                self.own_ids.push(id);
                own_count += 1;
                self.drain(true);
            }
            // Drop this packet's raw bytes as soon as the member has them.
            drop(raw);
        }
        let now = self.now();
        self.m.discard(now, self.own_ids[0], &mut self.rng).unwrap();
        self.drain(true);

        let mut depots = [
            SessionDepot::new(0, self.prefixes.clone(), 500),
            SessionDepot::new(1, Vec::new(), 0),
            SessionDepot::new(2, Vec::new(), 0),
            SessionDepot::new(3, Vec::new(), 0),
        ];
        let mut seen = 0usize;
        let mut gets = core::mem::take(&mut self.gets);
        self.process_requests(&mut seen, &mut depots, &mut gets, false);

        let ann = depots[0].announce(&[]);
        self.feed(&ann);
        for _ in 0..200 {
            self.drain(true);
            self.process_requests(&mut seen, &mut depots, &mut gets, true);
            if self.m.sync_state(D1) == Some(SyncState::Idle) {
                break;
            }
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
        }
        assert_eq!(self.m.sync_state(D1), Some(SyncState::Idle));

        for k in 1..4 {
            let ann = depots[k].announce(&[]);
            self.feed(&ann);
            for _ in 0..200 {
                self.drain(true);
                self.process_requests(&mut seen, &mut depots, &mut gets, true);
                if self.m.sync_state(SESSION_DEPOTS[k]) == Some(SyncState::Idle) {
                    break;
                }
                self.mono += 1000;
                let now = self.now();
                self.m.tick(now, &mut self.rng);
            }
            assert_eq!(self.m.sync_state(SESSION_DEPOTS[k]), Some(SyncState::Idle));
        }

        for (k, depot) in depots.iter_mut().enumerate() {
            for n in 0..8u8 {
                let mut pre: heapless::Vec<Prefix, 16> = heapless::Vec::new();
                for j in 0..16u8 {
                    let _ = pre.push(Prefix([0x80 | k as u8, n, j, 0x5a]));
                }
                let ann = depot.announce(&pre);
                self.feed(&ann);
            }
            self.drain(true);
        }
        self.process_requests(&mut seen, &mut depots, &mut gets, false);
        for p in &self.prefixes[436..500] {
            assert!(!gets.contains(p), "fetched held catch-up packet {p:?}");
        }
        self.gets = gets;
    }
}

#[test]
fn two_members_four_depots_each_peak_heap() {
    let baseline = CURRENT.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
    let mut a = HeapSession::new(MemberLimits::radio(), SESSION_SEED_A);
    let mut b = HeapSession::new(MemberLimits::radio(), SESSION_SEED_B);
    a.run();
    b.run();
    assert_eq!(a.message_events, 500);
    assert_eq!(b.message_events, 500);
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(baseline);
    println!("peak heap for two members with four depots each: {peak} bytes");
    assert!(peak < PEAK_LIMIT, "peak {peak} >= limit {PEAK_LIMIT}");
    // Keep both members alive until after the peak is read.
    assert!(a.m.status().started);
    assert!(b.m.status().started);
}

// Measured peak: 200506 bytes (all-features build, including the raptorq
// payload cache; 150458 bytes with --no-default-features --features alloc).
// The limit is that measurement plus 25%, rounded up.
const PEAK_LIMIT: usize = 250_633;

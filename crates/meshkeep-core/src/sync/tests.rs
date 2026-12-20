//! Scenario tests on a fake clock, with a fake depot that answers from a
//! store of real channel packets. Seeds are fixed and written before the
//! tests.

extern crate std;

use super::*;
use alloc::vec;

use crate::keys::ChannelSecret;
use crate::link::{LinkHeader, seal_replay};
use crate::message;
use crate::record::{Content, RecordHeader};

const D: DepotId = DepotId([0xd1, 1, 1, 1]);
const D2: DepotId = DepotId([0xd2, 2, 2, 2]);
const E1: StoreEpoch = StoreEpoch(0x1111);
const E2: StoreEpoch = StoreEpoch(0x2222);
const S: Millis = 1000;
const MIN: Millis = 60 * S;

#[derive(Clone)]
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

fn two_hop(a: u8) -> Path {
    Path::from_wire(0x42, &[a, 0x01, a, 0x02]).unwrap()
}

/// A channel packet payload (attempt 0) from stream ([1, 2, 3, 4], 0x5151).
fn payload(seq: u32) -> heapless::Vec<u8, 184> {
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: [1, 2, 3, 4],
        sender_epoch: 0x5151,
        sequence: seq,
        timestamp: 0,
    };
    let mut text = heapless::String::new();
    text.push_str("message ").unwrap();
    text.push_str(if seq.is_multiple_of(2) { "even" } else { "odd" })
        .unwrap();
    let rec = record::build(&keys(), &hdr, &Content::Text(text)).unwrap();
    message::attempt(&keys(), &rec, 0).unwrap().0
}

/// The canonical form of a payload: what a depot stores and serves.
fn canonical(p: &[u8]) -> heapless::Vec<u8, 184> {
    let mut c: heapless::Vec<u8, 184> = p.iter().copied().collect();
    canonicalize(&mut c);
    c
}

fn prefix_of(p: &[u8]) -> Prefix {
    content_hash(p).prefix()
}

/// The member's own flood of a payload, with its real outer MAC.
fn flood(p: &[u8]) -> RawPacket {
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(0x40, &[]).unwrap(),
        payload: channel::restore_mac(&keys(), p).unwrap(),
    }
}

fn link_raw(payload: &[u8], path: &Path) -> RawPacket {
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: path.clone(),
        payload: payload.iter().copied().collect(),
    }
}

/// Test harness: one machine, its path book, a fixed-seed RNG and a clock.
/// The spec timers, but a list prompted by an announcement goes at once, so
/// a scenario reads the request in the outputs of the announcement. The wait
/// has its own tests.
fn prompt() -> SyncTimers {
    SyncTimers {
        react_min: 0,
        react_max: 0,
        ..SyncTimers::default()
    }
}

struct H {
    ms: MemberSync,
    paths: PathBook,
    rng: Xorshift,
    now: Millis,
    /// The last record persisted.
    record: Option<Vec<u8>>,
}

impl H {
    fn new() -> Self {
        Self::with(MemberSync::new(keys(), D, prompt()))
    }

    fn with(ms: MemberSync) -> Self {
        Self {
            ms,
            paths: PathBook::new(),
            rng: Xorshift(0x5eed_5353_0000_0053),
            now: 1_000,
            record: None,
        }
    }

    fn input(&mut self, input: SyncInput) -> Vec<SyncOutput> {
        let out = self
            .ms
            .handle(self.now, input, &mut self.paths, &mut self.rng);
        for o in &out {
            if let SyncOutput::Persist { value } = o {
                self.record = Some(value.clone());
            }
        }
        out
    }

    fn heard(&mut self, raw: &RawPacket) -> Vec<SyncOutput> {
        self.input(SyncInput::RawHeard { raw })
    }

    fn heard_all(&mut self, raws: &[RawPacket]) -> Vec<SyncOutput> {
        let mut all = Vec::new();
        for r in raws {
            all.extend(self.heard(r));
        }
        all
    }

    fn tick(&mut self) -> Vec<SyncOutput> {
        self.input(SyncInput::Tick)
    }

    /// Runs every deadline up to `t`, then ticks at `t`.
    fn run_until(&mut self, t: Millis) -> Vec<SyncOutput> {
        let mut all = Vec::new();
        let mut guard = 0;
        while let Some(d) = self.ms.next_deadline() {
            if d > t {
                break;
            }
            guard += 1;
            assert!(guard < 10_000, "deadline does not move");
            self.now = self.now.max(d);
            all.extend(self.tick());
        }
        self.now = self.now.max(t);
        all.extend(self.tick());
        all
    }

    fn advance(&mut self, ms: Millis) -> Vec<SyncOutput> {
        let t = self.now + ms;
        self.run_until(t)
    }

    /// Steps deadlines until a request goes out; returns it and when.
    fn next_request(&mut self, d: &Depot) -> (Vec<SyncOutput>, Millis) {
        for _ in 0..1000 {
            let Some(t) = self.ms.next_deadline() else {
                panic!("no deadline and no request");
            };
            let out = self.run_until(t);
            if d.request_in(&out).is_some() {
                return (out, self.now);
            }
        }
        panic!("no request");
    }
}

/// A depot as a member sees it.
struct Depot {
    id: DepotId,
    epoch: StoreEpoch,
    counter: u32,
    /// Running time it reports, in seconds.
    time: u32,
    /// Payloads in arrival order: index i + 1.
    store: Vec<heapless::Vec<u8, 184>>,
    via: Path,
}

impl Depot {
    fn new(epoch: StoreEpoch) -> Self {
        Self {
            id: D,
            epoch,
            counter: 0,
            time: 5000,
            store: Vec::new(),
            via: empty_path(),
        }
    }

    fn keys(&self) -> LinkKeys {
        keys().link(self.id)
    }

    /// Stores packets as a depot does, in canonical form.
    fn fill(&mut self, from: u32, to: u32) {
        for s in from..to {
            self.store.push(canonical(&payload(s)));
        }
    }

    fn newest(&self) -> u32 {
        self.store.len() as u32
    }

    /// An announcement with a new send counter listing the last `n` stored.
    fn announce(&mut self, n: usize) -> RawPacket {
        self.counter += 1;
        let start = self.store.len().saturating_sub(n);
        let prefixes: Vec<Prefix> = self.store[start..].iter().map(|p| prefix_of(p)).collect();
        self.announce_raw(
            self.epoch,
            self.counter,
            self.time,
            self.newest(),
            &prefixes,
        )
    }

    fn announce_raw(
        &self,
        epoch: StoreEpoch,
        counter: u32,
        time: u32,
        newest: u32,
        prefixes: &[Prefix],
    ) -> RawPacket {
        let ann = Announce {
            depot_time: time,
            oldest_age: 0,
            held: self.store.len() as u16,
            newest_index: newest,
            fingerprint: 0,
            via: self.via.clone(),
            prefixes: prefixes.iter().copied().collect(),
        };
        let hdr = LinkHeader {
            kind: LinkKind::Announce,
            depot: self.id,
            epoch,
            n: counter.to_le_bytes(),
        };
        let p = link::seal(
            &self.keys(),
            &hdr,
            0,
            &ann.encode_body(),
            true,
            self.via.bytes().len(),
        )
        .unwrap();
        link_raw(&p, &empty_path())
    }

    /// The request to this depot in `out`, if any.
    fn request_in(&self, out: &[SyncOutput]) -> Option<(LinkHeader, Request, Path)> {
        for o in out {
            let SyncOutput::Transmit { raw } = o else {
                continue;
            };
            let p = RawPacket::decode(raw).unwrap();
            assert_eq!(
                p.payload_type, PT_RAW_CUSTOM,
                "member sync sends link packets only"
            );
            let h = link::peek(&p.payload).unwrap();
            if h.depot != self.id {
                continue;
            }
            let (lh, req) = Request::open(&self.keys(), &p.payload).unwrap();
            assert_eq!(req.reply_path, p.path, "reply path is the path sent along");
            return Some((lh, req, p.path));
        }
        None
    }

    fn requests_in(&self, out: &[SyncOutput]) -> usize {
        out.iter()
            .filter(|o| matches!(o, SyncOutput::Transmit { .. }))
            .count()
    }

    fn sealed(&self, kind: LinkKind, epoch: StoreEpoch, tag: [u8; 4], body: &[u8]) -> RawPacket {
        let hdr = LinkHeader {
            kind,
            depot: self.id,
            epoch,
            n: tag,
        };
        let p = link::seal(&self.keys(), &hdr, 0, body, true, 0).unwrap();
        link_raw(&p, &empty_path())
    }

    fn status(&self, tag: [u8; 4], code: StatusCode, n: u8, bitmap: u16) -> RawPacket {
        self.status_in(self.epoch, tag, code, n, bitmap)
    }

    fn status_in(
        &self,
        epoch: StoreEpoch,
        tag: [u8; 4],
        code: StatusCode,
        n: u8,
        bitmap: u16,
    ) -> RawPacket {
        let st = Status {
            depot_time: self.time,
            code,
            n,
            bitmap,
        };
        self.sealed(LinkKind::Status, epoch, tag, &st.encode_body())
    }

    fn list_reply(&self, tag: [u8; 4], since: u32, max: u8) -> RawPacket {
        let mut prefixes = heapless::Vec::new();
        let mut through = since;
        for (i, p) in self.store.iter().enumerate() {
            let index = i as u32 + 1;
            if index > since && prefixes.len() < usize::from(max) {
                prefixes.push(prefix_of(p)).unwrap();
                through = index;
            }
        }
        let list = List {
            more: through < self.newest(),
            through,
            prefixes,
        };
        self.sealed(LinkKind::List, self.epoch, tag, &list.encode_body())
    }

    /// Answers the request in `out` as an honest depot in its epoch would
    /// (freshness aside): a list page, or replays and a status for a get.
    fn answer(&self, out: &[SyncOutput]) -> Vec<RawPacket> {
        let Some((hdr, req, _)) = self.request_in(out) else {
            return Vec::new();
        };
        if hdr.epoch != self.epoch {
            return vec![self.status(req.tag, StatusCode::Stale, 0, 0)];
        }
        match &req.op {
            Op::List { since, max } => vec![self.list_reply(req.tag, *since, *max)],
            Op::Get { prefixes } => {
                let mut v = Vec::new();
                let mut bitmap = 0u16;
                let mut index = 0u8;
                for (i, pre) in prefixes.iter().enumerate() {
                    if let Some(p) = self.store.iter().find(|p| prefix_of(p) == *pre) {
                        bitmap |= 1 << i;
                        let r = seal_replay(&self.keys(), self.id, self.epoch, req.tag, index, p)
                            .unwrap();
                        index += 1;
                        v.push(link_raw(&r, &empty_path()));
                    }
                }
                if bitmap.count_ones() as usize != prefixes.len() {
                    v.push(self.status(req.tag, StatusCode::Done, prefixes.len() as u8, bitmap));
                }
                v
            }
            #[cfg(feature = "raptorq")]
            Op::Push { since, lacking } => self.push_answer(*since, *lacking),
            _ => Vec::new(),
        }
    }

    /// A batch of what is stored after `since` (at most 32) and `lacking + 2`
    /// repair symbols.
    #[cfg(feature = "raptorq")]
    fn push_answer(&self, since: u32, lacking: u8) -> Vec<RawPacket> {
        use crate::fec::push::{BatchEncoder, push_symbol};
        use crate::link::{seal_batch, seal_push_symbol};
        let from = since as usize;
        let to = self.store.len().min(from + 32);
        if from >= to {
            return Vec::new();
        }
        let counter = self.counter + 1000;
        let refs: Vec<&[u8]> = self.store[from..to].iter().map(|p| &p[..]).collect();
        let (mut enc, batch) = BatchEncoder::new(counter as u16, &refs).unwrap();
        let b = seal_batch(&self.keys(), self.id, self.epoch, counter, &batch, 0).unwrap();
        let mut v = vec![link_raw(&b, &empty_path())];
        for (esi, data) in enc.repair_symbols(lacking.saturating_add(2)) {
            let sym = push_symbol(&batch, esi, data).unwrap();
            let p = seal_push_symbol(&self.keys(), self.id, self.epoch, &sym, 0).unwrap();
            v.push(link_raw(&p, &empty_path()));
        }
        v
    }
}

fn delivered(out: &[SyncOutput]) -> Vec<Prefix> {
    out.iter()
        .filter_map(|o| match o {
            SyncOutput::Deliver { payload } => Some(prefix_of(payload)),
            _ => None,
        })
        .collect()
}

fn confirmed(out: &[SyncOutput]) -> Vec<StoreEpoch> {
    out.iter()
        .filter_map(|o| match o {
            SyncOutput::EpochConfirmed { epoch, .. } => Some(*epoch),
            _ => None,
        })
        .collect()
}

fn checked(out: &[SyncOutput]) -> bool {
    out.iter()
        .any(|o| matches!(o, SyncOutput::CheckedAt { depot, .. } if *depot == D))
}

/// Answers requests until the machine stops sending them.
fn converse(h: &mut H, d: &Depot, mut out: Vec<SyncOutput>) -> Vec<SyncOutput> {
    let mut all = out.clone();
    for _ in 0..200 {
        let replies = d.answer(&out);
        if replies.is_empty() {
            let Some(t) = h.ms.next_deadline() else {
                break;
            };
            if h.ms.state() == SyncState::Idle {
                break;
            }
            out = h.run_until(t);
        } else {
            out = h.heard_all(&replies);
        }
        all.extend(out.iter().cloned());
    }
    all
}

/// A member synced with `d` in E1, Idle, holding everything stored.
fn synced(stored: u32) -> (H, Depot) {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, stored);
    let out = h.heard(&d.announce(0));
    let all = converse(&mut h, &d, out);
    assert_eq!(confirmed(&all), vec![E1]);
    assert_eq!(h.ms.state(), SyncState::Idle);
    assert_eq!(h.ms.cursor(), stored);
    assert_eq!(h.ms.lacking().count(), 0);
    (h, d)
}

// ---- epochs ----

#[test]
fn unconfirmed_epoch_lists_on_its_own_timer_whatever_is_announced_and_changes_nothing() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    d.time = 777;
    let out = h.heard(&d.announce(3));
    let (hdr, req, _) = d.request_in(&out).expect("a confirming list");
    assert_eq!(hdr.epoch, E1);
    assert_eq!(
        req.depot_time, 777,
        "stamped with the announcement's depot time"
    );
    assert!(matches!(req.op, Op::List { since: 0, .. }));
    // Nothing is taken from the announcement.
    assert!(h.ms.epochs().is_empty());
    assert!(confirmed(&out).is_empty());
    assert!(
        !out.iter()
            .any(|o| matches!(o, SyncOutput::Announcement { .. }))
    );
    assert_eq!(h.ms.stamp(h.now), 0);
    // More announcements inside 10 minutes prompt nothing: the list goes
    // again only on the machine's own retry timer, as it does for a twin
    // that hears no more announcements.
    let mut twin = H::new();
    let mut d2 = Depot::new(E1);
    d2.fill(0, 3);
    d2.time = 777;
    twin.heard(&d2.announce(3));
    let start = h.now;
    let (mut lists, mut twin_lists) = (1, 1);
    while h.now + 30 * S < start + 10 * MIN {
        let t = h.now + 30 * S;
        let out = h.run_until(t);
        twin_lists += d2.requests_in(&twin.run_until(t));
        let more = h.heard(&d.announce(3));
        lists += d.requests_in(&out) + d.requests_in(&more);
    }
    assert_eq!(lists, twin_lists);
    assert!(lists > 1, "an unanswered confirming list is asked again");
    assert!(h.ms.epochs().is_empty());
    // Only the MACed reply confirms.
    let (out, _) = h.next_request(&d);
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(confirmed(&out), vec![E1]);
    assert_eq!(h.ms.epochs(), &[E1]);
}

#[test]
fn a_list_reply_to_another_tag_confirms_nothing() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    let out = h.heard(&d.announce(3));
    assert!(d.request_in(&out).is_some());
    let out = h.heard(&d.list_reply([9, 9, 9, 9], 0, 32));
    assert!(confirmed(&out).is_empty());
    assert!(h.ms.epochs().is_empty());
}

#[test]
fn a_reply_naming_an_earlier_replaced_epoch_is_ignored() {
    let (mut h, mut d) = synced(5);
    // The depot is wiped: E2.
    d.epoch = E2;
    d.store.clear();
    d.fill(100, 102);
    h.now += 11 * MIN;
    let out = h.heard(&d.announce(2));
    let all = converse(&mut h, &d, out);
    assert_eq!(confirmed(&all), vec![E2]);
    assert_eq!(h.ms.epochs(), &[E1, E2]);
    // A request in E2; a reply naming E1 answering its tag changes nothing.
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (hdr, req, _) = d.request_in(&out).expect("list");
    assert_eq!(hdr.epoch, E2);
    let old = Depot::new(E1);
    let out = h.heard(&old.status_in(E1, req.tag, StatusCode::Stale, 0, 0));
    assert!(out.is_empty());
    let out = h.heard(&old.list_reply(req.tag, 0, 32));
    assert!(out.is_empty());
    assert_eq!(h.ms.epochs(), &[E1, E2]);
    assert_eq!(h.ms.state(), SyncState::Listing);
    // E1 announcements are ignored too, with no confirming list.
    let out = h.heard(&old.announce_raw(E1, 1000, 99_999, 500, &[]));
    assert!(out.is_empty());
    // The honest reply still lands.
    let out = h.heard_all(&d.answer(&out_of(&d, req)));
    assert!(checked(&out));
    assert_eq!(h.ms.epochs(), &[E1, E2]);
}

/// Wraps a request already sent so `Depot::answer` can answer it again.
fn out_of(d: &Depot, req: Request) -> Vec<SyncOutput> {
    let p = req.seal(&d.keys(), d.id, d.epoch).unwrap();
    let raw = link_raw(&p, &req.reply_path).encode().unwrap();
    vec![SyncOutput::Transmit { raw: Box::new(raw) }]
}

#[test]
fn epoch_change_resets_the_cursor_tells_the_outbox_and_persists() {
    let (mut h, mut d) = synced(40);
    assert_eq!(h.ms.cursor(), 40);
    // The first confirming list was just sent: wait out the 10 minutes.
    h.now += 10 * MIN;
    d.epoch = E2;
    d.time = 130;
    d.store.clear();
    d.fill(200, 203);
    let out = h.heard(&d.announce(3));
    let (hdr, req, _) = d.request_in(&out).expect("confirming list");
    assert_eq!(hdr.epoch, E2);
    assert_eq!(req.depot_time, 130);
    assert_eq!(h.ms.cursor(), 40, "nothing changes before the reply");
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(confirmed(&out), vec![E2]);
    let all = converse(&mut h, &d, out);
    assert_eq!(h.ms.cursor(), 3);
    assert_eq!(h.ms.state(), SyncState::Idle);
    let rec = h.record.clone().unwrap();
    let back = MemberSync::restore(keys(), D, prompt(), &rec).unwrap();
    assert_eq!(back.epochs(), &[E1, E2]);
    assert_eq!(back.cursor(), 3);
    // The packets of the new store were fetched.
    assert_eq!(delivered(&all).len(), 3);
    // A list carries no time: the confirming stamp is taken.
    assert_eq!(h.ms.stamp(h.now), 130);
}

#[test]
fn a_code_1_status_naming_a_new_epoch_confirms_it_and_replaces_the_time() {
    let (mut h, mut d) = synced(5);
    h.now += 10 * S;
    h.heard(&d.announce(0));
    assert_eq!(h.ms.stamp(h.now), 5000);
    // Wiped without the member hearing a new announcement.
    d.epoch = E2;
    d.time = 40;
    d.store.clear();
    d.fill(300, 302);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (hdr, _, _) = d.request_in(&out).unwrap();
    assert_eq!(hdr.epoch, E1);
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(confirmed(&out), vec![E2]);
    // Newest index unknown: no list from 0; wait for an announcement.
    assert_eq!(d.requests_in(&out), 0);
    assert!(!checked(&out));
    assert_eq!(
        h.ms.stamp(h.now),
        40,
        "the new epoch's time replaces a larger one"
    );
    let out = h.heard(&d.announce(0));
    let (hdr, req, _) = d.request_in(&out).expect("lists the new store");
    assert_eq!(hdr.epoch, E2);
    assert_eq!(req.depot_time, 40);
    assert!(matches!(req.op, Op::List { since: 0, .. }), "2 stored");
}

#[test]
fn an_epoch_the_outbox_confirmed_is_taken_without_echo() {
    let (mut h, mut d) = synced(5);
    d.epoch = E2;
    d.time = 60;
    d.store.clear();
    d.fill(400, 401);
    let out = h.input(SyncInput::EpochConfirmed {
        epoch: E2,
        depot_time: 60,
    });
    assert!(confirmed(&out).is_empty(), "the outbox already knows");
    assert!(out.iter().any(|o| matches!(o, SyncOutput::Persist { .. })));
    assert_eq!(d.requests_in(&out), 0, "waits for the newest index");
    assert_eq!(h.ms.epochs(), &[E1, E2]);
    assert_eq!(h.ms.stamp(h.now), 60);
    let out = h.heard(&d.announce(0));
    let (hdr, _, _) = d.request_in(&out).expect("lists the new store");
    assert_eq!(hdr.epoch, E2);
    // Told again, nothing happens.
    assert!(
        h.input(SyncInput::EpochConfirmed {
            epoch: E2,
            depot_time: 60
        })
        .is_empty()
    );
}

// ---- reconnect, late joiner, quiet ----

#[test]
fn reconnect_then_an_announcement_at_the_cursor_goes_idle_with_no_list() {
    let (mut h, mut d) = synced(20);
    assert!(h.input(SyncInput::CompanionConnected).is_empty());
    assert_eq!(h.ms.state(), SyncState::Reconnecting);
    h.now += 30 * S;
    let out = h.heard(&d.announce(4));
    assert_eq!(d.requests_in(&out), 0, "no list");
    assert!(checked(&out));
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn reconnect_then_an_announcement_above_the_cursor_lists() {
    let (mut h, mut d) = synced(20);
    h.input(SyncInput::CompanionConnected);
    d.fill(20, 22);
    let out = h.heard(&d.announce(2));
    let (_, req, _) = d.request_in(&out).expect("list");
    assert!(matches!(req.op, Op::List { since: 16, .. }));
}

#[test]
fn reconnect_wait_expiry_lists() {
    let (mut h, d) = synced(20);
    h.input(SyncInput::CompanionConnected);
    let at = h.now;
    let (out, when) = h.next_request(&d);
    assert_eq!(when, at + 2 * MIN);
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(matches!(req.op, Op::List { since: 16, max: 32 }));
}

#[test]
fn late_joiner_lists_from_newest_minus_64_rounded_down_to_16() {
    // A fresh member: the confirming list starts there.
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 100);
    let out = h.heard(&d.announce(4));
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(matches!(req.op, Op::List { since: 32, .. }));
    let all = converse(&mut h, &d, out);
    assert_eq!(h.ms.cursor(), 100);
    assert_eq!(
        delivered(&all).len(),
        64,
        "indices 37 to 100, nothing older"
    );
    assert_eq!(h.ms.state(), SyncState::Idle);

    // A member that confirmed the epoch earlier but has cursor 0.
    let mut ms = MemberSync::new(keys(), D, prompt());
    let _ = ms.epochs.push(E1);
    let rec = ms.record();
    let mut h = H::with(MemberSync::restore(keys(), D, prompt(), &rec).unwrap());
    let mut d = Depot::new(E1);
    d.fill(0, 50);
    let out = h.heard(&d.announce(0));
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(
        matches!(req.op, Op::List { since: 0, .. }),
        "50 - 64 saturates"
    );
}

#[test]
fn older_history_only_when_asked() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 100);
    let out = h.heard(&d.announce(0));
    let all = converse(&mut h, &d, out);
    assert_eq!(h.ms.cursor(), 100);
    assert_eq!(earlier(&all), vec![true], "catch-up skipped older entries");
    let out = h.input(SyncInput::FetchOlder { depot: D2 });
    assert!(out.is_empty());
    let out = h.input(SyncInput::FetchOlder { depot: D });
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(matches!(req.op, Op::List { since: 0, .. }));
    let all = converse(&mut h, &d, out);
    assert_eq!(delivered(&all).len(), 36, "indices 1 to 36");
    assert_eq!(earlier(&all), vec![false], "listed back to the start");
    assert_eq!(h.ms.cursor(), 100);
    assert_eq!(h.ms.state(), SyncState::Idle);
}

fn earlier(out: &[SyncOutput]) -> Vec<bool> {
    out.iter()
        .filter_map(|o| match o {
            SyncOutput::EarlierOnDepot { depot, earlier } if *depot == D => Some(*earlier),
            _ => None,
        })
        .collect()
}

#[test]
fn earlier_messages_survive_a_restart_until_fetched() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 100);
    let out = h.heard(&d.announce(0));
    assert_eq!(earlier(&converse(&mut h, &d, out)), vec![true]);
    let rec = h.record.clone().unwrap();
    let back = MemberSync::restore(keys(), D, prompt(), &rec).unwrap();
    assert!(back.earlier_on_depot());
    // Asked for and fetched after the restart: withdrawn, and the record
    // follows.
    let mut h = H::with(back);
    let out = h.heard(&d.announce(0));
    let _ = converse(&mut h, &d, out);
    let out = h.input(SyncInput::FetchOlder { depot: D });
    let all = converse(&mut h, &d, out);
    assert_eq!(earlier(&all), vec![false]);
    let back = MemberSync::restore(keys(), D, prompt(), &h.record.clone().unwrap()).unwrap();
    assert!(!back.earlier_on_depot());
}

#[test]
fn a_new_epoch_withdraws_earlier_messages() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 100);
    let out = h.heard(&d.announce(0));
    assert_eq!(earlier(&converse(&mut h, &d, out)), vec![true]);
    d.epoch = E2;
    d.store.clear();
    d.fill(0, 3);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(confirmed(&out), vec![E2]);
    assert_eq!(earlier(&out), vec![false]);
}

#[test]
fn a_short_history_has_nothing_earlier() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 50);
    let out = h.heard(&d.announce(0));
    let all = converse(&mut h, &d, out);
    assert_eq!(h.ms.cursor(), 50);
    assert!(earlier(&all).is_empty());
}

#[test]
fn an_idle_announcement_persists_its_counter() {
    let (mut h, mut d) = synced(20);
    h.now += MIN;
    let out = h.heard(&d.announce(0));
    assert_eq!(d.requests_in(&out), 0);
    assert_eq!(h.ms.state(), SyncState::Idle);
    assert_eq!(
        h.record,
        Some(h.ms.record()),
        "the accepted counter is durable"
    );
}

#[test]
fn a_confirming_list_with_no_path_is_asked_again_at_the_next_announcement() {
    // Default timers: the confirming list waits `FETCH_BACKOFF`.
    let mut h = H::with(MemberSync::new(keys(), D, SyncTimers::default()));
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    h.heard(&d.announce(0));
    // The path is lost before the confirming list goes.
    h.paths = PathBook::new();
    let out = h.advance(20 * S);
    assert_eq!(d.requests_in(&out), 0, "no path, nothing sent");
    // The next announcement brings a path: confirm now, not 10 min later.
    let at = h.now;
    h.heard(&d.announce(0));
    let (out, when) = h.next_request(&d);
    let (hdr, req, _) = d.request_in(&out).unwrap();
    assert_eq!(hdr.epoch, E1);
    assert!(matches!(req.op, Op::List { .. }));
    assert!(when - at <= 10 * S, "after FETCH_BACKOFF: {}", when - at);
}

#[test]
fn thirty_quiet_minutes_list() {
    let (mut h, d) = synced(20);
    let quiet_from = h.ms.quiet_from.unwrap();
    let (out, when) = h.next_request(&d);
    assert_eq!(when, quiet_from + 30 * MIN);
    assert!(matches!(d.request_in(&out).unwrap().1.op, Op::List { .. }));
}

#[test]
fn a_sequence_gap_lists_from_the_cursor() {
    let (mut h, d) = synced(37);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(matches!(req.op, Op::List { since: 32, max: 32 }));
}

// ---- fetching ----

/// Synced at 10, then two new packets listed but not overheard.
fn two_lacking() -> (H, Depot, Millis) {
    let (mut h, mut d) = synced(10);
    d.fill(10, 12);
    let out = h.heard(&d.announce(0));
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(h.ms.state(), SyncState::Fetching);
    assert_eq!(d.requests_in(&out), 0, "no get before FETCH_BACKOFF");
    assert_eq!(h.ms.lacking().count(), 2);
    let now = h.now;
    (h, d, now)
}

#[test]
fn gets_wait_fetch_backoff() {
    let (mut h, d, at) = two_lacking();
    assert_eq!(d.requests_in(&h.run_until(at + 2 * S - 1)), 0);
    let (out, when) = h.next_request(&d);
    assert!(when >= at + 2 * S && when <= at + 10 * S, "{when} vs {at}");
    let (_, req, _) = d.request_in(&out).unwrap();
    let Op::Get { prefixes } = &req.op else {
        panic!("a get");
    };
    assert!(!prefixes.is_empty());
    let all = converse(&mut h, &d, out);
    assert_eq!(delivered(&all).len(), 2);
    assert_eq!(h.ms.state(), SyncState::Idle);
    assert!(checked(&all));
}

#[test]
fn gets_are_cancelled_when_the_packet_is_overheard() {
    let (mut h, d, at) = two_lacking();
    h.now = at + S;
    // One heard as a flood, the other as another member's replay.
    h.heard(&flood(&d.store[10]));
    assert_eq!(h.ms.lacking().count(), 1);
    let r = seal_replay(&d.keys(), D, E1, [7, 7, 7, 7], 0, &d.store[11]).unwrap();
    let out = h.heard(&link_raw(&r, &empty_path()));
    assert_eq!(delivered(&out), vec![prefix_of(&d.store[11])]);
    assert_eq!(h.ms.state(), SyncState::Idle);
    assert_eq!(d.requests_in(&h.advance(20 * S)), 0, "no get sent");
}

#[test]
fn a_flood_copy_with_forged_mac_bytes_first_is_the_message_and_the_genuine_a_duplicate() {
    use crate::message::{MessageId, MessageIndex, Seen};
    use crate::view::ChannelView;

    let (mut h, d, at) = two_lacking();
    h.now = at + S;
    let genuine = flood(&d.store[10]);
    let mut forged = genuine.clone();
    forged.payload[1] ^= 0x5a;
    forged.payload[2] ^= 0xa5;
    assert_ne!(forged.payload, genuine.payload);

    // What the host does with every channel packet it hears: open, check the
    // inner tag, show it once.
    let mut index = MessageIndex::new();
    let mut view = ChannelView::new();
    let mut show = |raw: &RawPacket| {
        let rec = channel::open(&keys(), &raw.payload).unwrap();
        let opened = record::open(&keys(), &rec).unwrap();
        let record::Opened::Known { hdr, tag, .. } = &opened else {
            panic!("a text record");
        };
        let seen = index.insert(MessageId::from_header(hdr, *tag));
        view.insert_record(&opened, 1_800_000_000);
        seen
    };

    // The forged copy arrives first: it is the message, and the sync no
    // longer lacks it.
    assert_eq!(show(&forged), Seen::New);
    h.heard(&forged);
    assert_eq!(h.ms.lacking().count(), 1);
    assert!(h.ms.lacking().all(|p| p == prefix_of(&d.store[11])));

    // The genuine copy later is a duplicate everywhere.
    assert_eq!(show(&genuine), Seen::Duplicate);
    h.heard(&genuine);
    assert_eq!(h.ms.lacking().count(), 1);
    let shown = view
        .items()
        .into_iter()
        .filter(|i| matches!(i, crate::view::ViewItem::Message { .. }))
        .count();
    assert_eq!(shown, 1);

    // A copy whose trailer fails is still refused.
    let mut bad = genuine.clone();
    let last = bad.payload.len() - 1;
    bad.payload[last] ^= 0x01;
    assert!(channel::open(&keys(), &bad.payload).is_err());
}

#[test]
fn a_genuine_flood_names_the_prefix_a_depot_announces() {
    let (mut h, d, at) = two_lacking();
    h.now = at + S;
    // The member hears the sender's own flood, real MAC and all; the depot
    // announced the canonical form's prefix. They are one packet.
    let genuine = flood(&d.store[11]);
    assert_ne!(&genuine.payload[1..3], &[0, 0]);
    h.heard(&genuine);
    assert_eq!(h.ms.lacking().count(), 1);
    assert!(h.ms.lacking().all(|p| p == prefix_of(&d.store[10])));
}

#[test]
fn an_attempt_of_a_held_packet_is_not_lacking() {
    let (mut h, mut d) = synced(3);
    let held = d.store[1].clone();
    let rec = channel::open(&keys(), &held).unwrap();
    let (resend, _) = message::attempt(&keys(), &rec, 4).unwrap();
    d.store.push(canonical(&resend));
    let out = h.heard(&d.announce_raw(E1, 50, 6000, 3, &[prefix_of(&d.store[3])]));
    assert!(
        out.iter()
            .any(|o| matches!(o, SyncOutput::Announcement { .. }))
    );
    assert_eq!(h.ms.lacking().count(), 0);
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_prefix_the_depot_no_longer_holds_is_dropped() {
    let (mut h, mut d, _) = two_lacking();
    let (out, _) = h.next_request(&d);
    // Evicted between the list and the get.
    d.store.truncate(11);
    let all = converse(&mut h, &d, out);
    assert_eq!(delivered(&all).len(), 1);
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_forged_replay_delivers_nothing() {
    let (mut h, d, _) = two_lacking();
    // Right prefix, wrong link keys.
    let other = keys().link(D2);
    let r = seal_replay(&other, D, E1, [7, 7, 7, 7], 0, &d.store[10]).unwrap();
    assert!(delivered(&h.heard(&link_raw(&r, &empty_path()))).is_empty());
    assert_eq!(h.ms.lacking().count(), 2);
}

#[test]
fn packet_held_from_the_host_cancels_a_get() {
    let (mut h, d, _) = two_lacking();
    for p in &d.store[10..12] {
        h.input(SyncInput::PacketHeld {
            hash: content_hash(p),
        });
    }
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_get_answered_after_its_packets_arrived_another_way_is_answered() {
    for by_flood in [false, true] {
        let (mut h, d, _) = two_lacking();
        let (out, _) = h.next_request(&d);
        let (_, req, _) = d.request_in(&out).unwrap();
        assert!(matches!(req.op, Op::Get { .. }));
        let p = h.paths.best(D).unwrap();
        for pkt in &d.store[10..12] {
            if by_flood {
                h.heard(&flood(pkt));
            } else {
                h.input(SyncInput::PacketHeld {
                    hash: content_hash(pkt),
                });
            }
        }
        assert_eq!(h.ms.lacking().count(), 0);
        let out = h.heard_all(&d.answer(&out));
        assert!(delivered(&out).is_empty(), "already held");
        h.advance(10 * MIN);
        assert_eq!(h.ms.state(), SyncState::Idle, "flood {by_flood}");
        // The depot's answer confirmed the path: two later misses keep it.
        h.paths.unanswered(D, &p);
        h.paths.unanswered(D, &p);
        assert_eq!(h.paths.best(D), Some(p), "flood {by_flood}");
    }
}

#[test]
fn a_long_list_pages_with_the_more_flag() {
    let (mut h, mut d) = synced(16);
    d.fill(16, 60);
    let out = h.heard(&d.announce(0));
    let mut sinces = Vec::new();
    let mut out = out;
    for _ in 0..10 {
        let Some((_, req, _)) = d.request_in(&out) else {
            break;
        };
        if let Op::List { since, .. } = req.op {
            sinces.push(since);
        }
        out = h.heard_all(&d.answer(&out));
    }
    assert_eq!(sinces, vec![16, 48]);
    assert_eq!(h.ms.cursor(), 60);
}

// ---- status codes, backoff, paths ----

#[test]
fn status_1_refreshes_and_resends_once_with_a_fresh_tag() {
    let (mut h, mut d) = synced(5);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, first, _) = d.request_in(&out).unwrap();
    d.time = 8888;
    let out = h.heard(&d.status(first.tag, StatusCode::Stale, 0, 0));
    let (_, second, _) = d.request_in(&out).expect("resent at once");
    assert_ne!(second.tag, first.tag);
    assert_eq!(second.depot_time, 8888);
    assert_eq!(second.op, first.op);
    let out = h.heard(&d.status(second.tag, StatusCode::Stale, 0, 0));
    assert_eq!(d.requests_in(&out), 0, "only once");
    assert_eq!(h.ms.state(), SyncState::Backoff);
}

#[test]
fn status_2_backs_off_2_minutes_doubling_to_30() {
    let (mut h, d) = synced(5);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, mut req, _) = d.request_in(&out).unwrap();
    let mut gaps = Vec::new();
    for _ in 0..7 {
        h.heard(&d.status(req.tag, StatusCode::OverLimit, 0, 0));
        assert_eq!(h.ms.state(), SyncState::Backoff);
        let at = h.now;
        let (out, when) = h.next_request(&d);
        gaps.push(when - at);
        req = d.request_in(&out).unwrap().1;
    }
    let bases = [2, 4, 8, 16, 30, 30, 30];
    for (gap, base) in gaps.iter().zip(bases) {
        let base = base * MIN;
        assert!(*gap >= base && *gap <= base + base / 4, "{gap} for {base}");
    }
    // An answer resets it.
    h.heard_all(&d.answer(&out_of(&d, req.clone())));
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, req, _) = d.request_in(&out).unwrap();
    h.heard(&d.status(req.tag, StatusCode::OverLimit, 0, 0));
    let at = h.now;
    let (_, when) = h.next_request(&d);
    assert!(when - at <= 2 * MIN + 30 * S);
}

#[test]
fn no_answer_backs_off_and_counts_towards_path_stale() {
    let (mut h, d) = synced(5);
    let path = h.paths.best(D).unwrap();
    h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    for i in 0..3 {
        assert!(h.paths.has_any(D), "path kept after {i}");
        let out = h.advance(30 * S);
        assert_eq!(h.ms.state(), SyncState::Backoff, "after {i}");
        assert_eq!(d.requests_in(&out), 0);
        if i < 2 {
            let (out, _) = h.next_request(&d);
            assert_eq!(d.request_in(&out).unwrap().2, path);
        }
    }
    assert!(!h.paths.has_any(D));
    assert!(h.paths.all_stale(D));
    // The machine does not wait for an announcement: it goes on asking
    // along the last path, and an answer brings the path back.
    let (out, _) = h.next_request(&d);
    assert_eq!(d.request_in(&out).unwrap().2, path);
    h.heard_all(&d.answer(&out));
    assert_eq!(h.paths.best(D), Some(path));
    assert!(!h.paths.all_stale(D));
}

#[test]
fn unanswered_requests_are_retried_at_retry_then_doubling_to_the_ceiling() {
    let (mut h, d) = synced(5);
    h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let t = SyncTimers::default();
    let mut sent = h.now;
    // The wait after each unanswered request: REQ_WAIT, then a random time
    // from the base to twice it. The base holds for PATH_STALE requests,
    // then doubles to RETRY_MAX.
    let bases = [10, 10, 10, 20, 40, 80, 160, 320, 600, 600, 600];
    for (i, base) in bases.into_iter().enumerate() {
        let (_, at) = h.next_request(&d);
        let wait = at - sent - t.req_wait;
        assert!(wait >= base * S, "retry {i}: {wait}");
        assert!(wait <= (2 * base * S).min(t.retry_max), "retry {i}: {wait}");
        sent = at;
    }
}

#[test]
fn a_reply_confirms_the_path() {
    let (mut h, mut d) = synced(5);
    // A second, newer candidate path.
    d.via = two_hop(0x33);
    h.heard(&d.announce(0));
    let p = h.paths.best(D).unwrap();
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    assert_eq!(d.request_in(&out).unwrap().2, p);
    h.heard_all(&d.answer(&out));
    // Two misses do not drop a confirmed path.
    h.paths.unanswered(D, &p);
    h.paths.unanswered(D, &p);
    assert_eq!(h.paths.best(D), Some(p));
}

// ---- depot time ----

#[test]
fn requests_stamp_exactly_the_largest_depot_time_and_0_after_2_hours() {
    let (mut h, mut d) = synced(5);
    d.time = 9000;
    h.heard(&d.announce(0));
    assert_eq!(h.ms.stamp(h.now), 9000);
    // A replayed older announcement, MAC valid, does not lower it.
    h.heard(&d.announce_raw(E1, 1, 4000, 5, &[]));
    assert_eq!(h.ms.stamp(h.now), 9000);
    // A larger one in the current epoch raises it, even replayed.
    h.heard(&d.announce_raw(E1, 1, 9500, 5, &[]));
    assert_eq!(h.ms.stamp(h.now), 9500);
    // Not extrapolated; 0 once learned over 23 hours ago.
    h.now += 23 * 3_600_000;
    assert_eq!(h.ms.stamp(h.now), 9500);
    h.now += 1;
    assert_eq!(h.ms.stamp(h.now), 0);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    assert_eq!(d.request_in(&out).unwrap().1.depot_time, 0);
}

#[test]
fn a_status_answering_another_tag_teaches_no_time() {
    let (mut h, mut d) = synced(5);
    let before = h.ms.stamp(h.now);
    d.time = 77_777;
    h.heard(&d.status([1, 1, 1, 1], StatusCode::Done, 0, 0));
    assert_eq!(h.ms.stamp(h.now), before);
}

// ---- forged and replayed traffic ----

#[test]
fn forged_announcements_are_ignored() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    let mut raw = d.announce(3);
    let last = raw.payload.len() - 1;
    raw.payload[last] ^= 1;
    assert!(h.heard(&raw).is_empty());
    assert!(!h.paths.has_any(D));
    // Sealed with another depot's keys but naming D.
    let mut other = Depot::new(E1);
    other.id = D2;
    let ann = other.announce(0);
    let mut payload = ann.payload.clone();
    payload[2..6].copy_from_slice(&D.0);
    assert!(h.heard(&link_raw(&payload, &empty_path())).is_empty());
    assert_eq!(h.ms.state(), SyncState::Unknown);
}

#[test]
fn replayed_announcements_are_not_accepted() {
    let (mut h, mut d) = synced(5);
    let old = d.announce(2);
    h.heard(&old);
    d.fill(5, 8);
    // Replayed: same counter, nothing accepted, nothing listed.
    let out = h.heard(&old);
    assert!(out.is_empty());
    let replay_newer_index = d.announce_raw(E1, d.counter, 9999, 8, &[]);
    let out = h.heard(&replay_newer_index);
    assert!(out.is_empty(), "a counter not above the last is ignored");
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_revoked_depots_traffic_is_ignored() {
    // A machine for D. Depot D2, once pinned and now dropped by an invite
    // update, keeps its keys; nothing it sends reaches D's machine.
    let (mut h, d) = synced(5);
    let mut gone = Depot::new(E2);
    gone.id = D2;
    gone.fill(500, 503);
    assert!(h.heard(&gone.announce(3)).is_empty());
    assert!(
        h.heard(&gone.status([0; 4], StatusCode::Stale, 0, 0))
            .is_empty()
    );
    let r = seal_replay(&gone.keys(), D2, E2, [1; 4], 0, &gone.store[0]).unwrap();
    assert!(h.heard(&link_raw(&r, &empty_path())).is_empty());
    assert!(!h.paths.has_any(D2));
    assert_eq!(h.ms.epochs(), &[E1]);
    assert_eq!(h.ms.state(), SyncState::Idle);
    let _ = d;
}

// ---- restart ----

#[test]
fn restart_keeps_epochs_and_cursor_and_stamps_0_until_it_learns() {
    let (h, mut d) = synced(20);
    let rec = h.record.clone().expect("persisted at Idle");
    let ms = MemberSync::restore(keys(), D, prompt(), &rec).unwrap();
    assert_eq!(ms.epochs(), &[E1]);
    assert_eq!(ms.cursor(), 20);
    assert_eq!(ms.state(), SyncState::Unknown);
    let mut h2 = H::with(ms);
    h2.now = h.now + 5 * S;
    assert_eq!(h2.ms.stamp(h2.now), 0);
    // Nothing to do until the depot is heard.
    assert!(h2.ms.next_deadline().is_none());
    // An announcement at the cursor: Idle, no list.
    let out = h2.heard(&d.announce(0));
    assert_eq!(d.requests_in(&out), 0);
    assert_eq!(h2.ms.state(), SyncState::Idle);
    // The first request after restart may be stale: refresh and resend.
    d.fill(20, 21);
    let out = h2.heard(&d.announce(0));
    let (_, req, _) = d.request_in(&out).unwrap();
    assert_eq!(req.depot_time, 5000, "taken from the announcement");
    d.time = 9_100;
    let out = h2.heard(&d.status(req.tag, StatusCode::Stale, 0, 0));
    assert_eq!(d.request_in(&out).unwrap().1.depot_time, 9_100);
}

#[test]
fn restore_refuses_bad_records() {
    let (h, _) = synced(3);
    let rec = h.record.clone().unwrap();
    let t = SyncTimers::default();
    let mut newer = rec.clone();
    newer[0] = RECORD_VERSION + 1;
    assert!(matches!(
        MemberSync::restore(keys(), D, t, &newer),
        Err(Error::UnknownVersion)
    ));
    assert!(MemberSync::restore(keys(), D2, t, &rec).is_err());
    assert!(MemberSync::restore(keys(), D, t, &rec[..rec.len() - 1]).is_err());
    assert!(MemberSync::restore(keys(), D, t, &[]).is_err());
    let mut many = rec.clone();
    many[5] = 200;
    assert!(MemberSync::restore(keys(), D, t, &many).is_err());
}

#[test]
fn records_are_written_only_when_they_change() {
    let (mut h, d) = synced(5);
    let mut writes = 0;
    for _ in 0..5 {
        let out = h.input(SyncInput::SequenceGap {
            stream: ([1, 2, 3, 4], 0x5151),
        });
        let out = converse(&mut h, &d, out);
        writes += out
            .iter()
            .filter(|o| matches!(o, SyncOutput::Persist { .. }))
            .count();
    }
    assert_eq!(writes, 0);
}

// ---- robustness ----

#[test]
fn garbage_never_panics_and_memory_stays_bounded() {
    let (mut h, mut d) = synced(5);
    let mut rng = Xorshift(0x0bad_f00d_0053_0053);
    for i in 0..3000u32 {
        let len = (rng.next_u32() % 184) as usize;
        let mut payload = heapless::Vec::<u8, 184>::new();
        for _ in 0..len {
            payload.push(rng.next_u32() as u8).unwrap();
        }
        if len > 12 && i % 3 == 0 {
            // Valid clear header for D, so every kind's parser is reached.
            payload[0] = link::MAGIC;
            payload[1] = 0x10 | (rng.next_u32() % 8) as u8;
            payload[2..6].copy_from_slice(&D.0);
            payload[6..8].copy_from_slice(&E1.0.to_le_bytes());
        }
        let raw = RawPacket {
            route: Route::Direct,
            payload_type: if i % 2 == 0 {
                PT_RAW_CUSTOM
            } else {
                PT_GRP_DATA
            },
            path: empty_path(),
            payload,
        };
        h.heard(&raw);
        if i % 50 == 0 {
            h.advance(rng.next_u64() % (40 * MIN));
        }
    }
    // Floods of fresh prefixes in genuine announcements stay bounded.
    for i in 0..400u32 {
        let pres: Vec<Prefix> = (0..16)
            .map(|k| Prefix((i * 16 + k).to_le_bytes()))
            .collect();
        d.counter += 1;
        let ann = d.announce_raw(E1, d.counter, 5000, 5, &pres);
        h.heard(&ann);
        assert!(h.ms.lacking.len() <= MAX_LACKING);
    }
    for i in 0..200u32 {
        h.heard(&flood(&payload(1000 + i)));
        assert!(h.ms.known.len() <= MAX_KNOWN);
        assert!(h.ms.attempts.len() <= MAX_ATTEMPTS);
    }
}

#[test]
fn known_covers_the_catch_up_window_until_further_prefixes_evict_it() {
    // A configured known below 2 * CATCHUP_LORA is raised to that floor, so
    // one complete window of held packets (two known entries each, the
    // content hash and attempt 0 prefix) fits without evicting itself. With
    // no further prefixes noted, the whole window stays known.
    let mut d = Depot::new(E1);
    d.fill(0, 500);
    let mut h = H::with(MemberSync::with_limits(
        keys(),
        D,
        prompt(),
        SyncLimits {
            known: 8,
            attempts: 256,
            lacking: 64,
        },
    ));
    assert_eq!(h.ms.test_limits().known, 128);
    for p in &d.store[436..500] {
        let rec = channel::open(&keys(), p).unwrap();
        let held = message::attempt(&keys(), &rec, 1).unwrap().0;
        h.heard(&flood(&held));
    }
    assert_eq!(h.ms.known.len(), 128, "two entries per held packet");
    let out = h.heard(&d.announce(0));
    let (_, req, _) = d.request_in(&out).expect("a confirming list");
    assert!(matches!(req.op, Op::List { since: 432, .. }));
    let all = converse(&mut h, &d, out);
    assert_eq!(delivered(&all).len(), 0);
    assert_eq!(h.ms.lacking().count(), 0);
    assert_eq!(h.ms.state(), SyncState::Idle);

    // The real condition: with the radio known of 256 and a window filling
    // 128 entries, 128 further prefixes still fit (known - 2 *
    // CATCHUP_LORA) and the held packets are not fetched.
    let mut d = Depot::new(E1);
    d.fill(0, 500);
    let mut h = H::with(MemberSync::with_limits(
        keys(),
        D,
        prompt(),
        SyncLimits {
            known: 256,
            attempts: 256,
            lacking: 64,
        },
    ));
    for p in &d.store[436..500] {
        let rec = channel::open(&keys(), p).unwrap();
        let held = message::attempt(&keys(), &rec, 1).unwrap().0;
        h.heard(&flood(&held));
    }
    for i in 0..128u32 {
        h.input(SyncInput::PacketHeld {
            hash: crate::types::PacketHash([0x70, (i >> 8) as u8, i as u8, 0x5a, 0, 0, 0, 0]),
        });
    }
    assert_eq!(h.ms.known.len(), 256);
    let out = h.heard(&d.announce(0));
    let all = converse(&mut h, &d, out);
    assert_eq!(delivered(&all).len(), 0);
    assert_eq!(h.ms.lacking().count(), 0);

    // Beyond that slack, packets the depot never stored push the window
    // out: with radio known 256, holding the newest 64 (one entry each)
    // and then noting 300 prefixes makes sync fetch held packets again.
    let mut d = Depot::new(E1);
    d.fill(0, 500);
    let mut h = H::with(MemberSync::with_limits(
        keys(),
        D,
        prompt(),
        SyncLimits {
            known: 256,
            attempts: 256,
            lacking: 64,
        },
    ));
    for p in &d.store[436..500] {
        h.heard(&flood(p));
    }
    assert_eq!(h.ms.known.len(), 64);
    for i in 0..300u32 {
        h.input(SyncInput::PacketHeld {
            hash: crate::types::PacketHash([0x71, (i >> 8) as u8, i as u8, 0x5a, 0, 0, 0, 0]),
        });
    }
    assert_eq!(h.ms.known.len(), 256);
    let out = h.heard(&d.announce(0));
    let all = converse(&mut h, &d, out);
    assert!(
        !delivered(&all).is_empty(),
        "300 unstored prefixes evict the held window"
    );
}

#[test]
fn radio_sync_tables_are_pinned_to_their_limits() {
    let limits = SyncLimits {
        known: 256,
        attempts: 256,
        lacking: 64,
    };
    let mut h = H::with(MemberSync::with_limits(keys(), D, prompt(), limits));
    let mut d = Depot::new(E1);
    d.fill(0, 400);
    for p in &d.store {
        h.heard(&flood(p));
    }
    assert_eq!(h.ms.known.len(), 256, "known stays at its radio limit");
    assert_eq!(
        h.ms.attempts.len(),
        256,
        "attempts stays at its radio limit"
    );

    // Put the sync in a confirmed epoch so announcements add lacking.
    let _ = h.ms.epochs.push(E1);
    for n in 0..8u32 {
        let pres: Vec<Prefix> = (0..16u32)
            .map(|j| Prefix([0x60 | n as u8, j as u8, 0x51, 0x03]))
            .collect();
        let ann = d.announce_raw(E1, n + 1, d.time, 0, &pres);
        h.heard(&ann);
    }
    assert_eq!(
        h.ms.lacking().count(),
        64,
        "lacking stays at its radio limit"
    );
    h.input(SyncInput::PacketHeld {
        hash: crate::types::PacketHash([0x6f; 8]),
    });
    assert_eq!(h.ms.known.len(), 256);
    assert_eq!(h.ms.attempts.len(), 256);
    assert_eq!(h.ms.lacking().count(), 64);
}

#[test]
fn radio_lacking_limit_gates_the_next_list_page() {
    let (mut h, d) = synced(5);
    h.ms.limits.lacking = 64;
    // Forty lacking prefixes: 40 + a 32-entry page fits 128 but not 64.
    for i in 0..40u8 {
        h.ms.lacking.push(Lack {
            prefix: Prefix([0x55, i, 0x01, 0x03]),
            index: None,
            due: h.now,
            tries: 0,
            alone: false,
        });
    }
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, req, _) = d.request_in(&out).expect("the list request");
    let list = List {
        more: true,
        through: 5,
        prefixes: heapless::Vec::new(),
    };
    let reply = d.sealed(LinkKind::List, E1, req.tag, &list.encode_body());
    let out = h.heard(&reply);
    for o in &out {
        if let Some((_, req, _)) = d.request_in(core::slice::from_ref(o)) {
            assert!(
                !matches!(req.op, Op::List { .. }),
                "another page waits while 40 lacking cannot fit a page under the radio limit"
            );
        }
    }
    assert_eq!(h.ms.lacking().count(), 40);
}

#[test]
fn deadlines_always_move_forward() {
    let (mut h, mut d) = synced(5);
    d.fill(5, 40);
    h.heard(&d.announce(4));
    // Nobody answers: hours of retries, never a stuck deadline, and never
    // without one. Every path goes stale; the machine goes on asking along
    // the last, no oftener than the retry ceiling allows.
    h.run_until(h.now + 5 * 3_600_000);
    assert!(h.paths.all_stale(D));
    let out = h.run_until(h.now + 3_600_000);
    let asked = d.requests_in(&out);
    assert!((3..=6).contains(&asked), "{asked} requests in an hour");
    assert!(h.ms.next_deadline().is_some());
}

// ---- area push ----

#[cfg(feature = "raptorq")]
mod push {
    use super::*;
    use crate::fec::push::{BatchEncoder, push_symbol};
    use crate::link::{seal_batch, seal_push_symbol};

    /// Synced at 16, then `n` new packets listed and lacking.
    fn lacking(n: u32) -> (H, Depot) {
        let (mut h, mut d) = synced(16);
        d.fill(16, 16 + n);
        let out = h.heard(&d.announce(0));
        h.heard_all(&d.answer(&out));
        assert_eq!(h.ms.lacking().count(), n as usize);
        (h, d)
    }

    fn batch_packets(
        d: &mut Depot,
        from: usize,
        to: usize,
        repairs: u8,
    ) -> (BatchEncoder, crate::link::Batch, Vec<RawPacket>) {
        d.counter += 1;
        let refs: Vec<&[u8]> = d.store[from..to].iter().map(|p| &p[..]).collect();
        let (mut enc, batch) = BatchEncoder::new(d.counter as u16, &refs).unwrap();
        let mut v = Vec::new();
        let b = seal_batch(&d.keys(), d.id, d.epoch, d.counter, &batch, 0).unwrap();
        v.push(link_raw(&b, &empty_path()));
        for (esi, data) in enc.repair_symbols(repairs) {
            let sym = push_symbol(&batch, esi, data).unwrap();
            let p = seal_push_symbol(&d.keys(), d.id, d.epoch, &sym, 0).unwrap();
            v.push(link_raw(&p, &empty_path()));
        }
        (enc, batch, v)
    }

    #[test]
    fn more_than_8_lacking_sends_a_push_op_instead_of_gets() {
        let (mut h, mut d) = lacking(10);
        let (out, _) = h.next_request(&d);
        let (_, req, _) = d.request_in(&out).unwrap();
        assert_eq!(
            req.op,
            Op::Push {
                since: 16,
                lacking: 10
            }
        );
        assert_eq!(h.ms.state(), SyncState::Pushing);
        let (_, _, pkts) = batch_packets(&mut d, 16, 26, 12);
        let out = h.heard_all(&pkts);
        assert_eq!(delivered(&out).len(), 10);
        assert_eq!(h.ms.state(), SyncState::Idle);
    }

    #[test]
    fn a_forged_push_symbol_does_not_cost_the_batch() {
        let (mut h, mut d) = lacking(10);
        h.next_request(&d);
        let (_, _, mut pkts) = batch_packets(&mut d, 16, 26, 12);
        // An outsider flips a bit in the first repair's ciphertext and is
        // heard before the depot: AES-CTR passes the flip to the symbol.
        let mut forged = pkts[1].clone();
        forged.payload[12 + 2 + 40] ^= 0x80;
        pkts.insert(1, forged);
        let out = h.heard_all(&pkts);
        assert_eq!(delivered(&out).len(), 10);
        assert_eq!(h.ms.state(), SyncState::Idle);
    }

    #[test]
    fn forged_first_symbols_do_not_pin_the_batch_without_its_packet() {
        let (mut h, mut d) = lacking(10);
        h.next_request(&d);
        let (_, _, pkts) = batch_packets(&mut d, 16, 26, 12);
        // The batch packet is missed. Before the depot's symbols, one with
        // another batch ID, one with another K and one with bits flipped are
        // heard.
        let (_, genuine) = crate::link::open_push_symbol(&d.keys(), &pkts[1].payload).unwrap();
        let reseal = |sym: &crate::link::PushSymbol| {
            let p = seal_push_symbol(&d.keys(), d.id, d.epoch, sym, 0).unwrap();
            link_raw(&p, &empty_path())
        };
        let mut other_batch = genuine.clone();
        other_batch.batch_id ^= 0x55;
        let mut other_k = genuine.clone();
        other_k.k += 1;
        let mut flipped = genuine.clone();
        flipped.symbol[40] ^= 0x80;
        let mut heard = vec![reseal(&other_batch), reseal(&other_k), reseal(&flipped)];
        heard.extend_from_slice(&pkts[1..]);
        let mut out = h.heard_all(&heard);
        out.extend(h.advance(0));
        assert_eq!(delivered(&out).len(), 10);
        assert_eq!(h.ms.state(), SyncState::Idle);
    }

    #[test]
    fn a_batch_packet_after_symbols_takes_them_over() {
        let (mut h, mut d) = lacking(10);
        h.next_request(&d);
        let (_, _, pkts) = batch_packets(&mut d, 16, 26, 12);
        let (_, genuine) = crate::link::open_push_symbol(&d.keys(), &pkts[1].payload).unwrap();
        let mut other_k = genuine.clone();
        other_k.k += 1;
        let p = seal_push_symbol(&d.keys(), d.id, d.epoch, &other_k, 0).unwrap();
        let mut heard = vec![link_raw(&p, &empty_path())];
        heard.extend_from_slice(&pkts[1..6]);
        heard.push(pkts[0].clone());
        heard.extend_from_slice(&pkts[6..]);
        let mut out = h.heard_all(&heard);
        out.extend(h.advance(0));
        assert_eq!(delivered(&out).len(), 10);
        assert_eq!(h.ms.state(), SyncState::Idle);
    }

    #[test]
    fn decodes_are_bounded_per_round_across_guesses() {
        use crate::fec::push::MAX_DECODES;
        let (mut h, d) = lacking(10);
        h.next_request(&d);
        // The batch packet is missed and forgeries arrive under five batch
        // IDs with K = 1, so guesses keep being dropped and made afresh.
        for i in 0..400u32 {
            let mut symbol = heapless::Vec::new();
            symbol.resize(41, (i % 251) as u8 + 1).unwrap();
            let sym = crate::link::PushSymbol {
                batch_id: 0x9000 + (i % 5) as u16,
                esi: 1 + (i / 5) as u16,
                k: 1,
                t: 41,
                symbol,
            };
            let p = seal_push_symbol(&d.keys(), d.id, d.epoch, &sym, 0).unwrap();
            h.heard(&link_raw(&p, &empty_path()));
            h.advance(0);
            let Some(round) = &h.ms.push else {
                break;
            };
            assert!(round.decodes <= MAX_DECODES);
        }
        // The round ran out of decodes and fell back to gets.
        assert!(h.ms.push.is_none());
        assert_ne!(h.ms.state(), SyncState::Pushing);
    }

    #[test]
    fn eight_lacking_use_gets() {
        let (mut h, d) = lacking(8);
        let (out, _) = h.next_request(&d);
        assert!(matches!(d.request_in(&out).unwrap().1.op, Op::Get { .. }));
    }

    /// Pushing with a batch heard and too few symbols to decode.
    fn short_batch() -> (H, Depot, BatchEncoder, crate::link::Batch, Millis) {
        let (mut h, mut d) = lacking(10);
        h.next_request(&d);
        let (enc, batch, pkts) = batch_packets(&mut d, 16, 26, 4);
        h.heard_all(&pkts);
        assert_eq!(h.ms.state(), SyncState::Pushing);
        let now = h.now;
        (h, d, enc, batch, now)
    }

    fn need_from_other(d: &Depot, batch_id: u16, count: u8) -> RawPacket {
        need_naming(d, batch_id, count, 0)
    }

    fn need_naming(d: &Depot, batch_id: u16, count: u8, missing: u32) -> RawPacket {
        let req = Request {
            tag: [0x0e; 4],
            depot_time: 0,
            reply_path: empty_path(),
            op: Op::Need {
                batch_id,
                count,
                missing,
            },
        };
        let p = req.seal(&d.keys(), d.id, d.epoch).unwrap();
        link_raw(&p, &empty_path())
    }

    #[test]
    fn a_need_follows_2_to_10_seconds_after_the_batch_goes_quiet() {
        let (mut h, d, _, batch, at) = short_batch();
        // PUSH_QUIET after the last of the batch heard, then 2 to 10 s.
        assert_eq!(d.requests_in(&h.run_until(at + 22 * S - 1)), 0);
        let (out, when) = h.next_request(&d);
        assert!(when <= at + 30 * S);
        let (_, req, _) = d.request_in(&out).unwrap();
        let Op::Need {
            batch_id, count, ..
        } = req.op
        else {
            panic!("a need");
        };
        assert_eq!(batch_id, batch.batch_id);
        assert_eq!(count, 6);
    }

    #[test]
    fn a_need_is_suppressed_by_another_at_least_as_large() {
        let (mut h, d, _, batch, at) = short_batch();
        h.heard(&need_from_other(&d, batch.batch_id, 6));
        let out = h.run_until(at + 30 * S);
        assert_eq!(d.requests_in(&out), 0, "suppressed");
        // A smaller one does not suppress.
        let (mut h, d, _, batch, at) = short_batch();
        h.heard(&need_from_other(&d, batch.batch_id, 5));
        let out = h.run_until(at + 30 * S);
        assert_eq!(d.requests_in(&out), 1);
    }

    #[test]
    fn a_need_naming_other_sources_does_not_suppress_ours() {
        // We miss all 10 source symbols (bitmap 0x3ff). A need naming only
        // some of them gets only those from the depot: ours still goes.
        let (mut h, d, _, batch, at) = short_batch();
        h.heard(&need_naming(&d, batch.batch_id, 32, 0x001));
        let out = h.run_until(at + 30 * S);
        assert_eq!(d.requests_in(&out), 1);
        let (_, req, _) = d.request_in(&out).unwrap();
        assert!(matches!(req.op, Op::Need { missing: 0x3ff, .. }));
        // A need naming every source symbol we miss serves us.
        let (mut h, d, _, batch, at) = short_batch();
        h.heard(&need_naming(&d, batch.batch_id, 1, 0x7ff));
        let out = h.run_until(at + 30 * S);
        assert_eq!(d.requests_in(&out), 0, "suppressed");
    }

    #[test]
    fn repairs_after_a_need_decode() {
        let (mut h, mut d, mut enc, batch, _) = short_batch();
        let (out, _) = h.next_request(&d);
        assert!(d.request_in(&out).is_some());
        let mut pkts = Vec::new();
        for (esi, data) in enc.repair_symbols(8) {
            let sym = push_symbol(&batch, esi, data).unwrap();
            let p = seal_push_symbol(&d.keys(), d.id, d.epoch, &sym, 0).unwrap();
            pkts.push(link_raw(&p, &empty_path()));
        }
        let out = h.heard_all(&pkts);
        assert_eq!(delivered(&out).len(), 10);
        assert_eq!(h.ms.state(), SyncState::Idle);
        d.counter += 0;
    }

    #[test]
    fn three_rounds_without_decoding_fall_back_to_gets() {
        let (mut h, d, mut enc, batch, _) = short_batch();
        let mut needs = 0;
        for _ in 0..10 {
            let (out, _) = h.next_request(&d);
            match d.request_in(&out).unwrap().1.op {
                Op::Need { .. } => needs += 1,
                Op::Get { .. } => break,
                ref op => panic!("unexpected {op:?}"),
            }
            // Each round brings one symbol: never enough to decode.
            let (esi, data) = enc.repair_symbols(1).remove(0);
            let sym = push_symbol(&batch, esi, data).unwrap();
            let p = seal_push_symbol(&d.keys(), d.id, d.epoch, &sym, 0).unwrap();
            h.heard(&link_raw(&p, &empty_path()));
        }
        assert_eq!(needs, 3);
        assert_eq!(h.ms.state(), SyncState::Fetching);
    }

    #[test]
    fn held_packets_prefill_source_symbols() {
        let (mut h, mut d) = lacking(10);
        // Overheard 6 of them: 4 lacking, so gets.
        for p in &d.store[16..22] {
            h.heard(&flood(p));
        }
        assert_eq!(h.ms.lacking().count(), 4);
        // Another member's batch of all 10 with 4 repairs decodes.
        let (_, _, pkts) = batch_packets(&mut d, 16, 26, 4);
        let out = h.heard_all(&pkts);
        assert_eq!(delivered(&out).len(), 4);
        assert_eq!(h.ms.lacking().count(), 0);
    }
}

// ---- review findings on PR #26 ----

#[test]
fn a_full_lacking_list_never_moves_the_cursor_past_dropped_entries() {
    let (mut h, mut d) = synced(16);
    d.fill(16, 300);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    assert!(d.request_in(&out).is_some());
    h.advance(31 * S);
    assert_eq!(h.ms.state(), SyncState::Backoff);
    // Announcements during the backoff fill lacking.
    for k in 0..8u32 {
        d.counter += 1;
        let from = (300 - 16 * (k + 1)) as usize;
        let pre: Vec<Prefix> = d.store[from..from + 16]
            .iter()
            .map(|p| prefix_of(p))
            .collect();
        let a = d.announce_raw(d.epoch, d.counter, d.time, d.newest(), &pre);
        h.heard(&a);
    }
    assert_eq!(h.ms.lacking().count(), MAX_LACKING);
    let (out, _) = h.next_request(&d);
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(matches!(req.op, Op::List { since: 16, .. }));
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(h.ms.cursor(), 16, "nothing taken, cursor kept");
    let all = converse(&mut h, &d, out);
    let got = delivered(&all);
    let missed: Vec<u32> = (17..=300u32)
        .filter(|i| !got.contains(&prefix_of(&d.store[(*i - 1) as usize])))
        .collect();
    assert!(missed.is_empty(), "skipped: {missed:?}");
    assert_eq!(h.ms.cursor(), 300);
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_replayed_unconfirmed_epoch_announcement_keeps_the_reconnect_list() {
    let (mut h, mut d) = synced(16);
    h.now += 11 * MIN;
    d.fill(16, 32);
    h.input(SyncInput::CompanionConnected);
    let until = match h.ms.phase {
        Phase::Reconnecting { until } => until,
        p => panic!("{p:?}"),
    };
    let out = h.heard(&d.announce_raw(E2, 7, 100, 3, &[]));
    assert!(d.request_in(&out).is_some(), "a confirming list");
    let out = h.heard_all(&d.answer(&out)); // code 1 in E1
    assert!(
        !checked(&out),
        "a confirm that listed nothing checks nothing"
    );
    assert_eq!(h.ms.phase, Phase::Reconnecting { until });
    let (out, when) = h.next_request(&d);
    assert_eq!(when, until);
    assert!(matches!(
        d.request_in(&out).unwrap().1.op,
        Op::List { since: 16, .. }
    ));
}

#[test]
fn no_confirming_list_inside_a_backoff() {
    let (mut h, d) = synced(16);
    h.now += 11 * MIN;
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, req, _) = d.request_in(&out).unwrap();
    h.heard(&d.status(req.tag, StatusCode::OverLimit, 0, 0));
    assert_eq!(h.ms.state(), SyncState::Backoff);
    let out = h.heard(&d.announce_raw(E2, 7, 100, 3, &[]));
    assert_eq!(d.requests_in(&out), 0);
    assert_eq!(h.ms.state(), SyncState::Backoff);
}

#[test]
fn after_a_code_1_epoch_change_it_catches_up_as_a_late_joiner() {
    let (mut h, mut d) = synced(5);
    d.epoch = E2;
    d.time = 40;
    d.store.clear();
    d.fill(1000, 1200);
    // One packet of the new store is already held.
    h.heard(&flood(&d.store[180]));
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(confirmed(&out), vec![E2]);
    assert_eq!(d.requests_in(&out), 0, "never lists from 0");
    let out = h.heard(&d.announce(0));
    let all = converse(&mut h, &d, out);
    for o in &all {
        if let Some((_, req, _)) = d.request_in(core::slice::from_ref(o))
            && let Op::List { since, .. } = req.op
        {
            assert!(since >= 128, "listed from {since}");
        }
    }
    let got = delivered(&all);
    let want: Vec<Prefix> = d.store[136..200]
        .iter()
        .filter(|p| prefix_of(p) != prefix_of(&d.store[180]))
        .map(|p| prefix_of(p))
        .collect();
    assert_eq!(got.len(), want.len());
    assert!(
        want.iter().all(|p| got.contains(p)),
        "the newest 64, less the one held"
    );
    assert_eq!(h.ms.cursor(), 200);
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_replayed_announcement_cannot_lower_the_newest_index() {
    let (mut h, d) = synced(200);
    h.heard(&d.announce_raw(E1, 1, d.time, 10, &[]));
    assert_eq!(h.ms.newest, Some((E1, 200)));
}

#[cfg(feature = "raptorq")]
mod push_review {
    use super::*;

    fn ten_lacking() -> (H, Depot) {
        let (mut h, mut d) = synced(16);
        d.fill(16, 26);
        let out = h.heard(&d.announce(0));
        h.heard_all(&d.answer(&out));
        (h, d)
    }

    #[test]
    fn a_push_answered_by_a_status_backs_off_then_gets() {
        let (mut h, d) = ten_lacking();
        let (out, _) = h.next_request(&d);
        let (_, req, _) = d.request_in(&out).unwrap();
        assert!(matches!(req.op, Op::Push { .. }));
        let path = h.paths.best(D).unwrap();
        let out = h.heard(&d.status(req.tag, StatusCode::Done, 0, 0));
        assert_eq!(d.requests_in(&out), 0, "no burst");
        assert_eq!(h.ms.state(), SyncState::Backoff);
        // The status answers the push (what a depot without RaptorQ sends):
        // the path is confirmed, not struck, and two later misses keep it.
        h.paths.unanswered(D, &path);
        h.paths.unanswered(D, &path);
        assert_eq!(h.paths.best(D), Some(path));
        let at = h.now;
        let (out, when) = h.next_request(&d);
        assert!(when - at >= 2 * MIN);
        assert!(matches!(d.request_in(&out).unwrap().1.op, Op::Get { .. }));
        let all = converse(&mut h, &d, out);
        assert_eq!(delivered(&all).len(), 10);
    }

    #[test]
    fn a_push_answered_after_its_packets_arrived_another_way_is_answered() {
        let (mut h, d) = ten_lacking();
        let (out, _) = h.next_request(&d);
        assert!(matches!(d.request_in(&out).unwrap().1.op, Op::Push { .. }));
        let path = h.paths.best(D).unwrap();
        for pkt in &d.store[16..26] {
            h.input(SyncInput::PacketHeld {
                hash: content_hash(pkt),
            });
        }
        let answer = d.answer(&out);
        assert!(!answer.is_empty());
        h.heard_all(&answer);
        h.advance(10 * MIN);
        assert_eq!(h.ms.state(), SyncState::Idle);
        h.paths.unanswered(D, &path);
        h.paths.unanswered(D, &path);
        assert_eq!(h.paths.best(D), Some(path));
    }

    #[test]
    fn an_unanswered_push_falls_back_to_gets() {
        let (mut h, d) = ten_lacking();
        let (out, _) = h.next_request(&d);
        assert!(matches!(d.request_in(&out).unwrap().1.op, Op::Push { .. }));
        let (out, _) = h.next_request(&d);
        assert!(matches!(d.request_in(&out).unwrap().1.op, Op::Get { .. }));
    }
}

#[test]
fn an_old_epoch_announcement_does_not_delay_catch_up() {
    let (mut h, mut d) = synced(5);
    d.epoch = E2;
    d.time = 40;
    d.store.clear();
    d.fill(1000, 1200);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    h.heard_all(&d.answer(&out));
    let at = h.now;
    h.heard(&d.announce(0));
    // A recorded announcement from an epoch never confirmed, replayed.
    h.heard(&d.announce_raw(StoreEpoch(0x3333), 1, 30, 7, &[]));
    let mut first = None;
    for _ in 0..20 {
        let (out, when) = h.next_request(&d);
        let (hdr, req, _) = d.request_in(&out).unwrap();
        if hdr.epoch == E2
            && let Op::List { since, .. } = req.op
        {
            first = Some((since, when));
            break;
        }
        h.heard_all(&d.answer(&out));
    }
    let (since, when) = first.expect("a list in E2");
    assert!(since >= 128, "inside the window: {since}");
    assert!(
        when - at < 60 * S,
        "listed at once, not after announce_wait"
    );
}

#[test]
fn a_new_epoch_announced_before_a_status_confirms_it_lists_inside_the_window() {
    let (mut h, mut d) = synced(5);
    d.epoch = E2;
    d.time = 40;
    d.store.clear();
    d.fill(1000, 1200);
    let at = h.now;
    h.heard(&d.announce(0));
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let mut out = h.heard_all(&d.answer(&out));
    let mut first = None;
    for _ in 0..20 {
        if let Some((hdr, req, _)) = d.request_in(&out)
            && hdr.epoch == E2
            && let Op::List { since, .. } = req.op
        {
            first = Some((since, h.now));
            break;
        }
        let (o, _) = h.next_request(&d);
        out = o;
    }
    let (since, when) = first.expect("a list in E2");
    assert!(since >= 128, "inside the window: {since}");
    assert!(when - at < 2 * MIN, "listed at once: {}", when - at);
}

#[test]
fn a_lost_catch_up_page_resumes_inside_the_window() {
    for lose in [0usize, 1] {
        let (mut h, mut d) = synced(5);
        d.epoch = E2;
        d.time = 40;
        d.store.clear();
        d.fill(1000, 1200);
        let out = h.input(SyncInput::SequenceGap {
            stream: ([1, 2, 3, 4], 0x5151),
        });
        h.heard_all(&d.answer(&out));
        let mut out = h.heard(&d.announce(0));
        let mut sinces = Vec::new();
        let mut got = Vec::new();
        let mut page = 0;
        for _ in 0..200 {
            if let Some((_, req, _)) = d.request_in(&out)
                && let Op::List { since, .. } = req.op
            {
                sinces.push(since);
                page += 1;
                if page == lose + 1 {
                    // This page is lost: wait out REQ_WAIT and the backoff.
                    let (o, _) = h.next_request(&d);
                    out = o;
                    continue;
                }
            }
            let replies = d.answer(&out);
            if replies.is_empty() {
                if h.ms.state() == SyncState::Idle {
                    break;
                }
                let t = h.ms.next_deadline().unwrap();
                out = h.run_until(t);
            } else {
                out = h.heard_all(&replies);
            }
            got.extend(delivered(&out));
        }
        assert_eq!(
            sinces[lose],
            sinces[lose + 1],
            "lose {lose}: resumed where it left off"
        );
        assert!(sinces.iter().all(|s| *s >= 128), "lose {lose}: {sinces:?}");
        assert_eq!(got.len(), 64, "lose {lose}: only the newest 64");
        assert!(
            d.store[136..200]
                .iter()
                .all(|p| got.contains(&prefix_of(p))),
            "lose {lose}"
        );
        assert_eq!(h.ms.cursor(), 200);
    }
}

/// Synced in E1, then the depot is wiped into E2 with `n` packets and the
/// member learns E2 from a code 1 status. Returns when it was confirmed.
fn code_1_change(n: u32) -> (H, Depot, Millis) {
    let (mut h, mut d) = synced(5);
    d.epoch = E2;
    d.time = 40;
    d.store.clear();
    d.fill(1000, 1000 + n);
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let out = h.heard_all(&d.answer(&out));
    assert_eq!(confirmed(&out), vec![E2]);
    assert_eq!(d.requests_in(&out), 0);
    let at = h.now;
    (h, d, at)
}

#[test]
fn deaf_to_announcements_it_does_not_stall_after_an_epoch_change() {
    let (mut h, d, at) = code_1_change(200);
    let mut requests = 0;
    let mut first = None;
    while h.now < at + 12 * 3_600_000 {
        let Some(t) = h.ms.next_deadline() else {
            break;
        };
        let out = h.run_until(t);
        let n = d.requests_in(&out);
        if n > 0 && first.is_none() {
            first = Some(h.now);
        }
        requests += n;
        // Nobody answers.
    }
    assert!(requests > 0, "stalled");
    assert_eq!(
        first,
        Some(at + 30 * MIN),
        "waits 30 minutes for an announcement"
    );
}

#[test]
fn after_30_minutes_without_an_announcement_it_scans_and_keeps_the_newest_64() {
    for lose in [None, Some(2usize)] {
        let (mut h, d, at) = code_1_change(200);
        let mut out = h.run_until(at + 30 * MIN);
        let (_, req, _) = d.request_in(&out).expect("scan starts");
        assert!(matches!(req.op, Op::List { since: 0, .. }));
        let mut got = Vec::new();
        let mut page = 0;
        for _ in 0..300 {
            if let Some((_, req, _)) = d.request_in(&out)
                && let Op::List { .. } = req.op
            {
                page += 1;
                if Some(page) == lose {
                    let (o, _) = h.next_request(&d);
                    out = o;
                    continue;
                }
            }
            let replies = d.answer(&out);
            if replies.is_empty() {
                if h.ms.state() == SyncState::Idle {
                    break;
                }
                let t = h.ms.next_deadline().unwrap();
                out = h.run_until(t);
            } else {
                out = h.heard_all(&replies);
            }
            got.extend(delivered(&out));
        }
        assert_eq!(got.len(), 64, "lose {lose:?}: only the newest 64");
        assert!(
            d.store[136..200]
                .iter()
                .all(|p| got.contains(&prefix_of(p))),
            "lose {lose:?}"
        );
        assert_eq!(h.ms.cursor(), 200);
        assert_eq!(h.ms.state(), SyncState::Idle);
    }
}

#[test]
fn an_announcement_inside_the_30_minutes_ends_the_wait() {
    let (mut h, mut d, at) = code_1_change(200);
    h.now = at + 10 * MIN;
    let out = h.heard(&d.announce(0));
    let (_, req, _) = d.request_in(&out).unwrap();
    assert!(matches!(req.op, Op::List { since: 128, .. }));
}

// ---- observations for the dashboard ----

const WALL0: u32 = 1_800_000_000;

/// An announce in `epoch` over `via` with the given counter and oldest age.
fn announce_with(
    d: &Depot,
    epoch: StoreEpoch,
    counter: u32,
    oldest_age: u16,
    via: &Path,
) -> RawPacket {
    let ann = Announce {
        depot_time: d.time,
        oldest_age,
        held: d.store.len() as u16,
        newest_index: d.newest(),
        fingerprint: 0,
        via: via.clone(),
        prefixes: heapless::Vec::new(),
    };
    d.sealed(
        LinkKind::Announce,
        epoch,
        counter.to_le_bytes(),
        &ann.encode_body(),
    )
}

#[test]
fn an_accepted_announce_sets_the_observation_and_a_later_one_updates_it() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    // The first announce is from an epoch not yet confirmed: nothing recorded.
    h.ms.set_wall(Some(WALL0));
    let out = h.heard(&d.announce(0));
    assert_eq!(h.ms.observed().view(false).epoch, None);
    let _ = converse(&mut h, &d, out);
    assert_eq!(h.ms.state(), SyncState::Idle);

    h.now += 90_000;
    h.ms.set_wall(Some(WALL0 + 90));
    let first = d.counter + 1;
    let _ = h.heard(&announce_with(&d, E1, first, 0, &empty_path()));
    let o = h.ms.observed().view(false);
    assert_eq!(o.last_announce_mono_ms, Some(h.now));
    assert_eq!(o.last_announce_unix, Some(WALL0 + 90));
    assert_eq!(o.epoch, Some(E1));
    assert_eq!(o.oldest_held_s, Some(0));
    assert!(o.heard_zero_hop);

    // A later one over two hops, with no clock then.
    h.now += 60_000;
    h.ms.set_wall(None);
    let _ = h.heard(&announce_with(&d, E1, first + 1, 3, &two_hop(7)));
    let o = h.ms.observed().view(true);
    assert_eq!(o.last_announce_mono_ms, Some(h.now));
    assert_eq!(o.last_announce_unix, None);
    assert_eq!(o.oldest_held_s, Some(1800));
    assert!(!o.heard_zero_hop);
    assert!(o.path_known, "the confirming list came back along a path");
}

#[test]
fn a_replayed_or_unconfirmed_epoch_announce_changes_nothing() {
    let (mut h, d) = synced(3);
    h.now += 60_000;
    h.ms.set_wall(Some(WALL0));
    let c = d.counter + 1;
    let _ = h.heard(&announce_with(&d, E1, c, 1, &empty_path()));
    let seen = h.ms.observed().view(false);
    assert_eq!(seen.last_announce_mono_ms, Some(h.now));

    h.now += 60_000;
    h.ms.set_wall(Some(WALL0 + 60));
    // The same announce again, and an older counter.
    let _ = h.heard(&announce_with(&d, E1, c, 5, &two_hop(7)));
    let _ = h.heard(&announce_with(&d, E1, c - 1, 5, &two_hop(7)));
    assert_eq!(h.ms.observed().view(false), seen, "replay");
    // An epoch this member never confirmed.
    let _ = h.heard(&announce_with(&d, E2, c + 10, 5, &two_hop(7)));
    assert_eq!(h.ms.observed().view(false), seen, "unconfirmed epoch");
}

#[test]
fn a_forged_announce_changes_nothing() {
    let mut h = H::new();
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    let mut r = d.announce(0);
    let n = r.payload.len();
    r.payload[n - 1] ^= 0xff;
    let _ = h.heard(&r);
    let mut other = Depot::new(E1);
    other.id = D2;
    let _ = h.heard(&other.announce(0));
    assert_eq!(h.ms.observed().view(false).last_announce_mono_ms, None);
    assert_eq!(h.ms.observed().view(false).epoch, None);
}

#[test]
fn a_reply_to_our_request_sets_last_reply() {
    let (mut h, mut d) = synced(5);
    let before = h.ms.observed().view(false).last_reply_mono_ms;
    assert!(before.is_some(), "the confirming list was a reply");
    h.now += 30_000;
    h.ms.set_wall(Some(WALL0 + 30));
    let out = h.input(SyncInput::SequenceGap {
        stream: ([1, 2, 3, 4], 0x5151),
    });
    let (_, req, _) = d.request_in(&out).unwrap();
    // A reply with the wrong tag is not ours.
    let _ = h.heard(&d.status(
        [req.tag[0] ^ 1, req.tag[1], req.tag[2], req.tag[3]],
        StatusCode::Done,
        0,
        0,
    ));
    assert_eq!(h.ms.observed().view(false).last_reply_mono_ms, before);
    d.time += 30;
    let _ = h.heard(&d.status(req.tag, StatusCode::Done, 0, 0));
    let o = h.ms.observed().view(false);
    assert_eq!(o.last_reply_mono_ms, Some(h.now));
    assert_eq!(o.last_reply_unix, Some(WALL0 + 30));
}

// ---- sharing the channel (meshkeep-spec#202, #203) ----

#[test]
fn a_list_prompted_by_an_announcement_waits_fetch_backoff() {
    // The spec timers, not the harness's prompt ones.
    let mut h = H::with(MemberSync::new(keys(), D, SyncTimers::default()));
    let mut d = Depot::new(E1);
    d.fill(0, 3);
    // The confirming list of a new epoch.
    let at = h.now;
    let out = h.heard(&d.announce(0));
    assert_eq!(d.requests_in(&out), 0);
    assert_eq!(d.requests_in(&h.run_until(at + 2 * S - 1)), 0);
    let (out, when) = h.next_request(&d);
    assert!(when <= at + 10 * S);
    converse(&mut h, &d, out);
    assert_eq!(h.ms.state(), SyncState::Idle);
    // The list after an announcement above the cursor.
    d.fill(3, 4);
    let at = h.now;
    let out = h.heard(&d.announce(0));
    assert_eq!(d.requests_in(&out), 0);
    assert_eq!(h.ms.state(), SyncState::Listing);
    assert_eq!(d.requests_in(&h.run_until(at + 2 * S - 1)), 0);
    let (out, when) = h.next_request(&d);
    assert!(when <= at + 10 * S);
    assert!(matches!(d.request_in(&out).unwrap().1.op, Op::List { .. }));
}

#[test]
fn a_status_with_replays_to_follow_keeps_the_request_in_flight() {
    let (mut h, mut d, _) = two_lacking();
    let (out, _) = h.next_request(&d);
    assert!(h.ms.reply_due());
    // One of the two was evicted: the depot's status goes first, and the
    // replay of the other follows it.
    d.store.truncate(11);
    let mut replies = d.answer(&out);
    let status = replies.pop().unwrap();
    assert_eq!(replies.len(), 1);
    let out = h.heard(&status);
    assert_eq!(d.requests_in(&out), 0);
    assert_eq!(h.ms.lacking().count(), 1, "the one not held is dropped");
    assert!(h.ms.reply_due(), "the replay is still to come");
    assert_eq!(h.ms.state(), SyncState::Fetching);
    // REQ_WAIT runs from the status, the last of the reply heard.
    let at = h.now;
    assert_eq!(h.ms.next_deadline(), Some(at + 30 * S));
    h.now += 5 * S;
    let out = h.heard_all(&replies);
    assert_eq!(delivered(&out).len(), 1);
    assert!(!h.ms.reply_due());
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn replays_lost_from_a_reply_are_asked_for_again_together_and_never_given_up() {
    let (mut h, mut d) = synced(10);
    d.fill(10, 14);
    let out = h.heard(&d.announce(0));
    h.heard_all(&d.answer(&out));
    assert_eq!(h.ms.lacking().count(), 4);
    // Round after round, only the first replay of each reply arrives.
    for left in (1..=4usize).rev() {
        let (out, _) = h.next_request(&d);
        let (_, req, _) = d.request_in(&out).unwrap();
        let Op::Get { prefixes } = &req.op else {
            panic!("a get");
        };
        assert_eq!(prefixes.len(), left, "one get asks for all that lack");
        let replies = d.answer(&out);
        let out = h.heard(&replies[0]);
        assert_eq!(delivered(&out).len(), 1);
        assert_eq!(h.ms.reply_due(), left > 1);
    }
    assert_eq!(h.ms.lacking().count(), 0);
    assert_eq!(h.ms.state(), SyncState::Idle);
}

/// The request in `out` as a get: its tag and prefixes.
fn get_in(d: &Depot, out: &[SyncOutput]) -> ([u8; 4], Vec<Prefix>) {
    let (_, req, _) = d.request_in(out).expect("a request");
    let Op::Get { prefixes } = &req.op else {
        panic!("a get");
    };
    (req.tag, prefixes.to_vec())
}

#[test]
fn a_replay_that_does_not_fit_is_asked_for_alone_and_given_up_after_3_gets() {
    let (mut h, d, _) = two_lacking();
    let (out, _) = h.next_request(&d);
    let (tag, asked) = get_in(&d, &out);
    assert_eq!(asked.len(), 2);
    // The depot holds both, but the second replay does not fit the path: it
    // sends a status marking both held, and the first replay.
    let replies = d.answer(&out);
    h.heard(&d.status(tag, StatusCode::Done, 2, 0b11));
    let out = h.heard(&replies[0]);
    assert_eq!(delivered(&out).len(), 1);
    assert!(h.ms.reply_due(), "the other replay is waited for");
    // Three gets for it alone, each answered by a status and no replay.
    for _ in 0..3 {
        let (out, _) = h.next_request(&d);
        let (tag, asked) = get_in(&d, &out);
        assert_eq!(asked.len(), 1);
        assert_eq!(h.ms.lacking().count(), 1);
        h.heard(&d.status(tag, StatusCode::Done, 1, 0b1));
    }
    h.advance(60 * S);
    assert_eq!(h.ms.lacking().count(), 0, "given up");
    assert_eq!(h.ms.state(), SyncState::Idle);
}

#[test]
fn a_replay_lost_on_air_never_counts_towards_giving_up() {
    let (mut h, mut d) = synced(10);
    d.fill(10, 13);
    let out = h.heard(&d.announce(0));
    h.heard_all(&d.answer(&out));
    assert_eq!(h.ms.lacking().count(), 3);
    // One of the three is evicted, so the first get is answered with a
    // status (one not held) and two replays, and every replay is lost, then
    // and after.
    let gone = prefix_of(&d.store[12]);
    d.store.truncate(12);
    for round in 0..8 {
        let (out, _) = h.next_request(&d);
        let (tag, asked) = get_in(&d, &out);
        if round == 0 {
            let bitmap = asked
                .iter()
                .enumerate()
                .fold(0u16, |b, (i, p)| if *p == gone { b } else { b | 1 << i });
            h.heard(&d.status(tag, StatusCode::Done, 3, bitmap));
        }
        if round > 0 {
            assert_eq!(asked.len(), 2, "round {round}: both asked together");
        }
        assert_eq!(h.ms.lacking().count(), 2, "round {round}: neither given up");
    }
}

#[test]
fn a_held_time_over_2_hours_old_is_tried_once_then_0_until_learned_afresh() {
    let mut t = DepotTime::default();
    t.learn(0, 7000, true);
    assert_eq!(t.stamp(2 * 3_600_000), 7000);
    let late = 3 * 3_600_000;
    assert_eq!(t.peek(late), 7000);
    assert_eq!(t.stamp(late), 7000);
    assert_eq!(t.stamp(late + 1), 0);
    assert_eq!(t.peek(late + 2), 0);
    t.learn(late + 3, 7001, true);
    assert_eq!(t.stamp(late + 4), 7001);
}

#[test]
fn a_recorded_announcement_does_not_rearm_the_tried_held_stamp() {
    let mut t = DepotTime::default();
    t.learn(0, 7000, true);
    let late = 3 * 3_600_000;
    assert_eq!(t.stamp(late), 7000);
    assert_eq!(t.stamp(late + 1), 0);
    // A recorded same-epoch announcement with a lower time is not a reply
    // to our own tag: it cannot re-arm the try, however often replayed.
    t.learn(late + 2, 4000, false);
    assert_eq!(t.peek(late + 3), 0);
    assert_eq!(t.stamp(late + 4), 0);
    t.learn(late + 5, 4000, false);
    assert_eq!(t.stamp(late + 6), 0);
    // A status answering our own tag re-arms the one try.
    t.learn(late + 7, 4000, true);
    assert_eq!(t.peek(late + 8), 7000);
    assert_eq!(t.stamp(late + 9), 7000);
    assert_eq!(t.stamp(late + 10), 0);
}

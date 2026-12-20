//! Scenario tests on a fake clock. Every test runs through a harness that
//! checks, on drop, that no piece was flooded twice (across restarts too) and
//! that every attempt value sent is 0 to 15.

extern crate std;

use super::*;
use alloc::collections::BTreeMap;
use alloc::vec;

use crate::channel;
use crate::keys::ChannelSecret;
use crate::link::LinkHeader;
use crate::types::Prefix;

const D1: DepotId = DepotId([0xd1, 1, 1, 1]);
const D2: DepotId = DepotId([0xd2, 2, 2, 2]);
const E1: StoreEpoch = StoreEpoch(0x1111);
const E2: StoreEpoch = StoreEpoch(0x2222);
const PREFIX: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
const WALL0: u32 = 1_800_000_000;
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

/// Test harness: one outbox, its path book, a fixed-seed RNG and a clock.
struct H {
    ob: Outbox,
    paths: PathBook,
    rng: Xorshift,
    now: Millis,
    timers: OutboxTimers,
    /// Flood transmits per packet hash.
    floods: BTreeMap<[u8; 8], u32>,
    /// Flood hashes per message slot (epoch, sequence), and pieces expected.
    slots: BTreeMap<(u16, u32), (usize, usize)>,
    /// What the host keeps durably: the stream last persisted and the
    /// epochs member sync confirmed.
    stream: SenderStream,
    epochs: Vec<(DepotId, StoreEpoch)>,
    depots: Vec<DepotId>,
    /// Messages already forgiven their one flood after a restart.
    reflooded: std::collections::BTreeSet<(u16, u32)>,
}

impl H {
    fn new(depots: &[DepotId]) -> Self {
        Self::with_timers(depots, OutboxTimers::default())
    }

    fn with_timers(depots: &[DepotId], timers: OutboxTimers) -> Self {
        let mut rng = Xorshift(0x5eed_0001_d00d_beef);
        let stream = SenderStream::new(&mut rng, &[]);
        Self {
            ob: Outbox::new(keys(), PREFIX, stream, InviteTerms::open(depots), timers),
            paths: PathBook::new(),
            rng,
            now: 1_000,
            timers,
            floods: BTreeMap::new(),
            slots: BTreeMap::new(),
            stream,
            epochs: Vec::new(),
            depots: depots.to_vec(),
            reflooded: std::collections::BTreeSet::new(),
        }
    }

    fn wall(&self) -> u32 {
        WALL0 + (self.now / 1000) as u32
    }

    fn input(&mut self, input: OutboxInput) -> Vec<OutboxOutput> {
        let wall = self.wall();
        let out = self
            .ob
            .handle(self.now, wall, input, &mut self.paths, &mut self.rng);
        self.observe(&out);
        out
    }

    fn observe(&mut self, out: &[OutboxOutput]) {
        let k = keys();
        let mut stream_saved = false;
        for o in out {
            if let OutboxOutput::PersistStream { stream } = o {
                self.stream = *stream;
                stream_saved = true;
            }
            let OutboxOutput::Transmit { raw, .. } = o else {
                continue;
            };
            let pkt = RawPacket::decode(raw).unwrap();
            if pkt.payload_type != PT_GRP_DATA {
                continue;
            }
            let rec = channel::open(&k, &pkt.payload).unwrap();
            assert!(rec[1] <= 15, "attempt value over 15");
            let hdr = RecordHeader::parse(&rec).unwrap();
            if hdr.sender_epoch == self.stream.epoch {
                assert!(
                    hdr.sequence < self.stream.next_sequence || stream_saved,
                    "sequence sent before the stream was persisted"
                );
            }
            if matches!(pkt.route, Route::Flood | Route::ScopedFlood { .. }) {
                assert_eq!(rec[1], 0, "a flood carries attempt 0");
                let h = content_hash(&pkt.payload).0;
                *self.floods.entry(h).or_default() += 1;
                let hdr = RecordHeader::parse(&rec).unwrap();
                let pieces = match record::open(&k, &rec).unwrap() {
                    record::Opened::Known {
                        content: Content::Coded { f, .. },
                        ..
                    } => usize::from(f).div_ceil(90) + 1,
                    _ => 1,
                };
                let e = self
                    .slots
                    .entry((hdr.sender_epoch, hdr.sequence))
                    .or_insert((0, pieces));
                e.0 += 1;
            }
        }
    }

    fn tick(&mut self) -> Vec<OutboxOutput> {
        self.input(OutboxInput::Tick)
    }

    /// Runs every deadline up to `t`, then ticks at `t`.
    fn run_until(&mut self, t: Millis) -> Vec<OutboxOutput> {
        let mut all = Vec::new();
        let mut guard = 0;
        while let Some(d) = self.ob.next_deadline() {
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

    fn advance(&mut self, ms: Millis) -> Vec<OutboxOutput> {
        let t = self.now + ms;
        self.run_until(t)
    }

    fn send(&mut self, text: &str) -> (MessageId, Vec<OutboxOutput>) {
        let out = self.input(OutboxInput::Send { text });
        let id = out
            .iter()
            .find_map(|o| match o {
                OutboxOutput::State {
                    message,
                    state: OutboxState::Queued,
                } => Some(*message),
                _ => None,
            })
            .expect("queued");
        (id, out)
    }

    fn heard(&mut self, raw: &RawPacket) -> Vec<OutboxOutput> {
        self.input(OutboxInput::RawHeard { raw })
    }

    fn confirm(&mut self, depot: DepotId, epoch: StoreEpoch) -> Vec<OutboxOutput> {
        self.epochs.push((depot, epoch));
        self.input(OutboxInput::EpochConfirmed { depot, epoch })
    }

    fn invite(&mut self, depots: &[DepotId], from: u32, until: u32) -> Vec<OutboxOutput> {
        self.depots = depots.to_vec();
        self.input(OutboxInput::InviteChanged {
            terms: InviteTerms {
                depots,
                valid_from: from,
                valid_until: until,
                region: None,
            },
        })
    }

    /// Simulates power loss: a new outbox from what the host kept.
    fn restart(&mut self, records: &[Vec<u8>]) -> Vec<OutboxOutput> {
        let depots = self.depots.clone();
        let epochs = self.epochs.clone();
        self.restart_with(records, InviteTerms::open(&depots), &epochs)
    }

    fn restart_with(
        &mut self,
        records: &[Vec<u8>],
        terms: InviteTerms,
        epochs: &[(DepotId, StoreEpoch)],
    ) -> Vec<OutboxOutput> {
        self.ob = Outbox::new(keys(), PREFIX, self.stream, terms, self.timers);
        for r in records {
            self.ob.restore(r).unwrap();
        }
        // A restored flood never confirmed goes once more: it counts as the
        // same one flood, once per message in the whole test.
        for m in &self.ob.messages {
            if !m.reflood || !self.reflooded.insert((m.id.sender_epoch, m.id.sequence)) {
                continue;
            }
            for p in &m.pieces {
                if let Some(h0) = p.hashes.first()
                    && let Some(n) = self.floods.get_mut(&h0.0)
                {
                    *n = n.saturating_sub(1);
                }
            }
            if let Some(e) = self.slots.get_mut(&(m.id.sender_epoch, m.id.sequence)) {
                e.0 = e.0.saturating_sub(m.pieces.len());
            }
        }
        self.paths = PathBook::new();
        self.now += 5 * S;
        let wall = self.wall();
        let out = self
            .ob
            .start(self.now, wall, epochs, &mut self.paths, &mut self.rng);
        self.observe(&out);
        out
    }
}

impl H {
    /// Counts a restored message's first flood again when the test ends
    /// without a second flood, because its confirmation arrived or it is
    /// still owed.
    fn first_flood_only(&mut self, raw: &RawPacket) {
        let hash = content_hash(&raw.payload).0;
        if let Some(n) = self.floods.get_mut(&hash) {
            *n += 1;
        }
        let rec = channel::open(&keys(), &raw.payload).unwrap();
        let hdr = RecordHeader::parse(&rec).unwrap();
        if let Some(e) = self.slots.get_mut(&(hdr.sender_epoch, hdr.sequence)) {
            e.0 += 1;
        }
    }
}

impl Drop for H {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        for (h, n) in &self.floods {
            assert_eq!(*n, 1, "piece {h:02x?} flooded {n} times");
        }
        for (slot, (got, want)) in &self.slots {
            assert_eq!(got, want, "message {slot:?} flooded {got} of {want} pieces");
        }
    }
}

/// A depot as the outbox sees it.
struct Depot {
    id: DepotId,
    epoch: StoreEpoch,
    counter: u32,
    /// Depot time it reports, in seconds.
    time: u32,
    held: Vec<PacketHash>,
    oldest_age: u16,
}

impl Depot {
    fn new(id: DepotId, epoch: StoreEpoch) -> Self {
        Self {
            id,
            epoch,
            counter: 0,
            time: 0,
            held: Vec::new(),
            oldest_age: 0,
        }
    }

    /// Stores every channel packet in `out`, as if it heard each one.
    fn store(&mut self, out: &[OutboxOutput]) {
        for p in grp(out) {
            let h = content_hash(&p.payload);
            if !self.held.contains(&h) {
                self.held.push(h);
            }
        }
    }

    fn announce_via(&mut self, via: &Path, remaining: &Path, prefixes: &[Prefix]) -> RawPacket {
        self.counter += 1;
        self.announce_raw(self.epoch, self.counter, via, remaining, prefixes)
    }

    fn announce_raw(
        &self,
        epoch: StoreEpoch,
        counter: u32,
        via: &Path,
        remaining: &Path,
        prefixes: &[Prefix],
    ) -> RawPacket {
        let ann = Announce {
            depot_time: self.time,
            oldest_age: self.oldest_age,
            held: self.held.len() as u16,
            newest_index: self.held.len() as u32,
            fingerprint: 0,
            via: via.clone(),
            prefixes: prefixes.iter().copied().collect(),
        };
        let hdr = LinkHeader {
            kind: LinkKind::Announce,
            depot: self.id,
            epoch,
            n: counter.to_le_bytes(),
        };
        let payload = link::seal(
            &keys().link(self.id),
            &hdr,
            0,
            &ann.encode_body(),
            true,
            via.bytes().len(),
        )
        .unwrap();
        RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: remaining.clone(),
            payload: payload.iter().copied().collect(),
        }
    }

    /// A zero-hop announcement listing every prefix held.
    fn announce(&mut self) -> RawPacket {
        let p: Vec<Prefix> = self.held.iter().map(|h| h.prefix()).collect();
        self.announce_via(&empty_path(), &empty_path(), &p)
    }

    /// The check to this depot in `out`, if any.
    fn check_in(&self, out: &[OutboxOutput]) -> Option<(Request, StoreEpoch, Path)> {
        for o in out {
            let OutboxOutput::Transmit { raw, .. } = o else {
                continue;
            };
            let p = RawPacket::decode(raw).unwrap();
            if p.payload_type != PT_RAW_CUSTOM {
                continue;
            }
            let h = link::peek(&p.payload).unwrap();
            if h.depot != self.id {
                continue;
            }
            let (lh, req) = Request::open(&keys().link(self.id), &p.payload).unwrap();
            return Some((req, lh.epoch, p.path));
        }
        None
    }

    /// Answers the check in `out` with `code`, from what it holds.
    fn answer(&self, out: &[OutboxOutput], code: StatusCode) -> Option<RawPacket> {
        let (req, _, _) = self.check_in(out)?;
        let Op::Check { hashes } = &req.op else {
            panic!("not a check");
        };
        let mut bitmap = 0u16;
        for (i, h) in hashes.iter().enumerate() {
            if self.held.contains(h) {
                bitmap |= 1 << i;
            }
        }
        Some(self.status(req.tag, code, hashes.len() as u8, bitmap))
    }

    fn status(&self, tag: [u8; 4], code: StatusCode, n: u8, bitmap: u16) -> RawPacket {
        let st = Status {
            depot_time: self.time,
            code,
            n,
            bitmap,
        };
        let hdr = LinkHeader {
            kind: LinkKind::Status,
            depot: self.id,
            epoch: self.epoch,
            n: tag,
        };
        let payload =
            link::seal(&keys().link(self.id), &hdr, 0, &st.encode_body(), true, 0).unwrap();
        RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: empty_path(),
            payload: payload.iter().copied().collect(),
        }
    }
}

/// Steps deadlines until the next check to `d` goes out.
fn next_check(h: &mut H, d: &Depot) -> Vec<OutboxOutput> {
    for _ in 0..1000 {
        let t = h.ob.next_deadline().expect("a deadline");
        let out = h.run_until(t);
        if d.check_in(&out).is_some() {
            return out;
        }
    }
    panic!("no check");
}

fn grp(out: &[OutboxOutput]) -> Vec<RawPacket> {
    out.iter()
        .filter_map(|o| match o {
            OutboxOutput::Transmit { raw, .. } => Some(RawPacket::decode(raw).unwrap()),
            _ => None,
        })
        .filter(|p| p.payload_type == PT_GRP_DATA)
        .collect()
}

fn floods(out: &[OutboxOutput]) -> Vec<RawPacket> {
    grp(out)
        .into_iter()
        .filter(|p| p.route == Route::Flood)
        .collect()
}

fn resends(out: &[OutboxOutput]) -> Vec<RawPacket> {
    grp(out)
        .into_iter()
        .filter(|p| p.route == Route::Direct)
        .collect()
}

fn attempt_of(p: &RawPacket) -> u8 {
    channel::open(&keys(), &p.payload).unwrap()[1]
}

fn handle_of(out: &[OutboxOutput], p: &RawPacket) -> u32 {
    out.iter()
        .find_map(|o| match o {
            OutboxOutput::Transmit { handle, raw } if RawPacket::decode(raw).unwrap() == *p => {
                Some(*handle)
            }
            _ => None,
        })
        .unwrap()
}

fn states(out: &[OutboxOutput]) -> Vec<OutboxState> {
    out.iter()
        .filter_map(|o| match o {
            OutboxOutput::State { state, .. } => Some(*state),
            _ => None,
        })
        .collect()
}

fn persists(out: &[OutboxOutput]) -> Vec<Vec<u8>> {
    out.iter()
        .filter_map(|o| match o {
            OutboxOutput::Persist { value, .. } => Some(value.clone()),
            _ => None,
        })
        .collect()
}

fn not_storing(out: &[OutboxOutput]) -> Vec<DepotId> {
    out.iter()
        .filter_map(|o| match o {
            OutboxOutput::DepotNotStoring { depot } => Some(*depot),
            _ => None,
        })
        .collect()
}

/// The flood as a repeater passes it on.
fn echo(p: &RawPacket) -> RawPacket {
    RawPacket {
        route: Route::Flood,
        payload_type: p.payload_type,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload: p.payload.clone(),
    }
}

/// A packet sent along a path as its first hop passes it on.
fn pass_on(p: &RawPacket) -> RawPacket {
    let b = p.path.bytes();
    RawPacket {
        route: Route::Direct,
        payload_type: p.payload_type,
        path: Path::from_wire(p.path.path_len_byte() - 1, &b[2..]).unwrap(),
        payload: p.payload.clone(),
    }
}

/// D1 confirmed in E1 with a two-hop path; one message sent and echoed.
fn checking_setup() -> (H, Depot, MessageId, Vec<OutboxOutput>) {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let a = d.announce_via(&two_hop(0x70), &empty_path(), &[]);
    h.heard(&a);
    let (id, out) = h.send("hello");
    let f = floods(&out);
    h.heard(&echo(&f[0]));
    let out = h.advance(h.timers.check0);
    assert_eq!(states(&out), vec![OutboxState::Checking]);
    assert!(d.check_in(&out).is_some());
    (h, d, id, out)
}

// ---- Queued and Sent ----

#[test]
fn send_persists_before_flooding_once() {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    assert!(
        matches!(out[0], OutboxOutput::State { state: OutboxState::Queued, message } if message == id)
    );
    assert!(matches!(out[1], OutboxOutput::PersistStream { stream } if stream.next_sequence == 1));
    assert!(matches!(out[2], OutboxOutput::Persist { .. }));
    let OutboxOutput::Transmit { raw, .. } = &out[3] else {
        panic!("flood expected")
    };
    assert_eq!(&raw[..2], &[0x19, 0x40]);
    assert_eq!(out.len(), 4);
    assert_eq!(id.sender_prefix, PREFIX);
    assert_eq!(id.sequence, 0);
    // Nothing floods again however long it runs.
    let later = h.advance(24 * 60 * MIN);
    assert!(floods(&later).is_empty());
}

#[test]
fn own_flood_echo_moves_to_sent() {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    let f = floods(&out);
    // Heard with no hops is not a repeat.
    let mut zero = echo(&f[0]);
    zero.path = Path::empty(2);
    assert!(states(&h.heard(&zero)).is_empty());
    assert_eq!(states(&h.heard(&echo(&f[0]))), vec![OutboxState::Sent]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Sent));
    // CHECK0 runs from the echo: no path, so Waiting at echo + CHECK0.
    let t = h.now;
    assert!(states(&h.run_until(t + h.timers.check0 - 1)).is_empty());
    assert_eq!(
        states(&h.run_until(t + h.timers.check0)),
        vec![OutboxState::Waiting]
    );
}

#[test]
fn an_echo_with_other_mac_bytes_moves_to_sent() {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    let mut e = echo(&floods(&out)[0]);
    e.payload[1] ^= 0x5a;
    assert_eq!(states(&h.heard(&e)), vec![OutboxState::Sent]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Sent));
}

/// The attack of meshkeep-core PR 25 against the real depot machine: a
/// forged copy of the flood reaches the depot first, then the genuine one,
/// then junk. The depot's announcement marks the message Stored, and that
/// mark is true: the depot holds the content under the hash the sender
/// computed.
#[test]
fn a_forged_copy_first_still_gives_a_true_stored() {
    use crate::depot::store::{MemStore, Store};
    use crate::depot::{Depot as Machine, DepotOutput};
    use crate::keys::DepotChannelKeys;

    let mut h = H::new(&[D1]);
    let mut rng = Xorshift(0xfeed_0032);
    let mut d = Machine::with_slot(
        DepotChannelKeys::for_depot(&keys(), D1),
        vec![],
        MemStore::new(40, 4096).unwrap(),
        0,
    );
    d.on_tick(0, &mut rng);
    d.persist_done(0, true, &mut rng);
    let epoch = d.epoch().unwrap();
    h.confirm(D1, epoch);

    let (id, out) = h.send("hello");
    let genuine = floods(&out)[0].clone();
    let mut forged = echo(&genuine);
    forged.payload[1] ^= 0x5a;
    forged.path = two_hop(0xee);
    d.on_raw(S, &forged, &mut rng);
    d.on_raw(S, &echo(&genuine), &mut rng);
    for i in 0..20u8 {
        let mut junk = echo(&genuine);
        junk.payload[1..3].copy_from_slice(&[i, 0xa5]);
        junk.path = two_hop(i);
        d.on_raw(S, &junk, &mut rng);
    }
    assert_eq!(d.store().held(0), 1);

    let mut stored = false;
    for o in d.on_tick(30 * S, &mut rng) {
        let DepotOutput::Transmit { raw, .. } = o else {
            continue;
        };
        let raw = RawPacket::decode(&raw).unwrap();
        if raw.path.hops() != 0 {
            continue;
        }
        let ann = RawPacket {
            path: empty_path(),
            ..raw
        };
        stored |= states(&h.heard(&ann)).contains(&OutboxState::Stored(1));
    }
    assert!(stored);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    let want = content_hash(&genuine.payload);
    assert!(d.store_mut().contains(0, &want).unwrap());
}

#[test]
fn transmitted_report_moves_to_sent() {
    let mut h = H::new(&[D1]);
    let (_, out) = h.send("hello");
    let f = floods(&out);
    let handle = handle_of(&out, &f[0]);
    assert_eq!(
        states(&h.input(OutboxInput::Transmitted { handle })),
        vec![OutboxState::Sent]
    );
}

#[test]
fn no_echo_after_check0_moves_on_but_shows_queued() {
    let mut h = H::new(&[D1]);
    let (id, _) = h.send("hello");
    assert!(states(&h.advance(h.timers.check0 - 1)).is_empty());
    // The timer moves the machine on; no state change is shown.
    assert!(states(&h.advance(1)).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
}

#[test]
fn no_echo_no_depot_timer_fired_checking_shows_queued() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, _) = h.send("hello");
    let out = h.advance(h.timers.check0);
    assert!(d.check_in(&out).is_some(), "the internal check still runs");
    assert!(states(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    // A depot answer that it does not hold the piece confirms nothing.
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert!(!states(&out).contains(&OutboxState::Checking));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
}

#[test]
fn echo_after_timer_fired_shows_checking() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, out) = h.send("hello");
    let f = floods(&out);
    h.advance(h.timers.check0);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    let out = h.heard(&echo(&f[0]));
    assert_eq!(states(&out), vec![OutboxState::Checking]);
    assert!(!persists(&out).is_empty(), "confirmation persisted");
}

#[test]
fn echo_after_timer_fired_without_path_shows_waiting() {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    let f = floods(&out);
    h.advance(h.timers.check0);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    assert_eq!(states(&h.heard(&echo(&f[0]))), vec![OutboxState::Waiting]);
}

#[cfg(feature = "raptorq")]
#[test]
fn check_answer_holding_a_piece_is_a_depot_listing() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let text: String = core::iter::repeat_n('x', 200).collect();
    let (id, out) = h.send(&text);
    let f = floods(&out);
    // Every piece but the last heard repeated.
    for p in &f[..f.len() - 1] {
        h.heard(&echo(p));
    }
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    let out = h.advance(h.timers.check0);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    // The depot answers that it holds the last piece only: that confirms
    // the last piece went out, so the message shows Checking.
    d.held.push(content_hash(&f[f.len() - 1].payload));
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(states(&out)[0], OutboxState::Checking);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
}

#[test]
fn announcement_listing_prefix_is_stored_1() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    // An announcement of an epoch that is not the confirmed one: ignored.
    let unconfirmed = d.announce_raw(E2, 99, &empty_path(), &empty_path(), &[d.held[0].prefix()]);
    h.confirm(D1, E1);
    assert!(states(&h.heard(&unconfirmed)).is_empty());
    let a = d.announce();
    let out = h.heard(&a);
    assert_eq!(
        states(&out),
        vec![OutboxState::Sent, OutboxState::Stored(1)]
    );
    let state_at = out
        .iter()
        .position(|o| {
            matches!(
                o,
                OutboxOutput::State {
                    state: OutboxState::Stored(1),
                    ..
                }
            )
        })
        .unwrap();
    let persist_at = out
        .iter()
        .position(|o| matches!(o, OutboxOutput::Persist { .. }))
        .unwrap();
    assert!(state_at < persist_at, "event before the record");
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    // A replay of the same counter changes nothing.
    assert!(h.heard(&a).is_empty());
}

#[test]
fn check0_with_path_checks_newest_hash() {
    let (mut h, mut d, id, out) = checking_setup();
    let (req, epoch, path) = d.check_in(&out).unwrap();
    assert_eq!(epoch, E1);
    // Learned path: the via path reversed.
    assert_eq!(path.bytes(), &[0x70, 0x02, 0x70, 0x01]);
    assert_eq!(req.reply_path, path);
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.len(), 1);
    // The depot holds the flood.
    d.held.push(hashes[0]);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    assert_eq!(states(&h.heard(&st)), vec![OutboxState::Stored(1)]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[test]
fn no_path_waits_then_held() {
    let mut h = H::new(&[D1]);
    let (id, _) = h.send("hello");
    h.advance(h.timers.check0);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    assert!(states(&h.advance(h.timers.no_depot_wait - 1)).is_empty());
    assert_eq!(states(&h.advance(1)), vec![OutboxState::Held]);
    // Held sends nothing on its own.
    assert!(h.advance(24 * 60 * MIN).is_empty());
}

#[test]
fn waiting_path_learned_checks_with_jitter() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, _) = h.send("hello");
    h.advance(h.timers.check0);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    let out = h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
    assert!(states(&out).is_empty(), "still shown Queued");
    let t = h.now;
    let out = h.run_until(t + h.timers.req_wait / 4);
    assert!(d.check_in(&out).is_some(), "check within the jitter");
}

#[test]
fn waiting_path_still_held_checks_when_epoch_confirmed() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    // Path learned from an announcement whose epoch is not yet confirmed.
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, _) = h.send("hello");
    h.advance(h.timers.check0);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    assert!(states(&h.confirm(D1, E1)).is_empty(), "still shown Queued");
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
}

#[test]
fn companion_connect_zero_hop_respects_gap() {
    let mut h = H::new(&[D1]);
    // A depot heard but not confirmed: there is a path to ask along, so the
    // outbox is not seeking and only a connect resends zero-hop.
    let mut d = Depot::new(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    h.send("hello");
    assert!(resends(&h.advance(h.timers.check0)).is_empty());
    let out = h.input(OutboxInput::CompanionConnected);
    let r = resends(&out);
    assert_eq!(r.len(), 1);
    let OutboxOutput::Transmit { raw, .. } = &out[0] else {
        panic!()
    };
    assert_eq!(&raw[..2], &[0x1a, 0x00]);
    assert_eq!(attempt_of(&r[0]), 0, "reuses the newest attempt sent");
    h.advance(5 * MIN);
    assert!(resends(&h.input(OutboxInput::CompanionConnected)).is_empty());
    h.advance(5 * MIN);
    assert_eq!(resends(&h.input(OutboxInput::CompanionConnected)).len(), 1);
}

// ---- Seeking a depot ----

/// Runs to `until`, returning each zero-hop resend with its time.
fn seek_log(h: &mut H, until: Millis) -> Vec<(Millis, RawPacket)> {
    let mut log = Vec::new();
    while let Some(t) = h.ob.next_deadline().filter(|t| *t <= until) {
        let out = h.run_until(t);
        for r in resends(&out) {
            assert_eq!(r.path.hops(), 0);
            log.push((h.now, r));
        }
    }
    h.run_until(until);
    log
}

#[test]
fn waiting_with_nowhere_to_ask_seeks_zero_hop_with_new_attempts() {
    let mut h = H::new(&[D1]);
    let (id, _) = h.send("hello");
    let t0 = h.now + h.timers.check0;
    assert!(resends(&h.advance(h.timers.check0 - 1)).is_empty());
    // The first goes as the message starts waiting, its new attempt value
    // written to the record before the packet.
    let out = h.advance(1);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    let r = resends(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(attempt_of(&r[0]), 1);
    let persist = out
        .iter()
        .position(|o| matches!(o, OutboxOutput::Persist { .. }))
        .expect("the new attempt value is persisted");
    let transmit = out
        .iter()
        .position(|o| matches!(o, OutboxOutput::Transmit { .. }))
        .unwrap();
    assert!(persist < transmit);
    let OutboxOutput::Transmit { raw, .. } = &out[transmit] else {
        panic!()
    };
    assert_eq!(&raw[..2], &[0x1a, 0x00], "direct, zero-hop");
    // Then after SEEK0, doubling to ZERO_HOP_GAP, each with 0 to 25% jitter
    // and the next attempt value, until the message is Held.
    let held_at = t0 + h.timers.no_depot_wait;
    let log = seek_log(&mut h, held_at + 2 * 3600 * S);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    let mut last = t0;
    for (k, (t, r)) in log.iter().enumerate() {
        let gap = (h.timers.seek0 << k).min(h.timers.zero_hop_gap);
        assert!(
            (gap..=gap + gap / 4).contains(&(t - last)),
            "resend {k}: {} ms after the one before",
            t - last
        );
        assert!(*t < held_at, "nothing once Held");
        assert_eq!(attempt_of(r), k as u8 + 2);
        last = *t;
    }
    // 1, 3, 7, 15 and 25 minutes at the least jitter; the last falls
    // outside NO_DEPOT_WAIT at the most.
    assert!((4..=5).contains(&log.len()), "{} resends", log.len());
    assert!(h.ob.next_deadline().is_none(), "Held: no timer left");
}

#[test]
fn seeking_stops_when_a_depot_is_heard_and_its_announcement_stores() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    let (id, out) = h.send("hello");
    // The depot holds the flood, but the sender missed its announcements.
    d.store(&out);
    let out = h.advance(h.timers.check0);
    assert_eq!(attempt_of(&resends(&out)[0]), 1);
    // The new attempt is new to the depot: it stores and announces it.
    d.store(&out);
    assert_eq!(d.held.len(), 2);
    let newest = [d.held[1].prefix()];
    h.heard(&d.announce_via(&empty_path(), &empty_path(), &newest));
    assert_eq!(
        states(&h.confirm(D1, E1)).last(),
        Some(&OutboxState::Stored(1))
    );
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    let until = h.now + 3600 * S;
    assert!(seek_log(&mut h, until).is_empty());
}

#[test]
fn a_path_to_ask_along_means_no_seeking() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    // Heard, epoch not confirmed: member sync is asking along the path.
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, _) = h.send("hello");
    let until = h.now + h.timers.check0 + h.timers.no_depot_wait;
    assert!(seek_log(&mut h, until).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

#[test]
fn seeking_resends_one_message_at_a_time_the_oldest() {
    let mut h = H::new(&[D1]);
    let (first, _) = h.send("one");
    h.advance(S);
    h.send("two");
    h.advance(S);
    h.send("three");
    let until = h.now + h.timers.check0 + h.timers.no_depot_wait;
    let mut times = Vec::new();
    for (t, r) in seek_log(&mut h, until) {
        let rec = channel::open(&keys(), &r.payload).unwrap();
        let hdr = RecordHeader::parse(&rec).unwrap();
        assert_eq!(hdr.sequence, first.sequence, "the oldest waiting message");
        times.push(t);
    }
    assert!(times.len() >= 4);
    assert!(
        times.windows(2).all(|w| w[1] - w[0] >= h.timers.seek0),
        "one packet per gap for the whole outbox"
    );
}

#[test]
fn seeking_leaves_half_the_attempt_values_for_path_resends() {
    let mut h = H::new(&[D1]);
    let (id, _) = h.send("hello");
    let mut attempts = Vec::new();
    for _ in 0..3 {
        let until = h.now + h.timers.check0 + h.timers.no_depot_wait;
        attempts.extend(seek_log(&mut h, until).iter().map(|(_, r)| attempt_of(r)));
        assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
        h.advance(h.timers.no_depot_wait);
        h.input(OutboxInput::UserRetry { message: id });
    }
    assert!(attempts.len() > 8);
    assert_eq!(attempts[..7], [1, 2, 3, 4, 5, 6, 7]);
    assert!(
        attempts[7..].iter().all(|a| *a == 7),
        "then the newest again"
    );
}

#[test]
fn a_seeking_resend_keeps_seek0_clear_of_a_try_again_resend() {
    let mut h = H::new(&[D1]);
    let (id, _) = h.send("hello");
    h.advance(h.timers.check0 + h.timers.no_depot_wait);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // Long enough that the seeking gap starts again.
    h.advance(h.timers.no_depot_wait);
    let out = h.input(OutboxInput::UserRetry { message: id });
    let newest = attempt_of(&resends(&out)[0]);
    assert_eq!(resends(&out).len(), 1, "the try-again resend alone");
    assert!(resends(&h.advance(h.timers.seek0 - 1)).is_empty());
    let r = resends(&h.advance(1));
    assert_eq!(r.len(), 1);
    assert_eq!(attempt_of(&r[0]), newest + 1);
}

#[test]
fn no_pinned_depot_means_no_seeking() {
    let mut h = H::new(&[]);
    let (id, _) = h.send("hello");
    let until = h.now + h.timers.check0 + h.timers.no_depot_wait;
    assert!(seek_log(&mut h, until).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

/// A sender that has never heard a depot still resends on a connect, with
/// the newest attempt value, `ZERO_HOP_GAP` after the message's last
/// zero-hop resend, and the next seeking resend keeps `SEEK0` clear of it.
#[test]
fn a_connect_while_seeking_resends_once_and_seeking_waits_seek0() {
    let mut h = H::new(&[D1]);
    h.send("hello");
    let out = h.advance(h.timers.check0);
    assert_eq!(attempt_of(&resends(&out)[0]), 1);
    // Straight after a seeking resend a connect sends nothing.
    assert!(resends(&h.input(OutboxInput::CompanionConnected)).is_empty());
    // Step to a seeking resend whose jittered gap is longer than
    // ZERO_HOP_GAP: only at the ceiling can a connect find the gap passed.
    let (newest, next) = loop {
        let t = h.ob.next_deadline().expect("still seeking");
        let out = h.run_until(t);
        if let Some(r) = resends(&out).first() {
            let next = h.ob.seek_at.unwrap();
            if next - h.now > h.timers.zero_hop_gap {
                break (attempt_of(r), next);
            }
        }
    };
    assert!(resends(&h.advance(h.timers.zero_hop_gap - 1)).is_empty());
    h.advance(1);
    let r = resends(&h.input(OutboxInput::CompanionConnected));
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].path.hops(), 0);
    assert_eq!(attempt_of(&r[0]), newest, "the newest attempt again");
    // The next seeking resend goes when its own gap is up, and no sooner
    // than SEEK0 after the connect resend.
    let due = next.max(h.now + h.timers.seek0);
    assert!(resends(&h.run_until(due - 1)).is_empty());
    let r = resends(&h.advance(1));
    assert_eq!(r.len(), 1);
    assert_eq!(attempt_of(&r[0]), newest + 1);
}

/// One piece is enough to find the depot: its announcement brings the path,
/// and the check along it names the other pieces.
#[cfg(feature = "raptorq")]
#[test]
fn seeking_resends_one_piece_of_a_long_message() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    let text: String = core::iter::repeat_n('x', 200).collect();
    let (id, out) = h.send(&text);
    let pieces = floods(&out).len();
    assert!(pieces > 1);
    let out = h.advance(h.timers.check0);
    let r = resends(&out);
    assert_eq!(r.len(), 1, "one piece, not {pieces}");
    assert_eq!(attempt_of(&r[0]), 1);
    d.store(&out);
    let listed = [d.held[0].prefix()];
    h.heard(&d.announce_via(&empty_path(), &empty_path(), &listed));
    h.confirm(D1, E1);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
    let out = next_check(&mut h, &d);
    let (req, _, _) = d.check_in(&out).unwrap();
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.len(), pieces - 1, "the pieces the depot lacks");
    // Not held: each goes along the path, here zero-hop.
    let st = d.answer(&out, StatusCode::Done).unwrap();
    assert_eq!(resends(&h.heard(&st)).len(), pieces - 1);
}

// ---- Checking ----

#[test]
fn not_held_resends_new_attempts_with_deposit_wait_doubling() {
    let (mut h, mut d, id, out) = checking_setup();
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    let r = resends(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(attempt_of(&r[0]), 1);
    assert_eq!(r[0].path.bytes(), &[0x70, 0x02, 0x70, 0x01]);
    h.heard(&pass_on(&r[0]));
    // Next check after DEPOSIT_WAIT.
    let t = h.now;
    assert!(
        d.check_in(&h.run_until(t + h.timers.deposit_wait - 1))
            .is_none()
    );
    let out = h.run_until(t + h.timers.deposit_wait);
    let (req, _, _) = d.check_in(&out).unwrap();
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.len(), 2, "newest attempts first");
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    let r = resends(&out);
    assert_eq!(attempt_of(&r[0]), 2);
    // Doubled.
    let t = h.now;
    assert!(
        d.check_in(&h.run_until(t + 2 * h.timers.deposit_wait - 1))
            .is_none()
    );
    let out = h.run_until(t + 2 * h.timers.deposit_wait);
    // The depot stored attempt 2.
    d.store(&[OutboxOutput::Transmit {
        handle: 0,
        raw: Box::new(r[0].encode().unwrap()),
    }]);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    assert_eq!(states(&h.heard(&st)), vec![OutboxState::Stored(1)]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

/// Two confirmed resends to D1 that are still not held.
fn two_confirmed(h: &mut H, d: &Depot, mut out: Vec<OutboxOutput>) -> Vec<OutboxOutput> {
    for _ in 0..2 {
        let st = d.answer(&out, StatusCode::Done).unwrap();
        let o = h.heard(&st);
        let r = resends(&o);
        assert_eq!(r.len(), 1);
        h.heard(&pass_on(&r[0]));
        out = next_check(h, d);
    }
    let st = d.answer(&out, StatusCode::Done).unwrap();
    h.heard(&st)
}

#[test]
fn two_confirmed_resends_not_held_marks_depot_and_holds() {
    let (mut h, d, id, out) = checking_setup();
    let out = two_confirmed(&mut h, &d, out);
    assert_eq!(not_storing(&out), vec![D1]);
    assert_eq!(states(&out), vec![OutboxState::Held]);
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

#[test]
fn unconfirmed_resends_do_not_count_against_depot() {
    let (mut h, d, _, mut out) = checking_setup();
    for _ in 0..4 {
        let st = d.answer(&out, StatusCode::Done).unwrap();
        let o = h.heard(&st);
        assert!(not_storing(&o).is_empty());
        assert_eq!(resends(&o).len(), 1);
        out = next_check(&mut h, &d);
    }
}

#[test]
fn faulty_depot_carries_on_with_another() {
    let mut h = H::new(&[D1, D2]);
    let mut d1 = Depot::new(D1, E1);
    let mut d2 = Depot::new(D2, E2);
    h.confirm(D1, E1);
    h.confirm(D2, E2);
    h.heard(&d1.announce_via(&two_hop(0x70), &empty_path(), &[]));
    h.heard(&d2.announce_via(&two_hop(0x80), &empty_path(), &[]));
    let (id, out) = h.send("hello");
    let f = floods(&out);
    h.heard(&echo(&f[0]));
    let out = h.advance(h.timers.check0);
    let out = two_confirmed(&mut h, &d1, out);
    assert_eq!(not_storing(&out), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
    assert!(d2.check_in(&out).is_some(), "now checks D2");
}

#[test]
fn status_3_marks_depot_not_storing() {
    let (mut h, d, id, out) = checking_setup();
    let st = d.answer(&out, StatusCode::NotStoring).unwrap();
    let out = h.heard(&st);
    assert_eq!(not_storing(&out), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    assert!(resends(&out).is_empty());
}

#[test]
fn stale_status_refreshes_and_resends_once() {
    let (mut h, mut d, _, out) = checking_setup();
    d.time = 40;
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    let (req, _, _) = d.check_in(&out).expect("check resent at once");
    assert_eq!(req.depot_time, 40);
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    assert!(d.check_in(&out).is_none(), "only once");
    let out = h.advance(h.timers.check0 * 5 / 4);
    assert!(d.check_in(&out).is_some(), "then backs off");
}

#[test]
fn stale_status_with_new_epoch_confirms_it() {
    let (mut h, mut d, _, out) = checking_setup();
    d.epoch = E2;
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    let (_, epoch, _) = d.check_in(&out).expect("checks again at once");
    assert_eq!(epoch, E2);
}

#[test]
fn stale_status_with_new_epoch_is_reported_for_member_sync() {
    let (mut h, mut d, _, out) = checking_setup();
    d.epoch = E2;
    d.time = 321;
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    let told: Vec<_> = out
        .iter()
        .filter(|o| matches!(o, OutboxOutput::EpochConfirmed { .. }))
        .collect();
    assert_eq!(
        told,
        vec![&OutboxOutput::EpochConfirmed {
            depot: D1,
            epoch: E2,
            depot_time: 321
        }]
    );
    // A replaced epoch is never reported again.
    let mut old = Depot::new(D1, E1);
    old.time = 999;
    let (req, _, _) = d.check_in(&out).unwrap();
    let st = old.status(req.tag, StatusCode::Stale, 0, 0);
    assert!(
        !h.heard(&st)
            .iter()
            .any(|o| matches!(o, OutboxOutput::EpochConfirmed { .. }))
    );
}

/// Answers the check in `out` with code 2 and depot time 0, which changes no
/// depot time held, so the next check goes out after a backoff.
fn over_limit_at_zero(h: &mut H, out: &[OutboxOutput]) {
    let zero = Depot::new(D1, E1);
    let st = zero.answer(out, StatusCode::OverLimit).unwrap();
    h.heard(&st);
}

/// A check is pending to D1 in E1, and D1 announced `time`.
fn timed_setup(time: u32) -> (H, Depot, Vec<OutboxOutput>) {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    d.time = time;
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (_, out) = h.send("hello");
    h.heard(&echo(&floods(&out)[0]));
    let out = h.advance(h.timers.check0);
    assert!(d.check_in(&out).is_some());
    (h, d, out)
}

#[test]
fn checks_stamp_exactly_the_largest_depot_time_learned() {
    let (mut h, mut d, out) = timed_setup(5000);
    // Three minutes on, the stamp is the value learned, not extrapolated.
    let (req, _, _) = d.check_in(&out).unwrap();
    assert_eq!(req.depot_time, 5000);
    over_limit_at_zero(&mut h, &out);
    // A replayed older announcement, MAC valid, does not lower it.
    d.time = 1000;
    h.heard(&d.announce_raw(E1, 1, &two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    assert_eq!(d.check_in(&out).unwrap().0.depot_time, 5000);
    over_limit_at_zero(&mut h, &out);
    // An announcement in another epoch counts for nothing.
    d.time = 9000;
    h.heard(&d.announce_raw(E2, 99, &two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    assert_eq!(d.check_in(&out).unwrap().0.depot_time, 5000);
    over_limit_at_zero(&mut h, &out);
    // A larger one in the current epoch raises it, even replayed.
    h.heard(&d.announce_raw(E1, 1, &two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    assert_eq!(d.check_in(&out).unwrap().0.depot_time, 9000);
}

#[test]
fn a_depot_time_over_two_hours_old_is_tried_once_then_0_until_23_hours() {
    let (mut h, d, mut out) = timed_setup(5000);
    let learned = h.now - h.timers.check0;
    let mut stamps = Vec::new();
    while h.now < learned + 25 * 3_600_000 {
        stamps.push((h.now - learned, d.check_in(&out).unwrap().0.depot_time));
        over_limit_at_zero(&mut h, &out);
        out = next_check(&mut h, &d);
    }
    let two_h = 2 * 3_600_000;
    assert!(stamps.iter().any(|&(age, _)| age > 23 * 3_600_000));
    let old: Vec<_> = stamps.iter().filter(|(age, _)| *age > two_h).collect();
    assert_eq!(old.first().map(|x| x.1), Some(5000), "tried once");
    assert!(old[1..].iter().all(|x| x.1 == 0), "then 0: {old:?}");
    for (age, stamp) in stamps.iter().filter(|(age, _)| *age <= two_h) {
        assert_eq!(*stamp, 5000, "age {age}");
    }
}

#[test]
fn a_status_answering_our_tag_refreshes_the_time() {
    let (mut h, mut d, out) = timed_setup(5000);
    d.time = 5200;
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    let (req, _, _) = d.check_in(&out).expect("resent once with a fresh tag");
    assert_eq!(req.depot_time, 5200);
    // A status naming a tag we never sent teaches nothing.
    d.time = 7777;
    h.heard(&d.status([9, 9, 9, 9], StatusCode::Done, 0, 0));
    over_limit_at_zero(&mut h, &out);
    let out = next_check(&mut h, &d);
    assert_eq!(d.check_in(&out).unwrap().0.depot_time, 5200);
}

#[test]
fn a_new_epoch_replaces_a_larger_time() {
    // After a new log the depot's clock may restart lower than what the
    // member holds; the code 1 status confirming the new epoch replaces it.
    let (mut h, mut d, out) = timed_setup(90_000);
    d.epoch = E2;
    d.time = 300;
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    let (req, epoch, _) = d.check_in(&out).expect("checks again at once");
    assert_eq!(epoch, E2);
    assert_eq!(req.depot_time, 300);
}

#[test]
fn over_limit_backs_off() {
    let (mut h, d, _, out) = checking_setup();
    let st = d.answer(&out, StatusCode::OverLimit).unwrap();
    assert!(d.check_in(&h.heard(&st)).is_none());
    assert!(d.check_in(&h.advance(h.timers.check0 - 1)).is_none());
    assert!(d.check_in(&h.advance(h.timers.check0 / 4 + 1)).is_some());
}

#[test]
fn no_answer_backs_off_doubling_to_check_max_then_waits() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    // Four paths: twelve unanswered checks before every path is stale.
    for a in [0x70, 0x71, 0x72, 0x73] {
        h.heard(&d.announce_via(&two_hop(a), &empty_path(), &[]));
    }
    let (id, _) = h.send("hello");
    let mut out = h.advance(h.timers.check0);
    let mut sent_at = h.now;
    let mut base = h.timers.check0;
    let mut checks = 1;
    loop {
        assert!(d.check_in(&out).is_some());
        // Step to each deadline until the next check or Waiting.
        let mut next = Vec::new();
        while d.check_in(&next).is_none() && h.ob.phase_of(&id) == Some(Phase::Checking) {
            let t = h.ob.next_deadline().unwrap();
            next = h.run_until(t);
        }
        if h.ob.phase_of(&id) == Some(Phase::Waiting) {
            break;
        }
        let gap = h.now - sent_at - h.timers.req_wait;
        assert!(
            gap >= base && gap <= base + base / 4,
            "gap {gap} base {base}"
        );
        base = (base * 2).min(h.timers.check_max);
        sent_at = h.now;
        checks += 1;
        out = next;
    }
    assert_eq!(checks, 12);
    assert!(base == h.timers.check_max, "reached CHECK_MAX");
    // NO_DEPOT_WAIT restarted on entering Waiting.
    assert!(states(&h.advance(h.timers.no_depot_wait - 1)).is_empty());
    assert_eq!(states(&h.advance(1)), vec![OutboxState::Held]);
}

#[test]
fn attempt_values_used_up_holds() {
    let (mut h, d, id, mut out) = checking_setup();
    let mut spent = 0;
    loop {
        let st = d.answer(&out, StatusCode::Done).unwrap();
        let o = h.heard(&st);
        spent += resends(&o).len();
        if h.ob.state(&id) != Some(OutboxState::Checking) {
            break;
        }
        out = next_check(&mut h, &d);
    }
    assert_eq!(spent, 15, "attempts 1 to 15");
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

// ---- Validity window and KEEP_MAX ----

#[test]
fn outside_validity_window_nothing_is_flooded() {
    let mut h = H::new(&[D1]);
    h.invite(&[D1], WALL0 + 3600, WALL0 + 7200);
    let (id, out) = h.send("early");
    assert!(floods(&out).is_empty());
    assert_eq!(persists(&out).len(), 1, "record written before the flood");
    let out = h.run_until(3600 * S - 1);
    assert!(floods(&out).is_empty());
    let out = h.run_until(3601 * S);
    assert_eq!(floods(&out).len(), 1);
    assert_eq!(persists(&out).len(), 1);
    assert!(h.ob.state(&id).is_some());
    // After the window: held, never flooded.
    h.run_until(7300 * S);
    let (late, out) = h.send("late");
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&late), Some(OutboxState::Held));
    assert!(floods(&h.advance(24 * 60 * MIN)).is_empty());
    assert!(h.input(OutboxInput::CompanionConnected).is_empty());
}

#[test]
fn window_ended_before_the_flood_holds() {
    let mut h = H::new(&[D1]);
    h.invite(&[D1], WALL0 + 3600, WALL0 + 7200);
    let (id, out) = h.send("early");
    assert!(floods(&out).is_empty());
    // The normal window timer is armed for valid_from. At that timer the
    // clock reads past valid_until: the waiting message is held instead of
    // flooding or staying queued.
    let timer = h.ob.next_deadline().expect("window timer");
    let out = h.ob.handle(
        timer,
        WALL0 + 7300,
        OutboxInput::Tick,
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // A correction back inside the window returns it to Queued and floods.
    let out = h.ob.handle(
        timer + 1_000,
        WALL0 + 3600,
        OutboxInput::Tick,
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(states(&out).contains(&OutboxState::Queued));
    assert_eq!(floods(&out).len(), 1);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
}

#[test]
fn window_end_holds_restored_reflood_then_correction_floods() {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    assert_eq!(floods(&out).len(), 1);
    let recs = persists(&out);
    let terms = InviteTerms {
        depots: &[D1],
        valid_from: WALL0 + 1,
        valid_until: WALL0 + 5,
        region: None,
    };
    // H::restart_with advances now by 5 s: wall WALL0 + 6, past valid_until.
    // The restored flood was never confirmed, so it is due its second flood.
    let out = h.restart_with(&recs, terms, &[]);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // Clock correction back inside the window: Held goes back to Queued and
    // floods once more.
    let out = h.ob.handle(
        h.now,
        WALL0 + 2,
        OutboxInput::Tick,
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(states(&out).contains(&OutboxState::Queued));
    assert_eq!(floods(&out).len(), 1);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
}

/// A message due its second flood after a restart, held past the window
/// end, returns to Queued when the clock is corrected before the window
/// start, with the window-open timer armed.
fn held_reflood_before_window_start() -> (H, MessageId, RawPacket) {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    let mut first = floods(&out);
    assert_eq!(first.len(), 1);
    let first = first.remove(0);
    let recs = persists(&out);
    let terms = InviteTerms {
        depots: &[D1],
        valid_from: WALL0 + 1,
        valid_until: WALL0 + 5,
        region: None,
    };
    // H::restart_with advances now by 5 s: wall WALL0 + 6, past valid_until.
    // The restored flood was never confirmed, so it is due its second flood.
    let out = h.restart_with(&recs, terms, &[]);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    (h, id, first)
}

#[test]
fn restored_reflood_held_then_corrected_before_window_start_arms_the_timer() {
    let (mut h, id, _) = held_reflood_before_window_start();
    let at = h.now + S;
    let out = tick_at(&mut h, at, WALL0);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
    assert_eq!(h.ob.next_deadline(), Some(at + S));
    // Just before the timer: nothing. At the timer: the second flood.
    let out = tick_at(&mut h, at + S - 1, WALL0);
    assert!(floods(&out).is_empty());
    let out = tick_at(&mut h, at + S, WALL0 + 1);
    assert_eq!(floods(&out).len(), 1);
}

#[test]
fn try_again_restored_reflood_before_window_start_keeps_queued_and_arms_the_timer() {
    let (mut h, id, _) = held_reflood_before_window_start();
    let at = h.now + S;
    let out = h.ob.handle(
        at,
        WALL0,
        OutboxInput::UserRetry { message: id },
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(floods(&out).is_empty());
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    assert_eq!(h.ob.next_deadline(), Some(at + S));
    let out = tick_at(&mut h, at + S, WALL0 + 1);
    assert_eq!(floods(&out).len(), 1);
    assert!(resends(&out).is_empty());
}

#[test]
fn echo_while_held_then_inside_window_correction_does_not_reflood() {
    let (mut h, id, first) = held_reflood_before_window_start();
    let out = h.heard(&echo(&first));
    assert!(states(&out).is_empty());
    assert_eq!(persists(&out).len(), 1, "the confirmation is recorded");
    h.first_flood_only(&first);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Held));
    let at = h.now + S;
    let out = tick_at(&mut h, at, WALL0 + 2);
    assert!(
        floods(&out).is_empty(),
        "a confirmed message never floods again"
    );
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Held));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

#[test]
fn echo_while_held_then_before_start_correction_does_not_reflood() {
    let (mut h, id, first) = held_reflood_before_window_start();
    let out = h.heard(&echo(&first));
    assert!(states(&out).is_empty());
    assert_eq!(persists(&out).len(), 1, "the confirmation is recorded");
    h.first_flood_only(&first);
    let at = h.now + S;
    let out = tick_at(&mut h, at, WALL0);
    assert!(
        floods(&out).is_empty(),
        "a confirmed message never floods again"
    );
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Held));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    assert_eq!(h.ob.next_deadline(), None);
}

#[test]
fn try_again_restored_reflood_after_window_end_stays_held() {
    let (mut h, id, first) = held_reflood_before_window_start();
    let at = h.now + S;
    let out = h.ob.handle(
        at,
        WALL0 + 100,
        OutboxInput::UserRetry { message: id },
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(floods(&out).is_empty());
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Held));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    assert_eq!(h.ob.next_deadline(), None);
    h.first_flood_only(&first);
}

#[test]
fn try_again_restored_reflood_inside_window_floods() {
    let (mut h, id, _) = held_reflood_before_window_start();
    let at = h.now + S;
    let out = h.ob.handle(
        at,
        WALL0 + 2,
        OutboxInput::UserRetry { message: id },
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert_eq!(floods(&out).len(), 1);
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
}

/// Holds a never-flooded message past the window end (window 3600 to 7200 s
/// after WALL0). Returns the harness, the id and the timer instant.
fn held_never_flooded() -> (H, MessageId, Millis) {
    let mut h = H::new(&[D1]);
    h.invite(&[D1], WALL0 + 3600, WALL0 + 7200);
    let (id, _) = h.send("early");
    let at = h.now;
    let out = h.ob.handle(
        at,
        WALL0 + 7300,
        OutboxInput::Tick,
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    (h, id, at)
}

fn tick_at(h: &mut H, now: Millis, wall: u32) -> Vec<OutboxOutput> {
    let out =
        h.ob.handle(now, wall, OutboxInput::Tick, &mut h.paths, &mut h.rng);
    h.observe(&out);
    out
}

#[test]
fn held_never_flooded_corrected_before_window_start_arms_the_window_timer() {
    let (mut h, id, at) = held_never_flooded();
    // Clock corrected to 100 s before the window start: Queued, no flood,
    // and the window-open timer is armed.
    let out = tick_at(&mut h, at + 1_000, WALL0 + 3500);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    assert_eq!(h.ob.next_deadline(), Some(at + 1_000 + 100 * S));
    // Just before the timer: nothing. At the timer: the flood.
    let out = tick_at(&mut h, at + 1_000 + 100 * S - 1, WALL0 + 3600 - 1);
    assert!(floods(&out).is_empty());
    let out = tick_at(&mut h, at + 1_000 + 100 * S, WALL0 + 3600);
    assert_eq!(floods(&out).len(), 1);
}

#[test]
fn try_again_never_flooded_past_window_end_stays_held() {
    let (mut h, id, at) = held_never_flooded();
    let wall = WALL0 + 7300;
    let out = h.ob.handle(
        at + 1_000,
        wall,
        OutboxInput::UserRetry { message: id },
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Held));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // Nothing later holds or releases it on its own, past the window end.
    assert!(h.ob.next_deadline().is_none());
    // A correction back inside the window floods it at once.
    let out = tick_at(&mut h, at + 2_000, WALL0 + 3600);
    assert_eq!(floods(&out).len(), 1);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
}

#[test]
fn try_again_never_flooded_before_window_start_waits_queued_for_the_window() {
    let (mut h, id, at) = held_never_flooded();
    let out = h.ob.handle(
        at + 1_000,
        WALL0 + 3500,
        OutboxInput::UserRetry { message: id },
        &mut h.paths,
        &mut h.rng,
    );
    h.observe(&out);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
    assert_eq!(h.ob.next_deadline(), Some(at + 1_000 + 100 * S));
    let out = tick_at(&mut h, at + 1_000 + 100 * S, WALL0 + 3600);
    assert_eq!(floods(&out).len(), 1);
}

#[test]
fn restored_never_flooded_message_follows_the_window() {
    // Window not yet open at restore: Queued with the timer armed.
    let mut h = H::new(&[D1]);
    h.invite(&[D1], WALL0 + 3600, WALL0 + 7200);
    let (id, out) = h.send("early");
    let recs = persists(&out);
    let terms = InviteTerms {
        depots: &[D1],
        valid_from: WALL0 + 3600,
        valid_until: WALL0 + 7200,
        region: None,
    };
    let out = h.restart_with(&recs, terms, &[]);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    let t = h.ob.next_deadline().expect("window timer after restore");
    let out = tick_at(&mut h, t, WALL0 + 3600);
    assert_eq!(floods(&out).len(), 1);
    // Window ended at restore: Held; a correction back before the start
    // returns it to Queued with the timer armed.
    let mut h = H::new(&[D1]);
    h.invite(&[D1], WALL0 + 3600, WALL0 + 7200);
    let (id, out) = h.send("early");
    let recs = persists(&out);
    let terms = InviteTerms {
        depots: &[D1],
        valid_from: WALL0 + 1,
        valid_until: WALL0 + 5,
        region: None,
    };
    let out = h.restart_with(&recs, terms, &[]);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    let now = h.now;
    let out = tick_at(&mut h, now, WALL0);
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    assert_eq!(h.ob.next_deadline(), Some(now + S));
    let out = tick_at(&mut h, now + S, WALL0 + 1);
    assert_eq!(floods(&out).len(), 1);
}

#[test]
fn window_ended_while_checking_holds() {
    let (mut h, _, id, _) = checking_setup();
    let w = h.wall();
    h.invite(&[D1], 0, w + 10);
    h.advance(20 * S);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

#[test]
fn keep_max_holds_while_checking() {
    let t = OutboxTimers {
        keep_max: 10 * MIN,
        ..OutboxTimers::default()
    };
    let mut h = H::with_timers(&[D1], t);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, _) = h.send("hello");
    let mut seen_checking = false;
    while h.now < 11 * MIN {
        h.advance(10 * S);
        seen_checking |= h.ob.phase_of(&id) == Some(Phase::Checking);
    }
    assert!(seen_checking);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

#[test]
fn keep_max_retires_stored() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    h.heard(&d.announce());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    let out = h.advance(h.timers.keep_max);
    assert_eq!(states(&out), vec![OutboxState::Retired { expired: false }]);
    assert_eq!(persists(&out), vec![Vec::<u8>::new()], "record deleted");
    assert!(h.ob.is_empty());
}

// ---- Held ----

#[test]
fn held_path_learned_checks() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, _) = h.send("hello");
    h.advance(h.timers.check0 + h.timers.no_depot_wait);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    let out = h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    // Never confirmed sent, so Checking shows as Queued.
    assert_eq!(states(&out), vec![OutboxState::Queued]);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
}

#[test]
fn held_try_again_waits_with_one_zero_hop() {
    let mut h = H::new(&[D1]);
    // A depot heard but not confirmed, so the outbox is not seeking.
    let mut d = Depot::new(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, _) = h.send("hello");
    assert!(resends(&h.advance(h.timers.check0 + h.timers.no_depot_wait)).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    let out = h.input(OutboxInput::UserRetry { message: id });
    assert_eq!(states(&out), vec![OutboxState::Queued]);
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Waiting));
    let r = resends(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(attempt_of(&r[0]), 0);
    assert!(r[0].path.hops() == 0);
    assert!(states(&h.advance(h.timers.no_depot_wait - 1)).is_empty());
    assert_eq!(states(&h.advance(1)), vec![OutboxState::Held]);
}

// ---- Stored ----

fn stored_at_both() -> (H, Depot, Depot, MessageId) {
    let mut h = H::new(&[D1, D2]);
    let mut d1 = Depot::new(D1, E1);
    let mut d2 = Depot::new(D2, E2);
    h.confirm(D1, E1);
    h.confirm(D2, E2);
    let (id, out) = h.send("hello");
    d1.store(&out);
    d2.store(&out);
    assert_eq!(
        states(&h.heard(&d1.announce())),
        vec![OutboxState::Sent, OutboxState::Stored(1)]
    );
    let out = h.heard(&d2.announce());
    assert_eq!(states(&out), vec![OutboxState::Stored(2)]);
    assert_eq!(persists(&out).len(), 1);
    (h, d1, d2, id)
}

#[test]
fn another_depot_confirming_adds_to_stored() {
    stored_at_both();
}

#[test]
fn new_epoch_resupplies_with_used_attempts() {
    let (mut h, d, id, out) = checking_setup();
    // One resend: attempts 0 and 1 used; the depot stores attempt 1.
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    let mut d = d;
    d.store(&out);
    let out = h.advance(h.timers.deposit_wait);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    assert_eq!(states(&h.heard(&st)), vec![OutboxState::Stored(1)]);
    // The depot is wiped.
    d.epoch = E2;
    d.held.clear();
    let out = h.confirm(D1, E2);
    assert_eq!(states(&out), vec![OutboxState::Checking]);
    assert_eq!(persists(&out).len(), 1);
    let mut used = Vec::new();
    let mut out = out;
    for _ in 0..3 {
        let (_, epoch, _) = d.check_in(&out).unwrap();
        assert_eq!(epoch, E2);
        let st = d.answer(&out, StatusCode::Done).unwrap();
        let o = h.heard(&st);
        used.push(attempt_of(&resends(&o)[0]));
        out = next_check(&mut h, &d);
    }
    assert_eq!(used, vec![1, 0, 2], "used values first, then a new one");
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
}

#[test]
fn restart_mid_resupply_reuses_used_attempts() {
    let (mut h, d, _, out) = checking_setup();
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    let mut d = d;
    d.store(&out);
    let out = h.advance(h.timers.deposit_wait);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    assert_eq!(states(&h.heard(&st)), vec![OutboxState::Stored(1)]);
    // Attempts 0 and 1 sent. The depot is wiped, then power is lost.
    d.epoch = E2;
    d.held.clear();
    let recs = persists(&h.confirm(D1, E2));
    h.restart(&recs[recs.len() - 1..]);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let o = h.heard(&st);
    assert_eq!(
        attempt_of(&resends(&o)[0]),
        1,
        "reuses sent - 1, not a new value"
    );
    // That resend only reused a value, and is durable: after another
    // restart the next reused value is 0, not 1 again.
    let recs = persists(&o);
    assert_eq!(recs.len(), 1, "a reuse-only resend is persisted");
    h.restart(&recs);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let o = h.heard(&st);
    assert_eq!(attempt_of(&resends(&o)[0]), 0);
}

#[test]
fn invite_dropping_depot_returns_to_checking() {
    let mut h = H::new(&[D1, D2]);
    let mut d1 = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.confirm(D2, E2);
    let (id, out) = h.send("hello");
    d1.store(&out);
    h.heard(&d1.announce());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    let out = h.invite(&[D2], 0, u32::MAX);
    assert!(
        states(&out).contains(&OutboxState::Checking)
            || states(&out).contains(&OutboxState::Waiting)
    );
    assert_eq!(persists(&out).len(), 1);
}

#[test]
fn release_needs_every_recorded_depot_to_answer_not_held() {
    let (mut h, mut d1, mut d2, id) = stored_at_both();
    let flood = d1.held[0];
    h.advance(3 * 60 * MIN);
    // D1's oldest packet is 1 h old, the message 3 h: release check.
    d1.oldest_age = 6;
    let out = h.heard(&d1.announce_via(&empty_path(), &empty_path(), &[]));
    let (req, _, _) = d1.check_in(&out).expect("release check");
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.as_slice(), &[flood], "the recorded attempt hash");
    d1.held.clear();
    let st = d1.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    // Evicted at D1, D2 still holds: copy kept.
    assert!(
        !states(&out)
            .iter()
            .any(|s| matches!(s, OutboxState::Retired { .. }))
    );
    assert!(h.ob.state(&id).is_some());
    assert!(
        resends(&out).is_empty(),
        "an evicted piece is never re-supplied"
    );
    // At most once per D per CHECK_MAX.
    let out = h.heard(&d1.announce_via(&empty_path(), &empty_path(), &[]));
    assert!(d1.check_in(&out).is_none());
    // D2 says held: still kept.
    d2.oldest_age = 6;
    let out = h.heard(&d2.announce_via(&empty_path(), &empty_path(), &[]));
    let st = d2.answer(&out, StatusCode::Done).unwrap();
    assert!(
        !states(&h.heard(&st))
            .iter()
            .any(|s| matches!(s, OutboxState::Retired { .. }))
    );
    // An hour on, D2 has evicted it too: retired, shown expired.
    h.advance(h.timers.check_max);
    let out = h.heard(&d2.announce_via(&empty_path(), &empty_path(), &[]));
    d2.held.clear();
    let st = d2.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(states(&out), vec![OutboxState::Retired { expired: true }]);
    assert_eq!(persists(&out), vec![Vec::<u8>::new()]);
    assert!(h.ob.state(&id).is_none());
}

#[test]
fn no_release_check_when_depot_holds_older_packets() {
    let (mut h, mut d1, _, _) = stored_at_both();
    h.advance(60 * MIN);
    d1.oldest_age = 12; // 2 h, older than the message
    let out = h.heard(&d1.announce_via(&empty_path(), &empty_path(), &[]));
    assert!(d1.check_in(&out).is_none());
}

#[test]
fn release_answer_after_epoch_change_releases_nothing() {
    let (mut h, mut d1, _, id) = stored_at_both();
    h.advance(3 * 60 * MIN);
    d1.oldest_age = 1;
    let out = h.heard(&d1.announce_via(&empty_path(), &empty_path(), &[]));
    let (req, _, _) = d1.check_in(&out).unwrap();
    h.confirm(D1, E2);
    d1.epoch = E2;
    d1.held.clear();
    let st = d1.status(req.tag, StatusCode::Done, 1, 0);
    h.heard(&st);
    // D1's records are dropped by the new epoch, not marked evicted: D2
    // still holds it and nothing retires.
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[cfg(feature = "raptorq")]
#[test]
fn long_message_is_stored_only_when_every_piece_is_held() {
    let mut h = H::new(&[D1, D2]);
    let mut d1 = Depot::new(D1, E1);
    let mut d2 = Depot::new(D2, E2);
    h.confirm(D1, E1);
    h.confirm(D2, E2);
    let text: String = core::iter::repeat_n('x', 200).collect();
    let (id, out) = h.send(&text);
    let f = floods(&out);
    assert_eq!(f.len(), 4, "K = 3 source symbols and one repair");
    d1.store(&out);
    d2.store(&out);
    let p1: Vec<Prefix> = d1.held.iter().map(|h| h.prefix()).collect();
    h.heard(&d1.announce_via(&empty_path(), &empty_path(), &p1[..3]));
    // One piece not yet confirmed transmitted: still shown Queued.
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Sent));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
    h.heard(&d1.announce_via(&empty_path(), &empty_path(), &p1[3..]));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    h.heard(&d2.announce_via(&empty_path(), &empty_path(), &p1[..2]));
    assert_eq!(
        h.ob.state(&id),
        Some(OutboxState::Stored(1)),
        "n is the fewest"
    );
    h.heard(&d2.announce_via(&empty_path(), &empty_path(), &p1[2..]));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(2)));
}

// ---- Power loss and restart ----

#[test]
fn restart_keeps_stored_message() {
    let (mut h, _, _, id) = stored_at_both();
    let rec = h.ob.messages[0].clone();
    let value = encode_record(&rec);
    let out = h.restart(&[value]);
    assert_eq!(states(&out), vec![OutboxState::Stored(2)]);
    assert!(grp(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(2)));
}

#[test]
fn restart_before_flood_confirmed_floods_once_more() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    let (id, out) = h.send("hello");
    let first = floods(&out);
    let recs = persists(&out);
    // Power lost before any echo: never confirmed, so the flood may not
    // have left the radio. The same bytes go once more.
    let out = h.restart(&recs);
    assert_eq!(states(&out), vec![OutboxState::Queued]);
    let again = floods(&out);
    assert_eq!(again.len(), 1);
    assert_eq!(again, first, "the same attempt 0 bytes");
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Queued));
    // Heard repeated this time: Sent, then the normal path.
    assert_eq!(states(&h.heard(&echo(&again[0]))), vec![OutboxState::Sent]);
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = h.advance(h.timers.check0);
    assert!(d.check_in(&out).is_some());
    assert!(floods(&out).is_empty());
    let (id2, _) = h.send("again");
    assert_ne!(id2, id);
}

#[test]
fn restarts_without_confirmation_flood_twice_in_all() {
    let mut h = H::new(&[D1]);
    let (_, out) = h.send("hello");
    let mut total = floods(&out).len();
    let mut recs = persists(&out);
    for _ in 0..5 {
        let out = h.restart(&recs);
        total += floods(&out).len();
        if let Some(r) = persists(&out).pop() {
            recs = vec![r];
        }
        // 40 minutes with nothing heard: no echo, no depot.
        let out = h.advance(40 * MIN);
        total += floods(&out).len();
        if let Some(r) = persists(&out).pop() {
            recs = vec![r];
        }
    }
    assert_eq!(total, 2, "the flood and one more, however many restarts");
}

#[test]
fn record_marks_the_second_flood_in_version_3_only() {
    let mut h = H::new(&[D1]);
    let (_, out) = h.send("hello");
    let first = persists(&out).remove(0);
    assert_eq!(first[0], 2, "no mark: still version 2 for older readers");
    assert_eq!(first[1] & 8, 0);
    let out = h.restart(core::slice::from_ref(&first));
    let again = persists(&out).remove(0);
    assert_eq!(again[0], 3);
    assert_eq!(again[1] & 8, 8, "marked before the second flood");
    // Bit 3 is unknown in a version 2 record.
    let mut bad = again.clone();
    bad[0] = 2;
    let mut ob = Outbox::new(keys(), PREFIX, h.stream, InviteTerms::open(&[D1]), h.timers);
    assert!(ob.restore(&bad).is_err());
    // Bit 3 without the flooded bit is invalid.
    let mut bad = again;
    bad[1] &= !1;
    let mut ob = Outbox::new(keys(), PREFIX, h.stream, InviteTerms::open(&[D1]), h.timers);
    assert!(ob.restore(&bad).is_err());
}

#[test]
fn restart_after_flood_confirmed_never_floods_again() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    let (id, out) = h.send("hello");
    let e = echo(&floods(&out)[0]);
    let out = h.heard(&e);
    let recs = persists(&out);
    assert_eq!(recs.len(), 1, "the confirmation is written");
    let out = h.restart(&recs);
    assert_eq!(states(&out), vec![OutboxState::Sent]);
    assert!(floods(&out).is_empty());
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = h.advance(h.timers.check0);
    assert!(d.check_in(&out).is_some());
    assert!(floods(&out).is_empty());
    assert_eq!(h.ob.phase_of(&id), Some(Phase::Checking));
}

#[test]
fn restart_before_window_floods_when_window_opens() {
    let mut h = H::new(&[D1]);
    h.invite(&[D1], WALL0 + 600, WALL0 + 7200);
    let (_, out) = h.send("early");
    let recs = persists(&out);
    let terms = InviteTerms {
        depots: &[D1],
        valid_from: WALL0 + 600,
        valid_until: WALL0 + 7200,
        region: None,
    };
    let out = h.restart_with(&recs, terms, &[]);
    assert_eq!(states(&out), vec![OutboxState::Queued]);
    assert!(floods(&out).is_empty());
    let out = h.run_until(601 * S);
    assert_eq!(floods(&out).len(), 1);
}

#[test]
fn restart_in_new_epoch_resupplies_stored() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    let out = h.heard(&d.announce());
    let recs = persists(&out);
    h.restart(&recs[recs.len() - 1..]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    // Member sync then confirms a wiped depot's E2.
    // No path since the restart: Checking, then Waiting for a depot.
    assert_eq!(
        states(&h.confirm(D1, E2)),
        vec![OutboxState::Checking, OutboxState::Waiting]
    );
}

#[test]
fn restore_loads_version_1_records() {
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    let mut rec = persists(&out).remove(0);
    // One piece, no confirmed counts, no custody: reuse is third from the end.
    assert_eq!(rec[rec.len() - 3], 0);
    rec.remove(rec.len() - 3);
    rec[0] = 1;
    h.restart(&[rec]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Queued));
}

#[test]
fn restore_rejects_bad_records() {
    let mut h = H::new(&[D1]);
    let (_, out) = h.send("hello");
    let rec = persists(&out).remove(0);
    let mut newer = rec.clone();
    newer[0] = RECORD_VERSION + 1;
    assert_eq!(h.ob.restore(&newer), Err(Error::UnknownVersion));
    assert!(h.ob.restore(&rec[..rec.len() - 1]).is_err());
    let mut wrong = rec.clone();
    wrong[10] ^= 1; // digest
    assert!(h.ob.restore(&wrong).is_err());
    assert!(h.ob.restore(&rec).is_err(), "already held");
    let mut rng = Xorshift(7);
    for _ in 0..500 {
        let n = (rng.next_u32() % 64) as usize;
        let mut b = vec![0u8; n];
        rng.fill_bytes(&mut b);
        let _ = h.ob.restore(&b);
    }
}

// ---- Bounds and hostile input ----

#[test]
fn bounded_outbox_refuses_when_full_or_too_long() {
    let mut h = H::new(&[D1]);
    for i in 0..MAX_MESSAGES {
        let t = alloc::format!("m{i}");
        h.send(&t);
    }
    let out = h.input(OutboxInput::Send { text: "one more" });
    assert_eq!(
        out,
        vec![OutboxOutput::Refused {
            reason: Refusal::Full
        }]
    );
    let long: String = core::iter::repeat_n('y', 400).collect();
    let mut h2 = H::new(&[D1]);
    assert_eq!(
        h2.input(OutboxInput::Send { text: &long }),
        vec![OutboxOutput::Refused {
            reason: Refusal::TooLong
        }]
    );
}

#[test]
fn hostile_packets_never_panic() {
    let (mut h, d, _, _) = checking_setup();
    let mut rng = Xorshift(0xfeed_f00d_1234_5678);
    for i in 0..3000 {
        let n = 9 + (rng.next_u32() % 170) as usize;
        let mut b = vec![0u8; n];
        rng.fill_bytes(&mut b);
        // Bias towards link packets for pinned depots.
        if i % 2 == 0 {
            b[0] = 0x3e;
            b[1] = 0x00;
            b[2] = 0x6b;
            b[3] = 0x10 | (rng.next_u32() % 8) as u8;
            if b.len() > 8 {
                b[4..8].copy_from_slice(&d.id.0);
            }
        }
        if let Ok(raw) = RawPacket::decode(&b) {
            h.heard(&raw);
        }
    }
    // A forged status with a wrong MAC changes nothing.
    let mut st = d.status([0; 4], StatusCode::NotStoring, 0, 0);
    let last = st.payload.len() - 1;
    st.payload[last] ^= 1;
    assert!(not_storing(&h.heard(&st)).is_empty());
}

#[test]
fn release_checks_are_batched_across_messages() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (a, out) = h.send("one");
    d.store(&out);
    let (b, out) = h.send("two");
    d.store(&out);
    h.heard(&d.announce());
    assert_eq!(h.ob.state(&a), Some(OutboxState::Stored(1)));
    assert_eq!(h.ob.state(&b), Some(OutboxState::Stored(1)));
    h.advance(60 * MIN);
    d.oldest_age = 1;
    let out = h.heard(&d.announce_via(&empty_path(), &empty_path(), &[]));
    let (req, _, _) = d.check_in(&out).unwrap();
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.len(), 2, "one check names both messages");
    d.held.clear();
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(
        states(&out),
        vec![
            OutboxState::Retired { expired: true },
            OutboxState::Retired { expired: true }
        ]
    );
    assert!(h.ob.is_empty());
}

// ---- Review fixes: restart, retry bounds, one-way links, discard ----

#[test]
fn restored_custody_at_unpinned_depot_is_dropped() {
    let (mut h, _, _, id) = stored_at_both();
    let rec = encode_record(&h.ob.messages[0]);
    // The invite dropped D1 and was saved; the record dropping D1's custody
    // was not.
    let epochs = h.epochs.clone();
    let out = h.restart_with(&[rec], InviteTerms::open(&[D2]), &epochs);
    assert_eq!(
        h.ob.state(&id),
        Some(OutboxState::Stored(1)),
        "D2 still holds it"
    );
    assert!(persists(&out).len() == 1, "record without D1 written");
    let rec = encode_record(&h.ob.messages[0]);
    let out = h.restart_with(&[rec], InviteTerms::open(&[D2]), &epochs);
    assert_eq!(states(&out), vec![OutboxState::Stored(1)]);
}

#[test]
fn restored_stored_only_at_unpinned_depot_retries() {
    let mut h = H::new(&[D1, D2]);
    let mut d1 = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.confirm(D2, E2);
    let (id, out) = h.send("hello");
    d1.store(&out);
    let out = h.heard(&d1.announce());
    let rec = persists(&out).pop().unwrap();
    let epochs = h.epochs.clone();
    let out = h.restart_with(&[rec], InviteTerms::open(&[D2]), &epochs);
    assert!(
        !states(&out)
            .iter()
            .any(|s| matches!(s, OutboxState::Stored(_)))
    );
    assert_ne!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    // D1's announcements no longer count.
    assert!(
        !states(&h.heard(&d1.announce()))
            .iter()
            .any(|s| matches!(s, OutboxState::Stored(_)))
    );
}

#[test]
fn restart_with_confirmed_epochs_hears_announcements() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    let recs = persists(&out);
    h.restart(&recs);
    // The listing is the first confirmation of the flood sent again.
    assert_eq!(
        states(&h.heard(&d.announce())),
        vec![OutboxState::Sent, OutboxState::Stored(1)]
    );
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[test]
fn restart_drops_custody_in_a_replaced_epoch() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    let rec = persists(&h.heard(&d.announce())).pop().unwrap();
    // Member sync saved E2; the outbox record still names E1.
    h.epochs.push((D1, E2));
    let out = h.restart(&[rec]);
    assert!(
        !states(&out)
            .iter()
            .any(|s| matches!(s, OutboxState::Stored(_)))
    );
    assert_ne!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[test]
fn attempt_values_are_never_reused_after_restart() {
    let (mut h, mut d, _, out) = checking_setup();
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(attempt_of(&resends(&out)[0]), 1);
    // Attempt 1 was persisted before it went out.
    let rec = persists(&out).pop().expect("record before the resend");
    let id = h.ob.messages[0].id;
    h.restart(&[rec]);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    let (req, _, _) = d.check_in(&out).unwrap();
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.len(), 2, "only the values sent: 1 and 0");
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    let r = resends(&out);
    assert_eq!(attempt_of(&r[0]), 2, "last value sent plus one");
    // That value was persisted before it went out.
    let p = out
        .iter()
        .position(|o| matches!(o, OutboxOutput::Persist { .. }))
        .expect("record before the resend");
    let t = out
        .iter()
        .position(|o| matches!(o, OutboxOutput::Transmit { raw, .. } if raw[0] == 0x1a))
        .unwrap();
    assert!(p < t);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
}

#[test]
fn confirmed_resend_count_survives_restart() {
    let (mut h, mut d, id, mut out) = checking_setup();
    let mut last = Vec::new();
    for _ in 0..2 {
        let st = d.answer(&out, StatusCode::Done).unwrap();
        let o = h.heard(&st);
        let r = resends(&o);
        last = persists(&h.heard(&pass_on(&r[0])));
        out = next_check(&mut h, &d);
    }
    assert_eq!(last.len(), 1, "each confirmation is recorded");
    h.restart(&last);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(not_storing(&out), vec![D1]);
    assert!(resends(&out).is_empty(), "no third resend after a restart");
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
}

#[test]
fn one_way_link_keeps_checks_near_the_backoff_rate() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let (id, _) = h.send("hello");
    let mut checks = 0;
    let mut held = false;
    let mut events = 0;
    for _ in 0..48 {
        let out = h.advance(30 * MIN);
        checks += out
            .iter()
            .filter(|o| d.check_in(core::slice::from_ref(o)).is_some())
            .count();
        events += states(&out).len();
        held |= h.ob.state(&id) == Some(OutboxState::Held);
        // The depot is heard but never hears the outbox.
        let out = h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
        events += states(&out).len();
    }
    assert!(held, "reaches Held");
    assert!(checks <= 32, "{checks} checks in 24 h");
    assert!(events <= 64, "{events} state events in 24 h");
}

#[test]
fn held_past_keep_max_stays_held() {
    let t = OutboxTimers {
        keep_max: 10 * MIN,
        ..OutboxTimers::default()
    };
    let mut h = H::with_timers(&[D1], t);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, _) = h.send("hello");
    h.advance(t.check0 + t.no_depot_wait);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    for _ in 0..3 {
        let out = h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
        assert!(states(&out).is_empty());
    }
}

#[test]
fn user_discard_frees_the_outbox() {
    let mut h = H::new(&[D1]);
    h.invite(&[D1], 0, WALL0 - 1);
    let mut ids = Vec::new();
    for i in 0..MAX_MESSAGES {
        ids.push(h.send(&alloc::format!("m{i}")).0);
    }
    assert!(matches!(
        h.input(OutboxInput::Send { text: "x" })[0],
        OutboxOutput::Refused {
            reason: Refusal::Full
        }
    ));
    let out = h.input(OutboxInput::Discard { message: ids[0] });
    assert_eq!(states(&out), vec![OutboxState::Discarded]);
    assert_eq!(persists(&out), vec![Vec::<u8>::new()]);
    assert!(matches!(
        h.input(OutboxInput::Send { text: "x" })[0],
        OutboxOutput::State {
            state: OutboxState::Queued,
            ..
        }
    ));
}

#[test]
fn discard_never_drops_a_stored_copy() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    h.heard(&d.announce());
    assert!(h.input(OutboxInput::Discard { message: id }).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[test]
fn invite_region_scopes_the_flood() {
    let mut h = H::new(&[D1]);
    let key = crate::identity::region_key("#test-run").unwrap();
    h.input(OutboxInput::InviteChanged {
        terms: InviteTerms {
            depots: &[D1],
            valid_from: 0,
            valid_until: u32::MAX,
            region: Some(key),
        },
    });
    let (_, out) = h.send("hello");
    let f = grp(&out);
    assert_eq!(f.len(), 1);
    let Route::ScopedFlood { codes } = f[0].route else {
        panic!("scoped flood expected")
    };
    assert_eq!(codes, [transport_code(&key, PT_GRP_DATA, &f[0].payload), 0]);
    let OutboxOutput::Transmit { raw, .. } = out.last().unwrap() else {
        panic!()
    };
    assert_eq!(raw[0], 0x18);
    assert_eq!(raw[5], 0x40);
}

#[cfg(feature = "raptorq")]
#[test]
fn restarted_long_message_checks_only_values_sent() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let text: String = core::iter::repeat_n('z', 300).collect();
    let (id, out) = h.send(&text);
    d.store(&out);
    let mut recs = persists(&out);
    for _ in 0..3 {
        // The host keeps the newest record: the first restart marks the
        // second flood in it.
        if let Some(r) = persists(&h.restart(&recs)).pop() {
            recs = vec![r];
        }
    }
    h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    let out = next_check(&mut h, &d);
    let (req, _, _) = d.check_in(&out).unwrap();
    let Op::Check { hashes } = &req.op else {
        panic!()
    };
    assert_eq!(hashes.len(), 5, "attempt 0 of each piece");
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert!(resends(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[test]
fn held_with_attempts_used_up_checks_at_most_once_per_check_max() {
    let (mut h, d, id, mut out) = checking_setup();
    loop {
        let st = d.answer(&out, StatusCode::Done).unwrap();
        h.heard(&st);
        if h.ob.state(&id) != Some(OutboxState::Checking) {
            break;
        }
        out = next_check(&mut h, &d);
    }
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    let mut d = d;
    let mut checks = 0;
    let mut events = 0;
    // Announcements a minute apart for 4 hours; the depot answers each check.
    for _ in 0..240 {
        let mut o = h.advance(MIN);
        o.extend(h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[])));
        o.extend(h.tick());
        events += states(&o).len();
        if let Some(st) = d.answer(&o, StatusCode::Done) {
            checks += 1;
            events += states(&h.heard(&st)).len();
        }
    }
    assert!(checks <= 8, "{checks} checks in 4 h");
    assert!(events <= 16, "{events} state events in 4 h");
}

// ---- Channel view fed by the outbox ----

mod view_feed {
    use super::*;
    use crate::view::{ChannelView, ViewItem};

    fn feed(v: &mut ChannelView, out: &[OutboxOutput]) {
        for o in out {
            v.apply(o);
        }
    }

    /// Sends a text and puts it in the view as queued.
    fn send(h: &mut H, v: &mut ChannelView, text: &str) -> (MessageId, Vec<OutboxOutput>) {
        let (id, out) = h.send(text);
        v.insert_own(&id, h.wall(), text, h.wall());
        feed(v, &out);
        (id, out)
    }

    fn shown(v: &ChannelView) -> Option<OutboxState> {
        v.items().into_iter().find_map(|i| match i {
            ViewItem::Message { state, .. } => state,
            _ => None,
        })
    }

    #[test]
    fn queued_sent_stored_then_kept_max_retired() {
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let mut d = Depot::new(D1, E1);
        h.confirm(D1, E1);
        let (_, out) = send(&mut h, &mut v, "hello");
        assert_eq!(shown(&v), Some(OutboxState::Queued));
        d.store(&out);
        let f = floods(&out);
        feed(&mut v, &h.heard(&echo(&f[0])));
        assert_eq!(shown(&v), Some(OutboxState::Sent));
        feed(&mut v, &h.heard(&d.announce()));
        assert_eq!(shown(&v), Some(OutboxState::Stored(1)));
        feed(&mut v, &h.advance(h.timers.keep_max));
        assert_eq!(shown(&v), Some(OutboxState::Retired { expired: false }));
        assert!(h.ob.is_empty());
    }

    #[test]
    fn no_echo_no_depot_timer_fired_view_shows_queued() {
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let mut d = Depot::new(D1, E1);
        h.confirm(D1, E1);
        h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
        let (_, out) = send(&mut h, &mut v, "hello");
        let f = floods(&out);
        let out = h.advance(h.timers.check0);
        assert!(d.check_in(&out).is_some(), "the internal check still runs");
        feed(&mut v, &out);
        assert_eq!(shown(&v), Some(OutboxState::Queued));
        // The echo arrives: shown as sent (Checking, since a check is out).
        feed(&mut v, &h.heard(&echo(&f[0])));
        assert_eq!(shown(&v), Some(OutboxState::Checking));
    }

    #[test]
    fn echo_view_shows_sent() {
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let (_, out) = send(&mut h, &mut v, "hello");
        let f = floods(&out);
        feed(&mut v, &h.advance(h.timers.check0 - 1));
        assert_eq!(shown(&v), Some(OutboxState::Queued));
        feed(&mut v, &h.heard(&echo(&f[0])));
        assert_eq!(shown(&v), Some(OutboxState::Sent));
    }

    #[test]
    fn transmit_report_view_shows_sent() {
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let (_, out) = send(&mut h, &mut v, "hello");
        let f = floods(&out);
        let handle = handle_of(&out, &f[0]);
        feed(&mut v, &h.input(OutboxInput::Transmitted { handle }));
        assert_eq!(shown(&v), Some(OutboxState::Sent));
    }

    #[test]
    fn depot_listing_after_timer_view_shows_stored() {
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let mut d = Depot::new(D1, E1);
        h.confirm(D1, E1);
        let (_, out) = send(&mut h, &mut v, "hello");
        d.store(&out);
        feed(&mut v, &h.advance(h.timers.check0));
        assert_eq!(shown(&v), Some(OutboxState::Queued));
        feed(&mut v, &h.heard(&d.announce()));
        assert_eq!(shown(&v), Some(OutboxState::Stored(1)));
    }

    #[test]
    fn restart_keeps_confirmed_sent() {
        let mut h = H::new(&[D1]);
        let (id, out) = h.send("hello");
        let f = floods(&out);
        let out = h.heard(&echo(&f[0]));
        let recs = persists(&out);
        assert_eq!(recs.len(), 1, "confirmation persisted once");
        let out = h.restart(&recs);
        assert_eq!(states(&out), vec![OutboxState::Sent]);
        assert_eq!(h.ob.state(&id), Some(OutboxState::Sent));
    }

    #[test]
    fn waiting_then_held_then_discarded() {
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let (id, out) = send(&mut h, &mut v, "hello");
        feed(&mut v, &h.heard(&echo(&floods(&out)[0])));
        feed(&mut v, &h.advance(h.timers.check0));
        assert_eq!(shown(&v), Some(OutboxState::Waiting));
        feed(&mut v, &h.advance(h.timers.no_depot_wait));
        assert_eq!(shown(&v), Some(OutboxState::Held));
        feed(&mut v, &h.input(OutboxInput::Discard { message: id }));
        assert_eq!(h.ob.state(&id), None);
        assert_eq!(shown(&v), Some(OutboxState::Discarded));
    }

    #[test]
    fn restart_keeps_stored_and_discard_survives() {
        let (mut h, _, _, id) = stored_at_both();
        let mut v = ChannelView::new();
        v.insert_own(&id, h.wall(), "hello", h.wall());
        v.set_state(&id, Some(OutboxState::Stored(2)));
        let value = encode_record(&h.ob.messages[0].clone());
        feed(&mut v, &h.restart(&[value]));
        assert_eq!(shown(&v), Some(OutboxState::Stored(2)));
        // Discard is only refused for Stored, so use a held one.
        let mut h = H::new(&[D1]);
        let mut v = ChannelView::new();
        let (id, _) = send(&mut h, &mut v, "x");
        feed(&mut v, &h.advance(h.timers.check0 + h.timers.no_depot_wait));
        feed(&mut v, &h.input(OutboxInput::Discard { message: id }));
        feed(&mut v, &h.restart(&[]));
        assert_eq!(shown(&v), Some(OutboxState::Discarded));
    }

    #[test]
    fn evicted_everywhere_is_shown_expired() {
        let (mut h, mut d1, mut d2, id) = stored_at_both();
        let mut v = ChannelView::new();
        v.insert_own(&id, h.wall(), "hello", h.wall());
        v.set_state(&id, Some(OutboxState::Stored(2)));
        h.advance(3 * 60 * MIN);
        d1.oldest_age = 6;
        let out = h.heard(&d1.announce_via(&empty_path(), &empty_path(), &[]));
        d1.held.clear();
        let st = d1.answer(&out, StatusCode::Done).unwrap();
        feed(&mut v, &h.heard(&st));
        d2.oldest_age = 6;
        let out = h.heard(&d2.announce_via(&empty_path(), &empty_path(), &[]));
        let st = d2.answer(&out, StatusCode::Done).unwrap();
        feed(&mut v, &h.heard(&st));
        assert_eq!(shown(&v), Some(OutboxState::Stored(1)));
        h.advance(h.timers.check_max);
        let out = h.heard(&d2.announce_via(&empty_path(), &empty_path(), &[]));
        d2.held.clear();
        let st = d2.answer(&out, StatusCode::Done).unwrap();
        feed(&mut v, &h.heard(&st));
        assert_eq!(shown(&v), Some(OutboxState::Retired { expired: true }));
    }
}

// ---- room for new messages (meshkeep-spec#231) ----

fn storing(out: &[OutboxOutput]) -> Vec<DepotId> {
    out.iter()
        .filter_map(|o| match o {
            OutboxOutput::DepotStoring { depot } => Some(*depot),
            _ => None,
        })
        .collect()
}

#[test]
fn a_full_outbox_drops_its_oldest_stored_copy_for_a_new_message() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let mut ids = Vec::new();
    for i in 0..MAX_MESSAGES {
        let (id, out) = h.send(&alloc::format!("m{i}"));
        d.store(&out);
        ids.push(id);
        h.now += 1000;
    }
    // The depot lists them all but the last: 31 Stored, one not.
    d.held.pop();
    for chunk in d.held.clone().chunks(16) {
        let p: Vec<Prefix> = chunk.iter().map(|h| h.prefix()).collect();
        h.heard(&d.announce_via(&empty_path(), &empty_path(), &p));
    }
    assert_eq!(h.ob.state(&ids[0]), Some(OutboxState::Stored(1)));
    assert_ne!(h.ob.state(&ids[31]), Some(OutboxState::Stored(1)));
    assert_eq!(h.ob.len(), MAX_MESSAGES);
    // The next send is taken: the oldest Stored copy gives way.
    let out = h.input(OutboxInput::Send { text: "one more" });
    assert!(
        !out.iter()
            .any(|o| matches!(o, OutboxOutput::Refused { .. }))
    );
    assert!(out.contains(&OutboxOutput::State {
        message: ids[0],
        state: OutboxState::Retired { expired: false },
    }));
    assert!(out.contains(&OutboxOutput::Persist {
        message: ids[0],
        value: Vec::new(),
    }));
    assert_eq!(h.ob.state(&ids[0]), None);
    assert_eq!(h.ob.state(&ids[1]), Some(OutboxState::Stored(1)));
    assert!(
        h.ob.state(&ids[31]).is_some(),
        "an unstored message is kept"
    );
    assert_eq!(h.ob.len(), MAX_MESSAGES);
    assert_eq!(floods(&out).len(), 1);
}

#[test]
fn a_full_outbox_with_nothing_stored_refuses() {
    // No message is dropped before it is Stored, whatever its state.
    let mut h = H::new(&[D1]);
    let mut ids = Vec::new();
    for i in 0..MAX_MESSAGES {
        ids.push(h.send(&alloc::format!("m{i}")).0);
    }
    let out = h.input(OutboxInput::Send { text: "one more" });
    assert_eq!(
        out,
        vec![OutboxOutput::Refused {
            reason: Refusal::Full
        }]
    );
    assert!(ids.iter().all(|id| h.ob.state(id).is_some()));
}

// ---- the not-storing mark clears on evidence (meshkeep-spec#234) ----

#[test]
fn an_announcement_from_the_depot_withdraws_the_mark_and_resends_start_again() {
    let (mut h, mut d, id, out) = checking_setup();
    let out = two_confirmed(&mut h, &d, out);
    assert_eq!(not_storing(&out), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // The depot announces something else: it is storing.
    let out = h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[Prefix([9; 4])]));
    assert_eq!(storing(&out), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
    // The message is checked and resent again, and two more confirmed
    // resends that do not take can mark the depot again.
    let out = next_check(&mut h, &d);
    let out = two_confirmed(&mut h, &d, out);
    assert_eq!(not_storing(&out), vec![D1]);
}

#[test]
fn the_mark_lapses_after_check_max_and_the_notice_stays_until_the_depot_holds_something() {
    let (mut h, d, id, out) = checking_setup();
    let out = two_confirmed(&mut h, &d, out);
    assert_eq!(not_storing(&out), vec![D1]);
    let marked = h.now;
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    let out = h.run_until(marked + h.timers.check_max - 1);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    assert!(storing(&out).is_empty());
    assert_eq!(h.ob.next_deadline(), Some(marked + h.timers.check_max));
    // The mark lapses: the depot is tried again, with nothing said.
    let out = h.run_until(marked + h.timers.check_max);
    assert!(storing(&out).is_empty() && not_storing(&out).is_empty());
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
    // Two more resends fail: marked again, and the notice is not repeated.
    let out = next_check(&mut h, &d);
    let out = two_confirmed(&mut h, &d, out);
    assert!(not_storing(&out).is_empty(), "already shown");
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // After the next lapse the resend takes: the notice is withdrawn.
    let marked = h.now;
    h.run_until(marked + h.timers.check_max);
    let out = next_check(&mut h, &d);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(resends(&out).len(), 1);
    let mut d = d;
    d.store(&out);
    let out = next_check(&mut h, &d);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    let out = h.heard(&st);
    assert_eq!(storing(&out), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

#[test]
fn a_send_refused_for_a_spent_stream_costs_no_stored_copy() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let mut ids = Vec::new();
    for i in 0..MAX_MESSAGES {
        let (id, out) = h.send(&alloc::format!("m{i}"));
        d.store(&out);
        ids.push(id);
    }
    for chunk in d.held.clone().chunks(16) {
        let p: Vec<Prefix> = chunk.iter().map(|h| h.prefix()).collect();
        h.heard(&d.announce_via(&empty_path(), &empty_path(), &p));
    }
    h.ob.stream.next_sequence = u32::MAX;
    let out = h.input(OutboxInput::Send { text: "one more" });
    assert_eq!(
        out,
        vec![OutboxOutput::Refused {
            reason: Refusal::StreamSpent
        }]
    );
    assert!(
        ids.iter()
            .all(|id| h.ob.state(id) == Some(OutboxState::Stored(1)))
    );
}

#[test]
fn a_code_3_mark_is_withdrawn_when_the_depot_announces_again() {
    let (mut h, mut d, id, out) = checking_setup();
    let st = d.answer(&out, StatusCode::NotStoring).unwrap();
    assert_eq!(not_storing(&h.heard(&st)), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Held));
    // A stuck depot announces nothing, so an announcement means it recovered.
    let out = h.heard(&d.announce_via(&two_hop(0x70), &empty_path(), &[]));
    assert_eq!(storing(&out), vec![D1]);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Checking));
}

#[test]
fn an_announcement_heard_before_its_epoch_is_confirmed_counts_once_it_is() {
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    let (id, out) = h.send("hello");
    d.store(&out);
    // Heard in an epoch not yet confirmed: nothing changes.
    assert!(states(&h.heard(&d.announce())).is_empty());
    assert_ne!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    // Member sync confirms that epoch: what the announcement listed is taken.
    let out = h.confirm(D1, E1);
    assert!(states(&out).contains(&OutboxState::Stored(1)));
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
    // An announcement of another epoch is dropped when a different one is
    // confirmed.
    let mut h = H::new(&[D1]);
    let (id, out) = h.send("hello");
    let mut d = Depot::new(D1, E1);
    d.store(&out);
    h.heard(&d.announce());
    h.confirm(D1, E2);
    assert_ne!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

// ---- a smaller capacity (spec #343: the nRF52 companions hold 4) ----

#[test]
fn a_small_capacity_gives_way_and_refuses_as_the_full_outbox_does() {
    let mut h = H::new(&[D1]);
    h.ob.set_capacity(4);
    assert_eq!(h.ob.capacity(), 4);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let mut ids = Vec::new();
    for i in 0..4 {
        let (id, out) = h.send(&alloc::format!("m{i}"));
        d.store(&out);
        ids.push(id);
        h.now += 1000;
    }
    // Nothing Stored yet: the fifth is refused and nothing is dropped.
    let out = h.input(OutboxInput::Send { text: "five" });
    assert!(out.contains(&OutboxOutput::Refused {
        reason: Refusal::Full
    }));
    assert_eq!(h.ob.len(), 4);
    // Stored: the oldest Stored copy gives way, and the outbox never grows
    // past its capacity.
    let p: Vec<Prefix> = d.held.iter().map(|x| x.prefix()).collect();
    h.heard(&d.announce_via(&empty_path(), &empty_path(), &p));
    assert_eq!(h.ob.state(&ids[0]), Some(OutboxState::Stored(1)));
    let out = h.input(OutboxInput::Send { text: "five again" });
    assert!(
        !out.iter()
            .any(|o| matches!(o, OutboxOutput::Refused { .. }))
    );
    assert_eq!(h.ob.state(&ids[0]), None);
    assert_eq!(h.ob.len(), 4);
}

#[test]
fn restore_past_a_smaller_capacity_keeps_unstored_and_drops_stored_copies() {
    // A board whose capacity shrank: 4 records, room for 2.
    let mut h = H::new(&[D1]);
    let mut d = Depot::new(D1, E1);
    h.confirm(D1, E1);
    let mut ids = Vec::new();
    // The newest record of each message, as the host keeps it.
    let mut latest: Vec<(MessageId, Vec<u8>)> = Vec::new();
    let mut keep = |out: &[OutboxOutput]| {
        for o in out {
            if let OutboxOutput::Persist { message, value } = o {
                latest.retain(|(m, _)| m != message);
                latest.push((*message, value.clone()));
            }
        }
    };
    for i in 0..4 {
        let (id, out) = h.send(&alloc::format!("m{i}"));
        keep(&out);
        d.store(&out);
        ids.push(id);
        h.now += 1000;
    }
    // The first two Stored, the last two not.
    let p: Vec<Prefix> = d.held[..2].iter().map(|x| x.prefix()).collect();
    let out = h.heard(&d.announce_via(&empty_path(), &empty_path(), &p));
    keep(&out);
    assert_eq!(h.ob.state(&ids[0]), Some(OutboxState::Stored(1)));
    assert_ne!(h.ob.state(&ids[3]), Some(OutboxState::Stored(1)));
    let records: Vec<Vec<u8>> = ids
        .iter()
        .map(|id| latest.iter().find(|(m, _)| m == id).unwrap().1.clone())
        .collect();
    let mut small = H::new(&[D1]);
    small.ob.set_capacity(2);
    let mut dropped = Vec::new();
    let mut kept = Vec::new();
    for r in &records {
        let r = small.ob.restore_bounded(r).unwrap();
        assert!(r.left.is_none());
        kept.extend(r.kept);
        dropped.extend(r.dropped);
    }
    assert_eq!(small.ob.len(), 2);
    // The unstored ones are kept; both Stored copies gave way.
    assert!(kept.contains(&ids[2]) && kept.contains(&ids[3]));
    assert!(dropped.contains(&ids[0]) && dropped.contains(&ids[1]));
}

#[test]
fn restore_past_a_smaller_capacity_leaves_unstored_records_on_disk() {
    // A board whose capacity shrank while four messages were all unstored:
    // none may be dropped for room (ADR 0037).
    let mut h = H::new(&[D1]);
    let mut latest: Vec<(MessageId, Vec<u8>)> = Vec::new();
    for i in 0..4 {
        let (id, out) = h.send(&alloc::format!("un{i}"));
        for o in &out {
            if let OutboxOutput::Persist { message, value } = o
                && !value.is_empty()
            {
                latest.retain(|(m, _)| m != message);
                latest.push((*message, value.clone()));
            }
        }
        assert!(h.ob.state(&id) != Some(OutboxState::Stored(1)));
        h.now += 1000;
    }
    let records: Vec<Vec<u8>> = latest.iter().map(|(_, v)| v.clone()).collect();
    assert_eq!(records.len(), 4);
    let mut small = H::new(&[D1]);
    small.ob.set_capacity(2);
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    let mut left = Vec::new();
    for r in &records {
        let out = small.ob.restore_bounded(r).unwrap();
        kept.extend(out.kept);
        dropped.extend(out.dropped);
        left.extend(out.left);
    }
    assert_eq!(small.ob.len(), 2);
    assert!(dropped.is_empty(), "an unstored message was dropped");
    assert_eq!(kept.len(), 2);
    assert_eq!(left.len(), 2);
}

#[test]
fn a_send_sweeps_retired_entries_before_taking_room() {
    let mut h = H::new(&[D1]);
    h.ob.set_capacity(4);
    let mut ids = Vec::new();
    for i in 0..4 {
        let (id, _) = h.send(&alloc::format!("m{i}"));
        ids.push(id);
    }
    assert_eq!(h.ob.len(), 4);
    h.input(OutboxInput::Discard { message: ids[1] });
    let (id, out) = h.send("after discard");
    assert!(
        out.iter()
            .any(|o| matches!(o, OutboxOutput::State { message, state: OutboxState::Queued } if *message == id))
    );
    assert_eq!(h.ob.len(), 4, "retired entry was not swept before push");
    assert_eq!(h.ob.messages.capacity(), 4);
    assert_eq!(h.ob.state(&ids[1]), None);
}

#[test]
fn a_lost_held_stamp_try_is_rearmed_by_a_lower_status_and_the_message_is_stored() {
    // The held time aged past 2 hours while the depot was unreachable. Its
    // one held-stamp try is lost on air, then a stamp of 0 gets a code 1
    // status in the same epoch with a lower depot time (a restored depot).
    // Without re-arming the try the member keeps stamping 0; with it, the
    // held value is tried again, the depot takes a new epoch, and the
    // message reaches Stored.
    let (mut h, mut d, out) = timed_setup(5000);
    let id =
        h.ob.messages()
            .next()
            .map(|m| m.id)
            .unwrap_or_else(|| panic!("a message"));
    let learned = h.now - h.timers.check0;
    let mut out = out;
    while h.now <= learned + 2 * 3_600_000 {
        over_limit_at_zero(&mut h, &out);
        out = next_check(&mut h, &d);
    }
    // First over 2 hours old: the held 5000, lost on air (never answered).
    let (req, _, _) = d.check_in(&out).unwrap();
    assert_eq!(req.depot_time, 5000);
    out = next_check(&mut h, &d);
    // Then 0, answered by the restored depot at a lower time in E1.
    let (req, epoch, _) = d.check_in(&out).unwrap();
    assert_eq!(req.depot_time, 0);
    assert_eq!(epoch, E1);
    d.time = 4000;
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    // The status re-arms the try: the resent check carries the held value.
    let (req, epoch, _) = d.check_in(&out).expect("resent at once");
    assert_eq!(req.depot_time, 5000);
    assert_eq!(epoch, E1);

    // That check reaches the restored depot and makes it take a new epoch.
    // Member sync confirms E2 (clock 4100, empty store); the outbox
    // re-supplies the message and it reaches Stored.
    let mut d2 = Depot::new(D1, E2);
    d2.time = 4100;
    let mut out = h.confirm(D1, E2);
    let mut stored = h.ob.state(&id) == Some(OutboxState::Stored(1));
    for _ in 0..8 {
        if stored {
            break;
        }
        d2.store(&out);
        if d2.check_in(&out).is_some() {
            let st = d2.answer(&out, StatusCode::Done).unwrap();
            out = h.heard(&st);
        } else {
            out = next_check(&mut h, &d2);
        }
        stored = h.ob.state(&id) == Some(OutboxState::Stored(1));
    }
    assert!(stored, "not Stored: {:?}", h.ob.state(&id));
}

#[test]
fn a_held_time_the_depot_finds_over_24_hours_old_is_dropped_once_then_the_message_is_stored() {
    // The depot's running time moves on faster than the member's clock (each
    // start adds minutes, the member's clock may stop in sleep), so a stamp
    // the member holds as 3 hours old is over 24 hours old to the depot,
    // which drops it with no status. Stamped 0 it answers, and the member
    // takes the fresh time.
    let (mut h, mut d, out) = timed_setup(5000);
    let id =
        h.ob.messages()
            .next()
            .map(|m| m.id)
            .unwrap_or_else(|| panic!("a message"));
    let learned = h.now - h.timers.check0;
    d.held.push(match &d.check_in(&out).unwrap().0.op {
        Op::Check { hashes } => hashes[0],
        _ => panic!("not a check"),
    });
    d.time = 90_000;
    let mut out = out;
    // Two hours of unanswered requests, the depot unreachable.
    while h.now <= learned + 2 * 3_600_000 {
        over_limit_at_zero(&mut h, &out);
        out = next_check(&mut h, &d);
    }
    // First over 2 hours old: the held 5000, which this depot drops.
    let (req, _, _) = d.check_in(&out).unwrap();
    assert_eq!(req.depot_time, 5000);
    out = next_check(&mut h, &d);
    // Then 0, which it answers with the fresh time.
    let (req, _, _) = d.check_in(&out).unwrap();
    assert_eq!(req.depot_time, 0);
    let st = d.answer(&out, StatusCode::Stale).unwrap();
    let out = h.heard(&st);
    let (req, _, _) = d.check_in(&out).expect("resent with a fresh tag");
    assert_eq!(req.depot_time, 90_000);
    let st = d.answer(&out, StatusCode::Done).unwrap();
    h.heard(&st);
    assert_eq!(h.ob.state(&id), Some(OutboxState::Stored(1)));
}

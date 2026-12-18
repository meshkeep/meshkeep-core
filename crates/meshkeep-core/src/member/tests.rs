//! Scenario tests on a fake clock: durability ordering, failed writes,
//! restart from records and the routing between the machines.

extern crate std;

use super::*;
use alloc::vec;

use crate::identity::content_hash;
use crate::keys::ChannelSecret;
use crate::link::{self, Announce, LinkHeader, LinkKind, List, Op, Request};
use crate::raw::{PT_RAW_CUSTOM, Route};
use crate::record::RecordHeader;
use crate::types::Prefix;

const D1: DepotId = DepotId([0xd1, 1, 1, 1]);
const D2: DepotId = DepotId([0xd2, 2, 2, 2]);
const E1: StoreEpoch = StoreEpoch(0x1111);
const PREFIX: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
const OTHER: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
const WALL0: u32 = 1_800_000_000;
const S: Millis = 1000;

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

/// The host side: a clock, a record store, the events and packets seen.
struct H {
    m: Member,
    rng: Xorshift,
    mono: Millis,
    store: BTreeMap<RecordKey, Vec<u8>>,
    events: Vec<MemberEvent>,
    sent: Vec<RawPacket>,
    /// Every output in order, as `P` (persist) or `E` (event).
    trace: Vec<char>,
}

impl H {
    fn new(depots: &[DepotId]) -> Self {
        let mut h = Self::fresh(depots, 0x5eed_0001_d00d_beef);
        h.start();
        h.drain_ok();
        h
    }

    fn fresh(depots: &[DepotId], seed: u64) -> Self {
        let cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(depots));
        Self::fresh_with(cfg, seed)
    }

    fn fresh_with(cfg: MemberConfig, seed: u64) -> Self {
        Self {
            m: Member::new(cfg),
            rng: Xorshift(seed),
            mono: 1_000,
            store: BTreeMap::new(),
            events: Vec::new(),
            sent: Vec::new(),
            trace: Vec::new(),
        }
    }

    fn now(&self) -> Now {
        Now::new(self.mono, Some(WALL0 + (self.mono / 1000) as u32))
    }

    fn start(&mut self) {
        let now = self.now();
        self.m.start(now, &mut self.rng).unwrap();
    }

    /// Restart: a new member restored from the store.
    fn restart(&mut self, depots: &[DepotId]) {
        let mut next = Self::fresh(depots, 0x1234_5678_9abc_def1);
        next.mono = 500;
        next.store = core::mem::take(&mut self.store);
        for (k, v) in next.store.clone() {
            next.m.restore(&k, &v).unwrap();
        }
        next.start();
        *self = next;
    }

    fn advance(&mut self, ms: Millis) {
        self.mono += ms;
        let now = self.now();
        self.m.tick(now, &mut self.rng);
    }

    /// Takes one output. A `Persist` is returned without an answer.
    fn take(&mut self) -> Option<MemberOutput> {
        let o = self.m.poll_output()?;
        match &o {
            MemberOutput::Persist { .. } => self.trace.push('P'),
            MemberOutput::Event(e) => {
                self.trace.push('E');
                self.events.push(e.clone());
            }
        }
        Some(o)
    }

    fn answer(&mut self, key: RecordKey, value: Vec<u8>, ok: bool) {
        if ok {
            if value.is_empty() {
                self.store.remove(&key);
            } else {
                self.store.insert(key, value);
            }
        }
        let now = self.now();
        self.m.persist_done(now, ok);
    }

    /// Drains outputs, answering each write with `ok(key)`, then takes
    /// every transmit allowed.
    fn drain(&mut self, ok: impl Fn(&RecordKey) -> bool) {
        while let Some(o) = self.take() {
            if let MemberOutput::Persist { key, value } = o {
                let good = ok(&key);
                self.answer(key, value, good);
            }
        }
        self.transmit();
    }

    fn drain_ok(&mut self) {
        self.drain(|_| true);
    }

    fn transmit(&mut self) {
        let now = self.now();
        while let Some(t) = self.m.poll_transmit(now) {
            self.sent.push(RawPacket::decode(&t.raw).unwrap());
        }
    }

    fn send(&mut self, text: &str) -> MessageId {
        let now = self.now();
        self.m.send(now, text, &mut self.rng).unwrap().unwrap()
    }

    fn rx(&mut self, raw: &RawPacket) {
        let now = self.now();
        let b = raw.encode().unwrap();
        assert!(self.m.on_rx(now, &b, &mut self.rng));
    }

    fn floods(&self) -> Vec<RawPacket> {
        self.sent
            .iter()
            .filter(|p| p.payload_type == PT_GRP_DATA && p.route == Route::Flood)
            .cloned()
            .collect()
    }

    fn requests(&self) -> Vec<RawPacket> {
        self.sent
            .iter()
            .filter(|p| p.payload_type == PT_RAW_CUSTOM)
            .cloned()
            .collect()
    }

    fn has(&self, e: &MemberEvent) -> bool {
        self.events.contains(e)
    }
}

fn echo(p: &RawPacket) -> RawPacket {
    RawPacket {
        route: Route::Flood,
        payload_type: p.payload_type,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload: p.payload.clone(),
    }
}

/// A zero-hop announcement from `depot` in epoch E1 listing nothing.
fn announce(depot: DepotId, counter: u32) -> RawPacket {
    let ann = Announce {
        depot_time: 5100,
        oldest_age: 0,
        held: 0,
        newest_index: 0,
        fingerprint: 0,
        via: empty_path(),
        prefixes: heapless::Vec::new(),
    };
    let hdr = LinkHeader {
        kind: LinkKind::Announce,
        depot,
        epoch: E1,
        n: counter.to_le_bytes(),
    };
    let payload = link::seal(&keys().link(depot), &hdr, 0, &ann.encode_body(), true, 0).unwrap();
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: empty_path(),
        payload: payload.iter().copied().collect(),
    }
}

fn text_from(prefix: [u8; 4], seq: u32, text: &str) -> RawPacket {
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: prefix,
        sender_epoch: 0x0102,
        sequence: seq,
        timestamp: WALL0,
    };
    let content = Content::Text(heapless::String::try_from(text).unwrap());
    let rec = record::build(&keys(), &hdr, &content).unwrap();
    let payload = channel::seal(&keys(), &rec).unwrap();
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload: payload.iter().copied().collect(),
    }
}

#[test]
fn first_start_persists_a_new_stream() {
    let h = H::new(&[D1]);
    assert!(h.store.contains_key(&RecordKey::stream()));
    assert_eq!(h.store[&RecordKey::stream()].len(), 7);
}

#[test]
fn a_send_floods_once_every_record_is_durable() {
    let mut h = H::new(&[D1]);
    let ts = h.now().wall();
    let id = h.send("hello");
    h.drain_ok();
    assert_eq!(h.floods().len(), 1);
    assert!(h.store.contains_key(&RecordKey::message(&id)));
    assert!(h.has(&MemberEvent::Queued {
        message: id,
        sender_ts: ts,
        text: "hello".into(),
    }));
    assert!(h.has(&MemberEvent::State {
        message: id,
        state: OutboxState::Queued,
    }));
    let items = h.m.view().items();
    assert!(matches!(
        &items[..],
        [crate::view::ViewItem::Message {
            state: Some(OutboxState::Queued),
            ..
        }]
    ));
}

#[test]
fn events_come_before_the_records_of_a_send() {
    let mut h = H::new(&[D1]);
    h.trace.clear();
    h.send("hello");
    h.drain_ok();
    // Queued, State, then the stream and the message record.
    assert_eq!(h.trace, vec!['E', 'E', 'P', 'P']);
}

#[test]
fn a_persist_acknowledged_late_delays_the_transmit() {
    let mut h = H::new(&[D1]);
    h.send("hello");
    let mut writes = Vec::new();
    loop {
        match h.take() {
            Some(MemberOutput::Persist { key, value }) => {
                // Nothing more is offered while the write is unanswered.
                assert!(h.m.poll_output().is_none());
                assert!(h.m.poll_transmit(h.now()).is_none());
                h.mono += 30 * S;
                assert!(
                    h.m.poll_transmit(h.now()).is_none(),
                    "transmit before durable"
                );
                writes.push(key);
                h.answer(key, value, true);
            }
            Some(MemberOutput::Event(_)) => {}
            None => break,
        }
    }
    assert_eq!(writes.len(), 2);
    h.transmit();
    assert_eq!(h.floods().len(), 1);
}

#[test]
fn a_failed_persist_is_retried_then_faults_with_no_transmit() {
    // CHECK0 is put beyond this test. The outbox has flooded in its own
    // view, so at CHECK0 it would wait with nowhere to ask and seek; each
    // seeking resend rewrites the record, and a newer value is offered at
    // once, not at the retry times checked here. During a storage fault
    // that means a write per seeking resend, and still nothing on air.
    let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&[D1]));
    cfg.outbox_timers.check0 = 3600 * S;
    let mut h = H::fresh_with(cfg, 0x5eed_0001_d00d_beef);
    h.start();
    h.drain_ok();
    let id = h.send("hello");
    let msg = RecordKey::message(&id);
    let not_msg = move |k: &RecordKey| *k != msg;
    h.drain(not_msg);
    assert!(h.sent.is_empty());
    assert!(!h.m.status().storage_fault);
    // Retries after 1 s, 10 s and 60 s, each failing; nothing before due.
    for wait in [S, 10 * S, 60 * S] {
        h.advance(wait - 1);
        h.drain(not_msg);
        assert!(h.m.status().unsaved == 1);
        h.advance(1);
        let mut offered = false;
        while let Some(o) = h.take() {
            if let MemberOutput::Persist { key, value } = o {
                assert_eq!(key, msg);
                offered = true;
                h.answer(key, value, false);
            }
        }
        assert!(offered, "retry after {wait} ms");
        h.transmit();
        assert!(
            h.sent.is_empty(),
            "nothing on air while the record is unsaved"
        );
    }
    assert!(h.m.status().storage_fault);
    assert!(h.has(&MemberEvent::StorageFault));
    // Every 10 minutes from now on; a success clears the fault and sends.
    h.advance(10 * 60 * S - 1);
    h.drain(not_msg);
    assert!(h.sent.is_empty());
    h.advance(1);
    h.drain_ok();
    assert!(!h.m.status().storage_fault);
    assert!(h.has(&MemberEvent::StorageRecovered));
    assert_eq!(h.floods().len(), 1);
    assert!(h.store.contains_key(&msg));
}

/// A seeking resend's new attempt value is in its record before the packet
/// goes: while that write fails, nothing is on air.
#[test]
fn a_seeking_resend_waits_for_its_record() {
    let mut h = H::new(&[D1]);
    let id = h.send("hello");
    let msg = RecordKey::message(&id);
    h.drain_ok();
    assert_eq!(h.floods().len(), 1);
    h.sent.clear();
    // CHECK0 with no depot ever heard: the outbox seeks one zero-hop.
    h.advance(180 * S);
    h.drain(move |k| *k != msg);
    assert!(h.sent.is_empty(), "the record is unsaved");
    h.advance(S);
    h.drain_ok();
    assert_eq!(h.sent.len(), 1);
    let p = &h.sent[0];
    assert_eq!(
        (p.route, p.payload_type, p.path.hops()),
        (Route::Direct, PT_GRP_DATA, 0)
    );
    assert_eq!(crate::channel::open(&keys(), &p.payload).unwrap()[1], 1);
}

#[test]
fn one_failed_write_retried_once_then_sends() {
    let mut h = H::new(&[D1]);
    let id = h.send("hello");
    let msg = RecordKey::message(&id);
    h.drain(move |k| *k != msg);
    assert!(h.floods().is_empty());
    assert_eq!(h.m.next_deadline().map(|t| t <= h.mono + S), Some(true));
    h.advance(S);
    h.drain_ok();
    assert_eq!(h.floods().len(), 1);
    assert!(!h.has(&MemberEvent::StorageFault));
}

#[test]
fn a_newer_value_replaces_a_failed_write_and_keeps_its_place() {
    let mut h = H::new(&[D1]);
    h.send("one");
    let stream = RecordKey::stream();
    h.drain(move |k| *k != stream);
    assert!(h.floods().is_empty());
    // The second send writes the stream again: the failed write is replaced,
    // and neither flood goes until the newer stream is durable.
    h.send("two");
    let mut stream_writes = 0;
    while let Some(o) = h.take() {
        if let MemberOutput::Persist { key, value } = o {
            if key == stream {
                stream_writes += 1;
                assert!(h.m.poll_transmit(h.now()).is_none());
            }
            h.answer(key, value, true);
        }
    }
    assert_eq!(stream_writes, 1);
    assert_eq!(h.m.status().unsaved, 0);
    h.transmit();
    assert_eq!(h.floods().len(), 2);
    // No retry is left over to overwrite the newer stream.
    h.advance(2 * S);
    while let Some(o) = h.take() {
        if let MemberOutput::Persist { key, value } = o {
            assert_ne!(key, stream, "a stale stream retried");
            h.answer(key, value, true);
        }
    }
}

#[test]
fn transmits_that_depend_on_no_unsaved_record_carry_on() {
    let mut h = H::new(&[D1]);
    let id = h.send("hello");
    let msg = RecordKey::message(&id);
    h.drain(move |k| *k != msg);
    assert!(h.sent.is_empty());
    // An announcement from an epoch not yet confirmed makes sync list.
    h.rx(&announce(D1, 1));
    // After FETCH_BACKOFF, 2 to 10 s.
    h.advance(11 * S);
    h.drain(move |k| *k != msg);
    assert_eq!(h.requests().len(), 1, "sync's list goes");
    assert!(h.floods().is_empty(), "the flood waits for its record");
}

#[test]
fn restart_from_records_keeps_the_message_and_never_refloods() {
    let mut h = H::new(&[D1]);
    let id = h.send("hello");
    h.drain_ok();
    assert_eq!(h.floods().len(), 1);
    h.restart(&[D1]);
    h.drain_ok();
    assert_eq!(h.m.outbox_state(&id), Some(OutboxState::Queued));
    assert!(h.has(&MemberEvent::State {
        message: id,
        state: OutboxState::Queued,
    }));
    h.advance(60 * S);
    h.drain_ok();
    assert!(
        h.floods().is_empty(),
        "a restored message is not flooded again"
    );
    // The stream continues past the restored message.
    let id2 = h.send("again");
    assert_eq!(id2.sender_epoch, id.sender_epoch);
    assert_eq!(id2.sequence, id.sequence + 1);
}

#[test]
fn a_new_stream_avoids_the_epochs_of_restored_messages() {
    let seed = 0x5eed_0001_d00d_beef;
    let mut h = H::new(&[D1]);
    let id = h.send("hello");
    h.drain_ok();
    // The stream record is lost; the message record survives. The same seed
    // would draw the message's epoch again.
    h.store.remove(&RecordKey::stream());
    let mut next = H::fresh(&[D1], seed);
    next.store = core::mem::take(&mut h.store);
    for (k, v) in next.store.clone() {
        next.m.restore(&k, &v).unwrap();
    }
    next.start();
    next.drain_ok();
    let id2 = next.send("again");
    assert_ne!(id2.sender_epoch, id.sender_epoch);
}

#[test]
fn restart_keeps_confirmed_epochs_from_sync_records() {
    let mut h = H::new(&[D1]);
    // Store a sync record with E1 confirmed, as member sync writes it.
    let mut rec = vec![1u8];
    rec.extend_from_slice(&D1.0);
    rec.push(1);
    rec.extend_from_slice(&E1.0.to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.push(0);
    rec.extend_from_slice(&0u32.to_le_bytes());
    h.store.insert(RecordKey::sync(D1), rec);
    h.restart(&[D1]);
    assert_eq!(h.m.epochs(D1), vec![E1]);
}

#[test]
fn a_newer_stream_record_refuses_start_and_is_never_overwritten() {
    let mut h = H::fresh(&[D1], 1);
    assert_eq!(
        h.m.restore(&RecordKey::stream(), &[9, 0, 0, 0, 0, 0, 0]),
        Err(Error::UnknownVersion)
    );
    let now = h.now();
    assert_eq!(h.m.start(now, &mut h.rng), Err(Error::UnknownVersion));
    assert!(h.m.poll_output().is_none(), "nothing written");
    assert!(h.m.send(now, "x", &mut h.rng).is_err());
    h.advance(10 * 60 * S);
    assert!(h.m.poll_output().is_none());
    assert!(h.m.poll_transmit(h.now()).is_none());
}

#[test]
fn restart_restores_earlier_messages_on_the_depot() {
    let mut h = H::new(&[D1]);
    // A version 2 sync record with the earlier flag set.
    let mut rec = vec![2u8];
    rec.extend_from_slice(&D1.0);
    rec.push(1);
    rec.extend_from_slice(&E1.0.to_le_bytes());
    rec.extend_from_slice(&100u32.to_le_bytes());
    rec.push(0);
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.push(1);
    h.store.insert(RecordKey::sync(D1), rec);
    h.restart(&[D1]);
    while h.take().is_some() {}
    assert!(h.events.iter().any(|e| matches!(
        e,
        MemberEvent::EarlierOnDepot { depot, earlier: true } if *depot == D1
    )));
    assert_eq!(h.m.view().items()[0], crate::view::ViewItem::EarlierOnDepot);
}

#[test]
fn a_version_1_sync_record_restores_without_the_flag() {
    let mut h = H::new(&[D1]);
    let mut rec = vec![1u8];
    rec.extend_from_slice(&D1.0);
    rec.push(1);
    rec.extend_from_slice(&E1.0.to_le_bytes());
    rec.extend_from_slice(&100u32.to_le_bytes());
    rec.push(0);
    rec.extend_from_slice(&0u32.to_le_bytes());
    h.store.insert(RecordKey::sync(D1), rec);
    h.restart(&[D1]);
    while h.take().is_some() {}
    assert!(
        !h.events
            .iter()
            .any(|e| matches!(e, MemberEvent::EarlierOnDepot { .. }))
    );
}

#[test]
fn a_newer_sync_record_refuses_start_and_is_never_overwritten() {
    let mut h = H::fresh(&[D1], 1);
    let mut rec = vec![9u8];
    rec.extend_from_slice(&D1.0);
    rec.extend_from_slice(&[0; 10]);
    assert_eq!(
        h.m.restore(&RecordKey::sync(D1), &rec),
        Err(Error::UnknownVersion)
    );
    let now = h.now();
    assert_eq!(h.m.start(now, &mut h.rng), Err(Error::UnknownVersion));
    assert!(h.m.poll_output().is_none(), "nothing written");
}

#[test]
fn a_sync_record_for_a_depot_no_longer_pinned_is_deleted() {
    let mut h = H::fresh(&[D1], 1);
    let mut rec = vec![1u8];
    rec.extend_from_slice(&D2.0);
    rec.extend_from_slice(&[0; 10]);
    h.m.restore(&RecordKey::sync(D2), &rec).unwrap();
    h.start();
    let mut deleted = false;
    while let Some(o) = h.take() {
        if let MemberOutput::Persist { key, value } = o {
            if key == RecordKey::sync(D2) {
                deleted = value.is_empty();
            }
            h.answer(key, value, true);
        }
    }
    assert!(deleted);
}

/// Fails `key` until the member is in a storage fault.
fn fault_on(h: &mut H, key: RecordKey) {
    h.drain(move |k| *k != key);
    for wait in [S, 10 * S, 60 * S] {
        h.advance(wait);
        h.drain(move |k| *k != key);
    }
    assert!(h.m.status().storage_fault);
}

#[test]
fn held_transmits_go_as_soon_as_storage_recovers() {
    let mut h = H::new(&[D1]);
    let a = h.send("one");
    let ka = RecordKey::message(&a);
    fault_on(&mut h, ka);
    // B's own records are durable, but its flood waits behind A's record.
    let b = h.send("two");
    h.drain(move |k| *k != ka);
    assert!(h.store.contains_key(&RecordKey::message(&b)));
    assert!(h.floods().is_empty());
    // The next retry succeeds: both floods go in the same drain.
    h.advance(10 * 60 * S);
    h.drain_ok();
    assert_eq!(h.floods().len(), 2);
    assert!(h.has(&MemberEvent::StorageRecovered));
    assert_eq!(h.m.status().unsaved, 0);
    assert!(h.m.poll_transmit(h.now()).is_none());
}

#[test]
fn recovery_waits_for_a_newer_value_of_the_faulted_record() {
    let mut h = H::new(&[D1]);
    let a = h.send("one");
    let ka = RecordKey::message(&a);
    fault_on(&mut h, ka);
    // B's records are queued ahead of A's newer value (the discard's delete),
    // which inherits A's failure count.
    h.send("two");
    let now = h.now();
    h.m.discard(now, a, &mut h.rng).unwrap();
    h.drain(move |k| *k != ka);
    assert!(
        !h.has(&MemberEvent::StorageRecovered),
        "recovered while the faulted record is unsaved"
    );
    assert!(h.m.status().storage_fault);
    h.advance(10 * 60 * S);
    h.drain_ok();
    assert!(h.has(&MemberEvent::StorageRecovered));
    assert!(!h.m.status().storage_fault);
}

#[test]
fn calls_before_start_are_refused_or_ignored() {
    let mut h = H::fresh(&[D1], 1);
    let now = h.now();
    assert!(h.m.send(now, "x", &mut h.rng).is_err());
    assert!(!h.m.on_rx(now, &[0u8; 4], &mut h.rng));
    assert!(h.m.poll_output().is_none());
    assert!(h.m.poll_transmit(now).is_none());
}

#[test]
fn an_echo_moves_the_message_to_sent_in_the_view() {
    let mut h = H::new(&[D1]);
    let id = h.send("hello");
    h.drain_ok();
    let flood = h.floods()[0].clone();
    h.rx(&echo(&flood));
    h.drain_ok();
    assert_eq!(h.m.outbox_state(&id), Some(OutboxState::Sent));
    let items = h.m.view().items();
    assert!(matches!(
        &items[..],
        [crate::view::ViewItem::Message {
            state: Some(OutboxState::Sent),
            ..
        }]
    ));
    // The own echo is not reported as a message from another member.
    assert!(
        !h.events
            .iter()
            .any(|e| matches!(e, MemberEvent::Message { .. }))
    );
}

#[test]
fn messages_from_others_are_reported_once_with_gaps() {
    let mut h = H::new(&[D1]);
    h.rx(&text_from(OTHER, 0, "first"));
    h.drain_ok();
    h.rx(&text_from(OTHER, 0, "first"));
    h.rx(&text_from(OTHER, 2, "third"));
    h.drain_ok();
    let texts: Vec<String> = h
        .events
        .iter()
        .filter_map(|e| match e {
            MemberEvent::Message { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(texts, vec![String::from("first"), String::from("third")]);
    let heard = h
        .events
        .iter()
        .filter(|e| matches!(e, MemberEvent::Heard { .. }))
        .count();
    assert_eq!(heard, 2);
    assert!(h.has(&MemberEvent::Gap {
        stream: (OTHER, 0x0102),
        sequence: 1,
    }));
}

#[test]
fn a_companion_record_is_handled_as_the_packet_on_air() {
    let mut h = H::new(&[D1]);
    let pkt = text_from(OTHER, 0, "via companion");
    let rec = channel::open(&keys(), &pkt.payload).unwrap();
    let now = h.now();
    h.m.on_channel_record(now, &rec, &mut h.rng);
    h.drain_ok();
    assert!(
        h.events
            .iter()
            .any(|e| matches!(e, MemberEvent::Message { text, .. } if text == "via companion"))
    );
}

#[test]
fn replayed_history_fills_the_view_without_events() {
    let mut h = H::new(&[D1]);
    let pkt = text_from(OTHER, 0, "old");
    h.m.replay_heard(&pkt.payload, WALL0);
    assert!(h.m.poll_output().is_none());
    assert_eq!(h.m.view().items().len(), 1);
    // Heard again live, it is not reported a second time.
    h.rx(&pkt);
    h.drain_ok();
    assert!(
        !h.events
            .iter()
            .any(|e| matches!(e, MemberEvent::Heard { .. }))
    );
}

#[test]
fn an_invite_change_drops_and_adds_sync_machines() {
    let mut h = H::new(&[D1]);
    h.store.insert(RecordKey::sync(D1), vec![1]);
    let now = h.now();
    h.m.invite_changed(now, MemberTerms::open(&[D2]), &mut h.rng)
        .unwrap();
    h.drain_ok();
    assert_eq!(h.m.depots(), vec![D2]);
    assert!(!h.store.contains_key(&RecordKey::sync(D1)));
}

#[test]
fn a_refused_send_returns_none_and_reports_why() {
    let mut h = H::new(&[D1]);
    let now = h.now();
    let long: String = core::iter::repeat_n('x', 2000).collect();
    assert_eq!(h.m.send(now, &long, &mut h.rng).unwrap(), None);
    h.drain_ok();
    assert!(h.has(&MemberEvent::Refused {
        reason: Refusal::TooLong
    }));
}

#[test]
fn queues_stay_bounded_when_the_host_never_drains() {
    let mut h = H::new(&[D1]);
    for i in 0..(MAX_OUTPUTS as u32 + 50) {
        h.rx(&text_from(OTHER, i % 30, "x"));
        h.rx(&text_from([i as u8, 9, 9, 9], 0, "y"));
    }
    let st = h.m.status();
    assert!(st.outputs_waiting as usize <= MAX_OUTPUTS);
    assert!(st.events_dropped > 0);
}

fn first_message(h: &H) -> (ReceiveSource, Option<RxMeta>) {
    h.events
        .iter()
        .find_map(|e| match e {
            MemberEvent::Message { source, rx, .. } => Some((*source, *rx)),
            _ => None,
        })
        .expect("a message event")
}

#[test]
fn a_flood_heard_on_air_is_live_with_the_meta_of_that_packet() {
    let mut h = H::new(&[D1]);
    let meta = RxMeta {
        snr_x4: -22,
        rssi: -97,
    };
    let b = text_from(OTHER, 0, "live").encode().unwrap();
    let now = h.now();
    assert!(h.m.on_rx_with(now, &b, Some(meta), &mut h.rng));
    h.drain_ok();
    assert_eq!(first_message(&h), (ReceiveSource::Live, Some(meta)));
}

#[test]
fn a_flood_heard_without_meta_is_live_with_none() {
    let mut h = H::new(&[D1]);
    h.rx(&text_from(OTHER, 0, "live"));
    h.drain_ok();
    assert_eq!(first_message(&h), (ReceiveSource::Live, None));
}

#[test]
fn a_meta_of_a_later_packet_is_not_attached_to_an_earlier_message() {
    let mut h = H::new(&[D1]);
    let first = RxMeta {
        snr_x4: 8,
        rssi: -60,
    };
    let second = RxMeta {
        snr_x4: -40,
        rssi: -110,
    };
    let now = h.now();
    let a = text_from(OTHER, 0, "a").encode().unwrap();
    let b = text_from(OTHER, 1, "b").encode().unwrap();
    h.m.on_rx_with(now, &a, Some(first), &mut h.rng);
    h.m.on_rx_with(now, &b, Some(second), &mut h.rng);
    h.drain_ok();
    let got: Vec<Option<RxMeta>> = h
        .events
        .iter()
        .filter_map(|e| match e {
            MemberEvent::Message { rx, .. } => Some(*rx),
            _ => None,
        })
        .collect();
    assert_eq!(got, vec![Some(first), Some(second)]);
}

#[test]
fn a_companion_record_is_a_companion_queue_message_with_no_meta() {
    let mut h = H::new(&[D1]);
    let pkt = text_from(OTHER, 0, "queued");
    let rec = channel::open(&keys(), &pkt.payload).unwrap();
    let now = h.now();
    h.m.on_channel_record(now, &rec, &mut h.rng);
    h.drain_ok();
    assert_eq!(first_message(&h), (ReceiveSource::CompanionQueue, None));
}

#[test]
fn a_packet_a_depot_delivered_is_a_depot_message_with_no_meta() {
    let mut h = H::new(&[D1]);
    let pkt = text_from(OTHER, 0, "from the depot");
    let now = h.now();
    let payload = pkt.payload.iter().copied().collect();
    h.m.apply_sync(now, D1, vec![SyncOutput::Deliver { payload }], &mut h.rng);
    h.drain_ok();
    assert_eq!(first_message(&h), (ReceiveSource::Depot, None));
}

#[test]
fn depot_observation_on_the_member() {
    let mut h = H::new(&[D1]);
    assert_eq!(h.m.depot_observation(D2), None, "not pinned");
    let o = h.m.depot_observation(D1).unwrap();
    assert_eq!(o.epoch, None);
    assert_eq!(o.last_announce_mono_ms, None);
    // An announce from an epoch not yet confirmed records nothing.
    h.rx(&announce(D1, 1));
    assert_eq!(h.m.depot_observation(D1).unwrap().epoch, None);
    let mut forged = announce(D1, 2);
    let n = forged.payload.len();
    forged.payload[n - 1] ^= 0xff;
    let now = h.now();
    assert!(h.m.on_rx(now, &forged.encode().unwrap(), &mut h.rng));
    assert_eq!(
        h.m.depot_observation(D1).unwrap().last_announce_mono_ms,
        None
    );
}

// ---- sharing the channel (meshkeep-spec#202) ----

#[test]
fn nothing_is_handed_to_the_radio_within_the_turnaround_of_a_packet_heard() {
    let mut h = H::new(&[D1]);
    h.rx(&text_from([9, 9, 9, 9], 0, "busy"));
    let heard = h.mono;
    h.send("hello");
    h.drain_ok();
    assert!(h.floods().is_empty(), "held for the turnaround");
    assert_eq!(h.m.next_deadline(), Some(heard + crate::radio::TURNAROUND));
    h.advance(crate::radio::TURNAROUND - 1);
    h.drain_ok();
    assert!(h.floods().is_empty());
    h.advance(1);
    h.drain_ok();
    assert_eq!(h.floods().len(), 1);
}

// ---- member limits and the radio profile (S03) ----

const SESSION_SEED: u64 = 0x5030_5eed_0000_0003;
const SESSION_DEPOTS: [DepotId; 4] = [
    DepotId([0xd1, 0x00, 0x00, 0x03]),
    DepotId([0xd2, 0x00, 0x00, 0x03]),
    DepotId([0xd3, 0x00, 0x00, 0x03]),
    DepotId([0xd4, 0x00, 0x00, 0x03]),
];
const SESSION_EPOCHS: [StoreEpoch; 4] = [
    StoreEpoch(0x1103),
    StoreEpoch(0x1203),
    StoreEpoch(0x1303),
    StoreEpoch(0x1403),
];

#[test]
fn member_limits_defaults_and_radio_profile() {
    let d = MemberLimits::default();
    assert_eq!(d.view_slots, crate::view::MAX_SLOTS);
    assert_eq!(d.heard, MAX_HEARD);
    assert_eq!(d.known, crate::sync::MAX_KNOWN);
    assert_eq!(d.attempts, crate::sync::MAX_ATTEMPTS);
    assert_eq!(d.lacking, crate::sync::MAX_LACKING);
    assert_eq!(d.long, MAX_LONG);
    let r = MemberLimits::radio();
    assert_eq!(
        (
            r.view_slots,
            r.heard,
            r.known,
            r.attempts,
            r.lacking,
            r.long
        ),
        (0, 256, 256, 256, 64, 2)
    );
}

#[test]
fn radio_view_zero_keeps_no_items_but_messages_gaps_and_outbox_state() {
    let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&[D1]));
    cfg.limits = MemberLimits::radio();
    let mut h = H::fresh_with(cfg, 0x5030_0000_0000_0001);
    h.start();
    h.drain_ok();
    let id = h.send("mine");
    h.drain_ok();
    h.rx(&text_from(OTHER, 0, "first"));
    h.drain_ok();
    h.rx(&text_from(OTHER, 2, "third"));
    h.drain_ok();
    h.rx(&text_from(OTHER, 0, "first"));
    h.drain_ok();
    let messages: Vec<String> = h
        .events
        .iter()
        .filter_map(|e| match e {
            MemberEvent::Message { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        messages,
        vec![String::from("first"), String::from("third")],
        "each message once, not the repeat"
    );
    assert!(h.has(&MemberEvent::Gap {
        stream: (OTHER, 0x0102),
        sequence: 1,
    }));
    assert!(h.m.view().items().is_empty());
    assert_eq!(h.m.outbox_state(&id), Some(OutboxState::Queued));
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
        let mut pv = heapless::Vec::new();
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
        let mut prefixes = heapless::Vec::new();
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
        payload: payload.clone(),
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

struct Session {
    m: Member,
    rng: Xorshift,
    mono: Millis,
    events: Vec<MemberEvent>,
    sent: Vec<RawPacket>,
}

impl Session {
    fn new(limits: MemberLimits, seed: u64) -> Self {
        let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&SESSION_DEPOTS));
        cfg.limits = limits;
        cfg.outbox_timers.check0 = 24 * 3_600_000;
        let mut s = Self {
            m: Member::new(cfg),
            rng: Xorshift(seed),
            mono: 1000,
            events: Vec::new(),
            sent: Vec::new(),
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
                    MemberOutput::Event(e) => self.events.push(e),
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

    fn run(mut self) -> SessionOutcome {
        let mut messages = Vec::with_capacity(500);
        let mut message_prefixes = Vec::with_capacity(500);
        for i in 0..500u32 {
            let (raw, prefix) = session_message(i);
            messages.push(raw);
            message_prefixes.push(prefix);
        }
        let mut own_ids = Vec::new();
        let mut own_count = 0u32;
        for i in 0..500u32 {
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
            self.drain(true);
            self.feed(&messages[i as usize]);
            self.drain(true);
            if i % 50 == 49 {
                // Replayed while its content hash is still remembered: still
                // only one Message event.
                self.feed(&messages[(i - 20) as usize]);
                self.drain(true);
            }
            if i % 16 == 15 && own_count < 30 {
                let text = std::format!("own {own_count}");
                let now = self.now();
                let id = self.m.send(now, &text, &mut self.rng).unwrap().unwrap();
                own_ids.push(id);
                own_count += 1;
                self.drain(true);
            }
        }
        let now = self.now();
        self.m.discard(now, own_ids[0], &mut self.rng).unwrap();
        self.drain(true);

        let mut depots = [
            SessionDepot::new(0, message_prefixes.clone(), 500),
            SessionDepot::new(1, Vec::new(), 0),
            SessionDepot::new(2, Vec::new(), 0),
            SessionDepot::new(3, Vec::new(), 0),
        ];
        let mut seen = 0usize;
        let mut gets = Vec::new();
        self.process_requests(&mut seen, &mut depots, &mut gets, false);

        // Late-joiner catch-up from D1: the member holds every packet, and
        // all of the newest 64 must come from `known`, not a get.
        let ann = depots[0].announce(&[]);
        self.feed(&ann);
        for _ in 0..200 {
            self.drain(true);
            self.process_requests(&mut seen, &mut depots, &mut gets, true);
            if self.m.sync_state(SESSION_DEPOTS[0]) == Some(SyncState::Idle) {
                break;
            }
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
        }
        assert_eq!(self.m.sync_state(SESSION_DEPOTS[0]), Some(SyncState::Idle));

        // Confirm the other three epochs with empty lists.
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

        // Fill every depot's lacking list with unknown prefixes.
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

        let own_states = own_ids.iter().map(|id| self.m.outbox_state(id)).collect();
        let message_texts = self
            .events
            .iter()
            .filter_map(|e| match e {
                MemberEvent::Message { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        let discarded_state = self.events.iter().any(|e| {
            matches!(
                e,
                MemberEvent::State {
                    state: OutboxState::Discarded,
                    ..
                }
            )
        });
        SessionOutcome {
            message_texts,
            own_states,
            discarded_state,
            gets,
            view_items: self.m.view().items().len(),
            held_window: message_prefixes[436..500].to_vec(),
        }
    }
}

struct SessionOutcome {
    message_texts: Vec<String>,
    own_states: Vec<Option<OutboxState>>,
    discarded_state: bool,
    gets: Vec<Prefix>,
    view_items: usize,
    held_window: Vec<Prefix>,
}

#[test]
fn radio_session_matches_defaults_and_never_fetches_a_held_window_packet() {
    let radio = Session::new(MemberLimits::radio(), SESSION_SEED).run();
    let default = Session::new(MemberLimits::default(), SESSION_SEED).run();
    let expected: Vec<String> = (0..500).map(|i| std::format!("msg {i}")).collect();
    assert_eq!(radio.message_texts, expected, "each Message once");
    assert_eq!(default.message_texts, expected);
    assert_eq!(radio.own_states, default.own_states, "same outbox states");
    assert!(
        radio
            .own_states
            .iter()
            .any(|s| matches!(s, Some(OutboxState::Sent)))
    );
    assert!(radio.discarded_state && default.discarded_state);
    assert!(radio.view_items == 0, "no view items with view_slots 0");
    assert!(default.view_items > 0);
    for p in &radio.held_window {
        assert!(
            !radio.gets.contains(p),
            "radio fetched held catch-up packet {p:?}"
        );
        assert!(!default.gets.contains(p));
    }
}

#[test]
fn one_request_at_a_time_while_a_reply_is_due() {
    let mut h = H::new(&[D1, D2]);
    // Both depots announce: each sync wants a confirming list.
    h.rx(&announce(D1, 1));
    h.rx(&announce(D2, 1));
    for _ in 0..11 {
        h.advance(S);
        h.drain_ok();
    }
    assert_eq!(
        h.requests().len(),
        1,
        "the second waits for the first's reply"
    );
    assert_eq!(h.m.status().tx_waiting, 1);
    // No reply comes. After REQ_WAIT the first is given up and the second
    // goes; its own REQ_WAIT began only then, so it is not struck as
    // unanswered while it waited.
    for _ in 0..35 {
        h.advance(S);
        h.drain_ok();
    }
    assert!(h.requests().len() >= 2);
    assert!(h.m.best_path(D1).is_some() && h.m.best_path(D2).is_some());
}

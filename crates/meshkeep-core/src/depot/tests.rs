//! Scenario tests for the depot machine, on a fake clock with `MemStore`.

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rand_core::RngCore;

use super::store::{Dropped, Fault, MemStore, Raised, Recovery, START_SKIP_S, Store, StoreError};
use super::*;
use crate::identity::canonicalize;
use crate::invite::{Invite, InviteUpdate};
use crate::keys::{ChannelSecret, LinkKeys, MemberKeys};
use crate::link::{open_replay, peek};
use crate::types::PacketHash;

const S: Millis = 1000;
const MIN: Millis = 60 * S;
const HOUR: Millis = 60 * MIN;
const ID: DepotId = DepotId([0x11, 0x22, 0x33, 0x44]);
const SECRET: [u8; 16] = [7; 16];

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

fn rng() -> Xorshift {
    Xorshift(0x5eed_0051_d390_7001)
}

fn member() -> MemberKeys {
    MemberKeys::derive(&ChannelSecret(SECRET))
}

fn keys() -> DepotChannelKeys {
    DepotChannelKeys::for_depot(&member(), ID)
}

fn path(bytes: &[u8]) -> Path {
    Path::from_wire(0x40 | (bytes.len() / 2) as u8, bytes).unwrap()
}

/// 40 blocks of 4 KB: room for about 800 test packets.
fn mem() -> MemStore {
    MemStore::new(40, 4096).unwrap()
}

/// A started depot whose first epoch is durable, at local time 0.
fn running<S: Store>(store: S, rng: &mut Xorshift) -> Depot<S> {
    let mut d = Depot::with_slot(keys(), vec![], store, 0).unpaced();
    let out = d.on_tick(0, rng);
    assert_eq!(out, vec![DepotOutput::Persist]);
    assert_eq!(d.epoch(), None);
    let out = d.persist_done(0, true, rng);
    assert!(out.is_empty());
    assert!(d.epoch().is_some());
    d
}

/// A channel packet as a member floods it, heard along `arrival`.
fn grp(n: u8, arrival: &Path) -> RawPacket {
    grp_with(&member(), n, arrival)
}

fn grp_with(m: &MemberKeys, n: u8, arrival: &Path) -> RawPacket {
    let payload = channel::seal(m, &[n; 20]).unwrap();
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: arrival.clone(),
        payload,
    }
}

fn hash_of(raw: &RawPacket) -> PacketHash {
    content_hash(&raw.payload)
}

/// The canonical form of a packet's payload: what a depot stores.
fn canonical_of(raw: &RawPacket) -> heapless::Vec<u8, 184> {
    let mut c = raw.payload.clone();
    canonicalize(&mut c);
    c
}

/// A copy of `raw` with other outer MAC bytes, heard along `arrival`.
fn with_mac(raw: &RawPacket, mac: [u8; 2], arrival: &Path) -> RawPacket {
    let mut copy = raw.clone();
    copy.payload[1..3].copy_from_slice(&mac);
    copy.path = arrival.clone();
    copy
}

/// Running time in seconds at local `now` for a depot started at local 0
/// on a fresh store (restart point `START_SKIP_S`) and ticked on time.
fn stamp(now: Millis) -> u32 {
    START_SKIP_S + (now / S) as u32
}

fn request(tag: u32, depot_time: u32, epoch: StoreEpoch, op: Op, reply: &Path) -> RawPacket {
    request_to(&keys().link, ID, tag, depot_time, epoch, op, reply)
}

fn request_to(
    link_keys: &LinkKeys,
    depot: DepotId,
    tag: u32,
    depot_time: u32,
    epoch: StoreEpoch,
    op: Op,
    reply: &Path,
) -> RawPacket {
    let r = Request {
        tag: tag.to_le_bytes(),
        depot_time,
        reply_path: reply.clone(),
        op,
    };
    let p = r.seal(link_keys, depot, epoch).unwrap();
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: Path::empty(2),
        payload: heapless::Vec::from_slice(&p).unwrap(),
    }
}

fn txs(out: &[DepotOutput]) -> Vec<(Priority, RawPacket)> {
    out.iter()
        .filter_map(|o| match o {
            DepotOutput::Transmit { priority, raw } => {
                Some((*priority, RawPacket::decode(raw).unwrap()))
            }
            _ => None,
        })
        .collect()
}

fn kind(raw: &RawPacket) -> LinkKind {
    peek(&raw.payload).unwrap().kind
}

fn open_status(raw: &RawPacket) -> (LinkHeader, Status) {
    let (h, body) = link::open(&keys().link, &raw.payload, 0, true).unwrap();
    assert_eq!(h.kind, LinkKind::Status);
    (h, Status::decode_body(&body).unwrap())
}

fn open_announce(raw: &RawPacket) -> (LinkHeader, Announce) {
    let (h, body) = link::open(&keys().link, &raw.payload, 0, true).unwrap();
    assert_eq!(h.kind, LinkKind::Announce);
    (h, Announce::decode_body(&body).unwrap())
}

fn open_list(raw: &RawPacket) -> (LinkHeader, List) {
    let (h, body) = link::open(&keys().link, &raw.payload, 0, true).unwrap();
    assert_eq!(h.kind, LinkKind::List);
    (h, List::decode_body(&body).unwrap())
}

fn send_counter(raw: &RawPacket) -> u32 {
    u32::from_le_bytes(peek(&raw.payload).unwrap().n)
}

/// Ticks at every deadline from `from` up to `to`, collecting outputs.
fn advance<S: Store>(
    d: &mut Depot<S>,
    rng: &mut Xorshift,
    from: Millis,
    to: Millis,
) -> Vec<DepotOutput> {
    let mut out = Vec::new();
    let mut now = from;
    for _ in 0..10_000 {
        out.extend(d.on_tick(now, rng));
        match d.next_deadline() {
            Some(t) if t <= to => now = t.max(now + 1),
            _ => break,
        }
    }
    out.extend(d.on_tick(to, rng));
    out
}

// ----- a store that logs calls, for ordering -----

struct Logged {
    inner: MemStore,
    log: Rc<RefCell<Vec<&'static str>>>,
}

impl Store for Logged {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.inner.add_channel(slot, epoch)
    }
    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.inner.remove_channel(slot)
    }
    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.inner.reset_epoch(slot, epoch)
    }
    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        self.inner.epoch(slot)
    }
    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        self.inner.contains(slot, hash)
    }
    fn append(
        &mut self,
        slot: Slot,
        hash: PacketHash,
        payload: &[u8],
        path: &Path,
        now: Millis,
    ) -> Result<u32, StoreError> {
        let r = self.inner.append(slot, hash, payload, path, now);
        // `Ok` means durable: the append and its sync are done.
        if r.is_ok() {
            self.log.borrow_mut().push("append durable");
        }
        r
    }
    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError> {
        self.inner.get_by_prefix(slot, prefix, buf)
    }
    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError> {
        self.inner.list_since(slot, since, max)
    }
    fn newest_index(&self, slot: Slot) -> u32 {
        self.inner.newest_index(slot)
    }
    fn held(&self, slot: Slot) -> u32 {
        self.inner.held(slot)
    }
    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        self.inner.oldest_arrival(slot)
    }
    fn fingerprint(&self, slot: Slot) -> u32 {
        self.inner.fingerprint(slot)
    }
    fn is_full(&self, slot: Slot) -> bool {
        self.inner.is_full(slot)
    }
    fn usage_permille(&self) -> u16 {
        self.inner.usage_permille()
    }
    fn drain_evictions(&mut self) -> Vec<Dropped> {
        self.inner.drain_evictions()
    }
    fn send_ceiling(&self, slot: Slot) -> u32 {
        self.inner.send_ceiling(slot)
    }
    fn restart_point(&self) -> u32 {
        self.inner.restart_point()
    }
    fn time_ceiling(&self) -> u32 {
        self.inner.time_ceiling()
    }
    fn raise_ceilings(&mut self, time: bool, slot: Option<Slot>) -> Result<Raised, StoreError> {
        self.inner.raise_ceilings(time, slot)
    }
    fn fault(&self) -> Option<Fault> {
        self.inner.fault()
    }
    fn recover(&mut self) -> Result<Recovery, StoreError> {
        self.inner.recover()
    }
}

// ----- admission and storing -----

#[test]
fn admitted_packet_is_durable_before_its_prefix_is_announced() {
    let mut rng = rng();
    let log = Rc::new(RefCell::new(Vec::new()));
    let store = Logged {
        inner: mem(),
        log: log.clone(),
    };
    let mut d = running(store, &mut rng);
    let arrival = path(&[0xa1, 0xa2, 0xb1, 0xb2]);
    let pkt = grp(1, &arrival);
    let prefix = hash_of(&pkt).prefix();

    let out = d.on_raw(5 * S, &pkt, &mut rng);
    assert!(txs(&out).is_empty(), "nothing is announced on arrival");
    assert_eq!(*log.borrow(), vec!["append durable"]);
    assert_eq!(d.store().held(0), 1);

    // HOLD is 20 s; nothing before it.
    assert!(txs(&d.on_tick(24 * S, &mut rng)).is_empty());
    let out = d.on_tick(25 * S, &mut rng);
    for (p, raw) in txs(&out) {
        log.borrow_mut().push("announce sent");
        assert_eq!(p, Priority::Announce);
        let (h, a) = open_announce(&raw);
        assert_eq!(h.epoch, d.epoch().unwrap());
        assert_eq!(a.prefixes.as_slice(), &[prefix]);
        assert_eq!(a.held, 1);
        assert_eq!(a.newest_index, 1);
    }
    // One zero-hop and one along the reversed arrival path.
    let vias: Vec<Vec<u8>> = txs(&out)
        .iter()
        .map(|(_, r)| r.path.bytes().to_vec())
        .collect();
    assert_eq!(vias, vec![vec![], vec![0xb1, 0xb2, 0xa1, 0xa2]]);
    assert_eq!(
        *log.borrow(),
        vec!["append durable", "announce sent", "announce sent"]
    );
}

#[test]
fn bad_trailer_wrong_channel_and_held_hash_are_ignored() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let arrival = path(&[1, 2]);

    let mut bad = grp(1, &arrival);
    let last = bad.payload.len() - 1;
    bad.payload[last] ^= 1;
    assert!(d.on_raw(S, &bad, &mut rng).is_empty());

    let other = MemberKeys::derive(&ChannelSecret([9; 16]));
    assert!(
        d.on_raw(S, &grp_with(&other, 1, &arrival), &mut rng)
            .is_empty()
    );

    // Right trailer, but the channel hash byte names another channel.
    let mut hashed = grp(2, &arrival);
    hashed.payload[0] ^= 0x80;
    assert!(d.on_raw(S, &hashed, &mut rng).is_empty());
    assert_eq!(d.store().held(0), 0);

    let good = grp(3, &arrival);
    d.on_raw(S, &good, &mut rng);
    // The same packet again, along another path: already held.
    d.on_raw(2 * S, &grp(3, &path(&[9, 9])), &mut rng);
    assert_eq!(d.store().held(0), 1);
    assert_eq!(d.store().newest_index(0), 1);
}

// ----- content hash (ADR 0032, the attack in meshkeep-core PR 25) -----

/// Every transmission a depot makes over two hours: (priority, via, payload
/// kind and the prefixes of an announcement).
fn announcements_over<S: Store>(
    d: &mut Depot<S>,
    rng: &mut Xorshift,
    from: Millis,
) -> Vec<(Vec<u8>, Vec<Prefix>)> {
    txs(&advance(d, rng, from, from + 2 * HOUR))
        .into_iter()
        .map(|(p, raw)| {
            assert_eq!(p, Priority::Announce);
            let (_, a) = open_announce(&raw);
            (raw.path.bytes().to_vec(), a.prefixes.to_vec())
        })
        .collect()
}

/// 50 MAC values other than the genuine one, the canonical zero among them.
fn junk_macs(genuine: [u8; 2]) -> Vec<[u8; 2]> {
    (0u16..)
        .map(|i| (i.wrapping_mul(0x9e37)).to_le_bytes())
        .filter(|m| *m != genuine)
        .take(50)
        .collect()
}

#[test]
fn a_forged_mac_first_then_the_genuine_then_junk_is_one_record() {
    let mut rng = rng();
    let genuine = grp(1, &path(&[0x01, 0x01]));
    let real_mac = [genuine.payload[1], genuine.payload[2]];
    let forged_path = path(&[0xee, 0xe1, 0xee, 0xe2]);
    let forged_mac = [real_mac[0] ^ 0x5a, real_mac[1]];

    // Control: only the genuine packet, heard first along the forged path.
    let mut control = running(mem(), &mut rng);
    control.on_raw(S, &with_mac(&genuine, real_mac, &forged_path), &mut rng);
    let want = announcements_over(&mut control, &mut rng, S);

    // Attack: a forged copy first, then the genuine one, then 50 junk
    // copies with forged two-hop paths.
    let mut d = running(mem(), &mut rng);
    let first = with_mac(&genuine, forged_mac, &forged_path);
    // Members accept it too: its trailer verifies and it is the same content.
    assert_eq!(
        &channel::open(&member(), &first.payload).unwrap()[..],
        &[1u8; 20]
    );
    d.on_raw(S, &first, &mut rng);
    d.on_raw(S, &genuine, &mut rng);
    for (i, mac) in junk_macs(real_mac).into_iter().enumerate() {
        let p = path(&[0xd0, i as u8, 0xd1, i as u8]);
        d.on_raw(S + i as Millis, &with_mac(&genuine, mac, &p), &mut rng);
    }

    // One record, under the genuine packet's content hash, in canonical
    // form: the same record the genuine packet alone leaves.
    assert_eq!(d.store().held(0), 1);
    assert_eq!(d.store().newest_index(0), 1);
    assert_eq!(d.store().fingerprint(0), control.store().fingerprint(0));
    let attempt_hash = content_hash(&genuine.payload);
    let mut buf = [0u8; 184];
    let n = d
        .store_mut()
        .get_by_prefix(0, &attempt_hash.prefix(), &mut buf)
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], &canonical_of(&genuine)[..]);

    // Announcements are exactly those the genuine packet alone causes, and
    // name the prefix the sender computed: its Stored mark is true.
    let got = announcements_over(&mut d, &mut rng, S + 50);
    assert_eq!(got, want);
    assert!(
        got.iter()
            .any(|(_, prefixes)| prefixes == &[attempt_hash.prefix()])
    );

    // A member fetching it gets the content back, decrypts it, and can
    // rebuild the genuine MeshCore packet.
    let epoch = d.epoch().unwrap();
    let prefixes = heapless::Vec::from_slice(&[attempt_hash.prefix()]).unwrap();
    let now = S + 2 * HOUR + MIN;
    let r = request(9, stamp(now), epoch, Op::Get { prefixes }, &path(&[1, 2]));
    let t = txs(&d.on_raw(now, &r, &mut rng));
    let replay = t
        .iter()
        .find(|(_, raw)| kind(raw) == LinkKind::Replay)
        .unwrap();
    let body = open_replay(&keys().link, &replay.1.payload, &[attempt_hash.prefix()]).unwrap();
    assert_eq!(&channel::open(&member(), &body).unwrap()[..], &[1u8; 20]);
    assert_eq!(
        channel::restore_mac(&member(), &body).unwrap(),
        genuine.payload
    );
}

#[test]
fn junk_copies_of_a_held_packet_add_nothing_and_announce_nothing() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let genuine = grp(1, &Path::empty(2));
    d.on_raw(S, &genuine, &mut rng);
    // Past both rounds of the genuine packet's announcements.
    advance(&mut d, &mut rng, S, 5 * MIN);
    let send = d.send_counter();
    let real_mac = [genuine.payload[1], genuine.payload[2]];
    for (i, mac) in junk_macs(real_mac).into_iter().enumerate() {
        let p = path(&[0xd0, i as u8, 0xd1, i as u8]);
        let out = d.on_raw(
            5 * MIN + i as Millis,
            &with_mac(&genuine, mac, &p),
            &mut rng,
        );
        assert!(out.is_empty());
    }
    assert_eq!(d.store().held(0), 1);
    // Nothing new until the idle announcement, 30 minutes after the last.
    assert!(txs(&advance(&mut d, &mut rng, 5 * MIN, 20 * MIN)).is_empty());
    assert_eq!(d.send_counter(), send);
}

#[test]
fn a_pending_epoch_saved_during_a_fault_is_applied_after_a_new_log() {
    let mut rng = rng();
    let mut store = mem();
    // A write fault before start: the new epoch cannot reach the log once
    // its record is durable.
    store.set_fail_writes(true);
    assert!(store.raise_ceilings(true, None).is_err());
    assert!(store.fault().is_some());
    let mut d = Depot::with_slot(keys(), vec![], store, 0).unpaced();
    assert!(d.on_tick(0, &mut rng).contains(&DepotOutput::Persist));
    d.persist_done(0, true, &mut rng);
    assert_eq!(d.epoch(), None);
    assert_eq!(d.state(), DepotState::Stuck);
    // Recovery then finds the log lost and makes a new one.
    d.store_mut().set_fail_writes(false);
    d.store_mut().lose_log();
    advance(&mut d, &mut rng, S, 2 * HOUR);
    assert!(
        d.epoch().is_some(),
        "still without an epoch after a new log"
    );
    assert_eq!(d.state(), DepotState::Running);
    assert!(d.next_deadline().is_some());
    d.on_raw(2 * HOUR, &grp(1, &Path::empty(2)), &mut rng);
    assert_eq!(d.store().held(0), 1);
}

#[test]
fn full_evicts_and_a_write_failure_is_stuck_answering_checks_with_code_3() {
    let mut rng = rng();
    // 6 blocks: reserve 2, so eviction comes after a few segments.
    let mut d = running(MemStore::new(6, 4096).unwrap(), &mut rng);
    let mut states = Vec::new();
    let mut now = S;
    let mut n = 0u32;
    while !states.contains(&DepotState::Full) {
        let pkt = RawPacket {
            payload: channel::seal(&member(), &n.to_le_bytes()).unwrap(),
            ..grp(0, &Path::empty(2))
        };
        for o in d.on_raw(now, &pkt, &mut rng) {
            if let DepotOutput::StateChanged(s) = o {
                states.push(s);
            }
        }
        n += 1;
        now += 100;
        assert!(n < 2000, "never full");
    }
    assert_eq!(d.state(), DepotState::Full);
    assert!(d.store().held(0) < n, "oldest packets were evicted");
    assert!(d.store().usage_permille() >= 600);

    d.store_mut().set_fail_writes(true);
    let out = d.on_raw(now, &grp(200, &Path::empty(2)), &mut rng);
    assert_eq!(out, vec![DepotOutput::StateChanged(DepotState::Stuck)]);
    let epoch = d.epoch().unwrap();

    // A check is answered with code 3, and not cached: the same request
    // again is answered again.
    let reply = path(&[5, 6]);
    let hashes = heapless::Vec::from_slice(&[PacketHash([1; 8])]).unwrap();
    let check = request(1, stamp(now), epoch, Op::Check { hashes }, &reply);
    for _ in 0..2 {
        let out = d.on_raw(now, &check, &mut rng);
        let t = txs(&out);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].1.path.bytes(), &[5, 6]);
        assert_eq!(open_status(&t[0].1).1.code, StatusCode::NotStoring);
    }
    // Lists and gets are dropped while stuck.
    let list = request(2, stamp(now), epoch, Op::List { since: 0, max: 8 }, &reply);
    assert!(txs(&d.on_raw(now, &list, &mut rng)).is_empty());
    assert!(
        d.on_raw(now, &grp(201, &Path::empty(2)), &mut rng)
            .is_empty()
    );

    // Recovery runs every 10 minutes; once writes work it is back, same epoch.
    assert!(d.next_deadline().is_some_and(|t| t <= now + STUCK_RETRY));
    assert!(d.on_tick(now + STUCK_RETRY - 1, &mut rng).is_empty());
    let out = d.on_tick(now + STUCK_RETRY, &mut rng);
    assert!(!out.contains(&DepotOutput::StateChanged(DepotState::Full)));
    d.store_mut().set_fail_writes(false);
    let out = d.on_tick(now + 2 * STUCK_RETRY, &mut rng);
    assert!(out.contains(&DepotOutput::StateChanged(DepotState::Full)));
    assert_eq!(d.epoch(), Some(epoch));
}

// ----- requests -----

fn with_three(rng: &mut Xorshift) -> (Depot<MemStore>, Vec<RawPacket>) {
    let mut d = running(mem(), rng);
    let pkts: Vec<RawPacket> = (1..=3).map(|n| grp(n, &Path::empty(2))).collect();
    for p in &pkts {
        d.on_raw(0, p, rng);
    }
    (d, pkts)
}

#[test]
fn list_get_and_check_along_the_reverse_path() {
    let mut rng = rng();
    let (mut d, pkts) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let reply = path(&[0xa1, 0xa2, 0xb1, 0xb2]);
    let back = [0xb1, 0xb2, 0xa1, 0xa2];
    let now = 10 * S;

    let out = d.on_raw(
        now,
        &request(1, stamp(now), epoch, Op::List { since: 0, max: 32 }, &reply),
        &mut rng,
    );
    let t = txs(&out);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].0, Priority::Status);
    assert_eq!(t[0].1.path.bytes(), &back);
    let (h, list) = open_list(&t[0].1);
    assert_eq!(h.n, 1u32.to_le_bytes());
    assert_eq!(h.epoch, epoch);
    assert!(!list.more);
    assert_eq!(list.through, 3);
    let want: Vec<Prefix> = pkts.iter().map(|p| hash_of(p).prefix()).collect();
    assert_eq!(list.prefixes.as_slice(), &want[..]);

    // Get: a replay for the held prefix, then a status naming the missing one.
    let prefixes = heapless::Vec::from_slice(&[want[1], Prefix([0, 0, 0, 0])]).unwrap();
    let out = d.on_raw(
        now,
        &request(2, stamp(now), epoch, Op::Get { prefixes }, &reply),
        &mut rng,
    );
    let t = txs(&out);
    assert_eq!(t.len(), 2);
    // Transmit order: the status first, then the replay.
    assert_eq!(t[0].0, Priority::Status);
    let (_, s) = open_status(&t[0].1);
    assert_eq!((s.code, s.n, s.bitmap), (StatusCode::Done, 2, 0b01));
    assert_eq!(t[1].0, Priority::Replay);
    assert_eq!(kind(&t[1].1), LinkKind::Replay);
    assert_eq!(t[1].1.path.bytes(), &back);
    let payload = open_replay(&keys().link, &t[1].1.payload, &[want[1]]).unwrap();
    assert_eq!(payload, canonical_of(&pkts[1]));

    // Check: bitmap of the hashes held.
    let hashes =
        heapless::Vec::from_slice(&[hash_of(&pkts[0]), PacketHash([3; 8]), hash_of(&pkts[2])])
            .unwrap();
    let out = d.on_raw(
        now,
        &request(3, stamp(now), epoch, Op::Check { hashes }, &reply),
        &mut rng,
    );
    let t = txs(&out);
    assert_eq!(t.len(), 1);
    let (_, s) = open_status(&t[0].1);
    assert_eq!((s.code, s.n, s.bitmap), (StatusCode::Done, 3, 0b101));
    assert_eq!(s.depot_time, stamp(now));
}

#[test]
fn requests_for_another_depot_or_not_yet_arrived_are_ignored() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let reply = path(&[1, 2]);
    let other = member().link(DepotId([9, 9, 9, 9]));
    let r = request_to(
        &other,
        DepotId([9, 9, 9, 9]),
        1,
        stamp(S),
        epoch,
        Op::List { since: 0, max: 4 },
        &reply,
    );
    assert!(d.on_raw(S, &r, &mut rng).is_empty());
    let mut r = request(2, stamp(S), epoch, Op::List { since: 0, max: 4 }, &reply);
    r.path = path(&[3, 4]);
    assert!(d.on_raw(S, &r, &mut rng).is_empty());
    let mut r = request(3, stamp(S), epoch, Op::List { since: 0, max: 4 }, &reply);
    let last = r.payload.len() - 1;
    r.payload[last] ^= 1;
    assert!(d.on_raw(S, &r, &mut rng).is_empty());
}

#[test]
fn wrong_epoch_gets_code_1_from_the_stale_allowance() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let old = StoreEpoch(epoch.0.wrapping_add(1));
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let list = Op::List { since: 0, max: 4 };

    // Whatever its stamp, even a good one.
    let out = d.on_raw(
        now,
        &request(1, stamp(now), old, list.clone(), &reply),
        &mut rng,
    );
    let t = txs(&out);
    assert_eq!(t.len(), 1);
    let (h, s) = open_status(&t[0].1);
    assert_eq!(h.epoch, epoch, "the status names the current epoch");
    assert_eq!(s.code, StatusCode::Stale);
    assert_eq!(s.depot_time, stamp(now));

    // One per path per 10 minutes.
    assert!(
        d.on_raw(now, &request(2, 0, old, list.clone(), &reply), &mut rng)
            .is_empty()
    );
    assert_eq!(
        txs(&d.on_raw(
            now,
            &request(3, 0, old, list.clone(), &path(&[7, 7])),
            &mut rng
        ))
        .len(),
        1
    );
    // Six per hour in all.
    for i in 0..4u8 {
        let p = path(&[0x30, i]);
        assert_eq!(
            txs(&d.on_raw(
                now,
                &request(10 + u32::from(i), 0, old, list.clone(), &p),
                &mut rng
            ))
            .len(),
            1
        );
    }
    assert!(
        d.on_raw(now, &request(20, 0, old, list, &path(&[0x40, 0])), &mut rng)
            .is_empty()
    );
}

#[test]
fn over_limit_gets_code_2_once_per_path_per_10_minutes() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let list = Op::List { since: 0, max: 4 };
    for tag in 0..32 {
        let t = txs(&d.on_raw(
            now,
            &request(tag, stamp(now), epoch, list.clone(), &reply),
            &mut rng,
        ));
        assert_eq!(kind(&t[0].1), LinkKind::List);
    }
    let t = txs(&d.on_raw(
        now,
        &request(100, stamp(now), epoch, list.clone(), &reply),
        &mut rng,
    ));
    assert_eq!(open_status(&t[0].1).1.code, StatusCode::OverLimit);
    assert!(
        d.on_raw(
            now,
            &request(101, stamp(now), epoch, list.clone(), &reply),
            &mut rng
        )
        .is_empty()
    );
    // Another path has its own allowance.
    let t = txs(&d.on_raw(
        now,
        &request(102, stamp(now), epoch, list.clone(), &path(&[3, 4])),
        &mut rng,
    ));
    assert_eq!(kind(&t[0].1), LinkKind::List);

    // Ten minutes and a bucket later the path may ask again.
    let later = now + 10 * MIN + 10 * S;
    advance(&mut d, &mut rng, now, later);
    let t = txs(&d.on_raw(
        later,
        &request(103, stamp(later), epoch, list, &reply),
        &mut rng,
    ));
    assert_eq!(kind(&t[0].1), LinkKind::List);
}

#[test]
fn replayed_requests_cost_nothing_then_a_stale_status_then_nothing() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let rec = request(1, stamp(now), epoch, Op::List { since: 0, max: 4 }, &reply);
    assert_eq!(txs(&d.on_raw(now, &rec, &mut rng)).len(), 1);
    // Replayed while cached: dropped.
    assert!(d.on_raw(now + S, &rec, &mut rng).is_empty());
    let t1 = now + HOUR;
    advance(&mut d, &mut rng, now, t1);
    assert!(d.on_raw(t1, &rec, &mut rng).is_empty());

    // Over 2 hours old: stale, from the allowance only.
    let t2 = now + 2 * HOUR + MIN;
    advance(&mut d, &mut rng, t1, t2);
    let t = txs(&d.on_raw(t2, &rec, &mut rng));
    assert_eq!(open_status(&t[0].1).1.code, StatusCode::Stale);
    assert!(d.on_raw(t2 + S, &rec, &mut rng).is_empty());

    // Over 24 hours old: dropped for good.
    let t3 = now + 24 * HOUR + MIN;
    advance(&mut d, &mut rng, t2, t3);
    assert!(d.on_raw(t3, &rec, &mut rng).is_empty());

    // Ahead of the depot's clock by more than 60 s: not answered, and the
    // depot takes a new epoch (it went back). Stamped 0: stale.
    let ahead = request(
        2,
        stamp(t3) + 61,
        epoch,
        Op::List { since: 0, max: 4 },
        &path(&[5, 5]),
    );
    assert_eq!(d.on_raw(t3, &ahead, &mut rng), vec![DepotOutput::Persist]);
    d.persist_done(t3, true, &mut rng);
    assert_ne!(d.epoch(), Some(epoch));
    let zero = request(3, 0, epoch, Op::List { since: 0, max: 4 }, &path(&[6, 6]));
    let t = txs(&d.on_raw(t3, &zero, &mut rng));
    assert_eq!(open_status(&t[0].1).1.code, StatusCode::Stale);
}

// ----- restarts and epochs -----

#[test]
fn restart_resumes_above_the_restart_point_with_counters_ahead() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let epoch = d.epoch().unwrap();
    let mut counters = Vec::new();
    let mut times = Vec::new();
    for i in 0..3u8 {
        let t0 = Millis::from(i) * MIN;
        d.on_raw(t0 + S, &grp(i, &Path::empty(2)), &mut rng);
        for (_, raw) in txs(&advance(&mut d, &mut rng, t0 + S, t0 + 30 * S)) {
            counters.push(send_counter(&raw));
            times.push(open_announce(&raw).1.depot_time);
        }
    }
    // Every announcement takes the next counter value.
    assert_eq!(counters, vec![1, 2, 3]);
    assert_eq!(d.send_counter(), 3);
    let answered = request(
        9,
        stamp(3 * MIN),
        epoch,
        Op::List { since: 0, max: 4 },
        &path(&[1, 2]),
    );
    assert_eq!(txs(&d.on_raw(3 * MIN, &answered, &mut rng)).len(), 1);
    let ceiling = d.store().time_ceiling();

    // Power cycle: RAM is lost, the log and the keyed record survive.
    let (mut store, persisted) = d.into_parts();
    let persisted = DepotPersist::from_bytes(&persisted.unwrap().to_bytes()).unwrap();
    assert_eq!(store.restart(), Recovery::Intact);
    let r = store.restart_point();
    assert_eq!(r, ceiling + START_SKIP_S);
    let mut d = Depot::new(keys(), vec![], store, Some(persisted)).unpaced();

    // Same epoch, no record written, and a start that reports nothing
    // writes nothing.
    assert!(d.on_tick(0, &mut rng).is_empty());
    assert_eq!(d.epoch(), Some(epoch));
    assert_eq!(d.store().time_ceiling(), ceiling);

    // A request from before the restart is not answered: code 1, with the
    // new time.
    let t = txs(&d.on_raw(S, &answered, &mut rng));
    let (_, s) = open_status(&t[0].1);
    assert_eq!(s.code, StatusCode::Stale);
    assert!(s.depot_time >= r);
    assert!(s.depot_time > *times.iter().max().unwrap());

    // The next announcement's counter is above every value sent before.
    d.on_raw(2 * S, &grp(50, &Path::empty(2)), &mut rng);
    let t = txs(&advance(&mut d, &mut rng, 2 * S, 30 * S));
    assert_eq!(send_counter(&t[0].1), store::SEND_RESERVE + 1);
    assert!(open_announce(&t[0].1).1.depot_time >= r);

    // Stamped with the new time, it is answered.
    let fresh = request(
        10,
        s.depot_time,
        epoch,
        Op::List { since: 0, max: 4 },
        &path(&[1, 2]),
    );
    let t = txs(&d.on_raw(30 * S, &fresh, &mut rng));
    assert_eq!(open_list(&t[0].1).1.through, 4);
}

fn new_epoch_after(
    mut store: MemStore,
    persisted: DepotPersist,
    old: StoreEpoch,
    rng: &mut Xorshift,
) -> Depot<MemStore> {
    assert!(matches!(store.restart(), Recovery::NewLog(_)));
    let mut d = Depot::new(keys(), vec![], store, Some(persisted)).unpaced();
    // The new epoch is persisted before anything is stored or sent.
    assert_eq!(d.on_tick(0, rng), vec![DepotOutput::Persist]);
    assert_eq!(d.epoch(), None);
    assert!(d.on_raw(S, &grp(77, &Path::empty(2)), rng).is_empty());
    let rec = d.persist().unwrap();
    assert_ne!(rec.epoch, old);
    assert!(rec.earlier.contains(&old));
    d.persist_done(S, true, rng);
    assert_eq!(d.epoch(), Some(rec.epoch));
    d
}

#[test]
fn store_loss_starts_a_new_epoch() {
    let mut rng = rng();
    let (d, _) = with_three(&mut rng);
    let old = d.epoch().unwrap();
    let (mut store, persisted) = d.into_parts();
    store.lose_log();
    let mut d = new_epoch_after(store, persisted.unwrap(), old, &mut rng);
    let epoch = d.epoch().unwrap();
    assert_eq!(d.store().held(0), 0);

    // An old-epoch request learns the new epoch from a code 1 status.
    let r = request(
        1,
        stamp(MIN),
        old,
        Op::List { since: 0, max: 4 },
        &path(&[1, 2]),
    );
    let t = txs(&d.on_raw(MIN, &r, &mut rng));
    let (h, s) = open_status(&t[0].1);
    assert_eq!((h.epoch, s.code), (epoch, StatusCode::Stale));

    // Stores again, arrival index from 1 and counters from the start.
    d.on_raw(MIN, &grp(1, &Path::empty(2)), &mut rng);
    assert_eq!(d.store().newest_index(0), 1);
    let t = txs(&advance(&mut d, &mut rng, MIN, MIN + 30 * S));
    let (h, a) = open_announce(&t[0].1);
    assert_eq!(
        (h.epoch, send_counter(&t[0].1), a.newest_index),
        (epoch, 1, 1)
    );
}

#[test]
fn replay_cache_does_not_carry_across_an_epoch_change() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let old = d.epoch().unwrap();
    let list = Op::List { since: 0, max: 4 };
    let r = request(7, stamp(MIN), old, list.clone(), &path(&[1, 2]));
    let t = txs(&d.on_raw(MIN, &r, &mut rng));
    assert_eq!(kind(&t[0].1), LinkKind::List);
    // The tag is cached: a repeat is ignored.
    assert!(d.on_raw(MIN, &r, &mut rng).is_empty());

    // The same depot loses its log and takes a new epoch.
    d.store_mut().lose_log();
    d.on_raw(MIN, &grp(9, &Path::empty(2)), &mut rng);
    d.persist_done(MIN, true, &mut rng);
    let epoch = d.epoch().unwrap();
    assert_ne!(epoch, old);

    // The old-epoch request is not answered after the change: code 1 only.
    let t = txs(&d.on_raw(2 * MIN, &r, &mut rng));
    assert_eq!(open_status(&t[0].1).1.code, StatusCode::Stale);

    // The same tag in the new epoch is a new request, not a replay.
    let r2 = request(7, stamp(2 * MIN), epoch, list, &path(&[1, 2]));
    let t = txs(&d.on_raw(2 * MIN, &r2, &mut rng));
    assert_eq!(kind(&t[0].1), LinkKind::List);
}

#[test]
fn lost_head_segment_starts_a_new_epoch() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let old = d.epoch().unwrap();
    advance(&mut d, &mut rng, S, 2 * HOUR);
    let (mut store, persisted) = d.into_parts();
    store.lose_head();
    let d = new_epoch_after(store, persisted.unwrap(), old, &mut rng);
    assert_eq!(d.store().held(0), 0);
    assert_eq!(d.state(), DepotState::Running);
}

#[test]
fn log_lost_while_running_is_stuck_then_a_new_epoch_at_once() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let old = d.epoch().unwrap();
    d.store_mut().lose_log();
    // A corrupt log is recovered in the same call: a new log, a new epoch.
    let out = d.on_raw(MIN, &grp(9, &Path::empty(2)), &mut rng);
    assert_eq!(
        out,
        vec![
            DepotOutput::StateChanged(DepotState::Stuck),
            DepotOutput::StateChanged(DepotState::Running),
            DepotOutput::Persist
        ]
    );
    d.persist_done(MIN, true, &mut rng);
    let epoch = d.epoch().unwrap();
    assert_ne!(epoch, old);
    assert!(d.persist().unwrap().earlier.contains(&old));
}

#[test]
fn a_corrupt_store_announces_nothing_more() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let old = d.epoch().unwrap();
    d.on_raw(S, &grp(1, &path(&[1, 2])), &mut rng);
    d.store_mut().lose_log();
    // HOLD is due, but the held set is lost: no announcement in the old
    // epoch, and recovery starts at once.
    let out = advance(&mut d, &mut rng, 2 * S, 10 * MIN);
    assert!(txs(&out).is_empty(), "announced from a corrupt store");
    assert!(out.contains(&DepotOutput::Persist));
    d.persist_done(10 * MIN, true, &mut rng);
    assert_ne!(d.epoch(), Some(old));
    // The lost prefix is never announced in the new epoch either.
    let out = advance(&mut d, &mut rng, 10 * MIN, 50 * MIN);
    for (_, raw) in txs(&out) {
        let (h, a) = open_announce(&raw);
        assert_ne!(h.epoch, old);
        assert!(a.prefixes.is_empty());
        assert_eq!(a.held, 0);
    }
}

/// One log shared by two channels' depots, as on a multi-channel depot.
struct Shared(Rc<RefCell<MemStore>>);

impl Store for Shared {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.0.borrow_mut().add_channel(slot, epoch)
    }
    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.0.borrow_mut().remove_channel(slot)
    }
    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.0.borrow_mut().reset_epoch(slot, epoch)
    }
    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        self.0.borrow().epoch(slot)
    }
    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        self.0.borrow_mut().contains(slot, hash)
    }
    fn append(
        &mut self,
        slot: Slot,
        hash: PacketHash,
        payload: &[u8],
        path: &Path,
        now: Millis,
    ) -> Result<u32, StoreError> {
        self.0.borrow_mut().append(slot, hash, payload, path, now)
    }
    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError> {
        self.0.borrow_mut().get_by_prefix(slot, prefix, buf)
    }
    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError> {
        self.0.borrow_mut().list_since(slot, since, max)
    }
    fn newest_index(&self, slot: Slot) -> u32 {
        self.0.borrow().newest_index(slot)
    }
    fn held(&self, slot: Slot) -> u32 {
        self.0.borrow().held(slot)
    }
    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        self.0.borrow().oldest_arrival(slot)
    }
    fn fingerprint(&self, slot: Slot) -> u32 {
        self.0.borrow().fingerprint(slot)
    }
    fn is_full(&self, slot: Slot) -> bool {
        self.0.borrow().is_full(slot)
    }
    fn usage_permille(&self) -> u16 {
        self.0.borrow().usage_permille()
    }
    fn drain_evictions(&mut self) -> Vec<Dropped> {
        self.0.borrow_mut().drain_evictions()
    }
    fn send_ceiling(&self, slot: Slot) -> u32 {
        self.0.borrow().send_ceiling(slot)
    }
    fn restart_point(&self) -> u32 {
        self.0.borrow().restart_point()
    }
    fn time_ceiling(&self) -> u32 {
        self.0.borrow().time_ceiling()
    }
    fn raise_ceilings(&mut self, time: bool, slot: Option<Slot>) -> Result<Raised, StoreError> {
        self.0.borrow_mut().raise_ceilings(time, slot)
    }
    fn fault(&self) -> Option<Fault> {
        self.0.borrow().fault()
    }
    fn recover(&mut self) -> Result<Recovery, StoreError> {
        self.0.borrow_mut().recover()
    }
}

#[test]
fn a_lost_shared_log_moves_every_channel_to_a_new_epoch() {
    let mut rng = rng();
    let log = Rc::new(RefCell::new(mem()));
    let other = MemberKeys::derive(&ChannelSecret([9; 16]));
    let id_b = DepotId([0x66; 4]);
    let mut a = running(Shared(log.clone()), &mut rng);
    let mut b = Depot::with_slot(
        DepotChannelKeys::for_depot(&other, id_b),
        vec![],
        Shared(log.clone()),
        1,
    )
    .unpaced();
    assert_eq!(b.on_tick(0, &mut rng), vec![DepotOutput::Persist]);
    b.persist_done(0, true, &mut rng);
    let (old_a, old_b) = (a.epoch().unwrap(), b.epoch().unwrap());
    a.on_raw(S, &grp(1, &Path::empty(2)), &mut rng);
    b.on_raw(S, &grp_with(&other, 1, &Path::empty(2)), &mut rng);

    log.borrow_mut().lose_log();
    // Depot A meets the damage and makes the new log.
    let out = a.on_raw(2 * S, &grp(2, &Path::empty(2)), &mut rng);
    assert!(out.contains(&DepotOutput::Persist));
    a.persist_done(2 * S, true, &mut rng);
    assert_ne!(a.epoch(), Some(old_a));

    // Depot B's epoch is gone with the log: it asks to be called now and
    // takes a new epoch on that call.
    assert_eq!(b.next_deadline(), Some(0));
    assert_eq!(b.on_tick(2 * S, &mut rng), vec![DepotOutput::Persist]);
    assert_eq!(b.epoch(), None);
    b.persist_done(2 * S, true, &mut rng);
    let new_b = b.epoch().unwrap();
    assert_ne!(new_b, old_b);
    assert!(b.persist().unwrap().earlier.contains(&old_b));
    // And stores again in it.
    b.on_raw(3 * S, &grp_with(&other, 2, &Path::empty(2)), &mut rng);
    assert_eq!(log.borrow().held(1), 1);
    assert_eq!(b.state(), DepotState::Running);
}

/// A channel packet carrying the largest version 1 record: 147 bytes.
fn grp_big(n: u8) -> RawPacket {
    RawPacket {
        payload: channel::seal(&member(), &[n; 125]).unwrap(),
        ..grp(0, &Path::empty(2))
    }
}

/// A 16-hop reply path: 32 bytes, the longest a request may name.
fn far() -> Path {
    let b: Vec<u8> = (0..32).collect();
    path(&b)
}

#[test]
fn a_list_is_fitted_to_a_long_reply_path() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    for n in 0..40u8 {
        d.on_raw(0, &grp(n, &Path::empty(2)), &mut rng);
    }
    let epoch = d.epoch().unwrap();
    let r = request(1, stamp(S), epoch, Op::List { since: 0, max: 32 }, &far());
    let t = txs(&d.on_raw(S, &r, &mut rng));
    assert_eq!(t.len(), 1);
    let (_, list) = open_list(&t[0].1);
    // 26 + 4n <= 172 - 32.
    assert_eq!(list.prefixes.len(), 28);
    assert!(list.more);
    assert_eq!(list.through, 28);
}

#[test]
fn a_replay_that_cannot_fit_is_reported_held_in_the_status() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let big = grp_big(1);
    let small = grp(2, &Path::empty(2));
    d.on_raw(0, &big, &mut rng);
    d.on_raw(0, &small, &mut rng);
    let epoch = d.epoch().unwrap();
    let prefixes =
        heapless::Vec::from_slice(&[hash_of(&big).prefix(), hash_of(&small).prefix()]).unwrap();
    let r = request(1, stamp(S), epoch, Op::Get { prefixes }, &far());
    let out = d.on_raw(S, &r, &mut rng);
    assert!(out.iter().any(|o| matches!(
        o,
        DepotOutput::Omitted {
            what: Omitted::Replay,
            count: 1,
            path_bytes: 32,
            ..
        }
    )));
    let t = txs(&out);
    // A 159-byte replay does not fit along 32 path bytes; the small one does.
    assert_eq!(t.len(), 2);
    let (_, s) = open_status(&t[0].1);
    assert_eq!((s.code, s.n, s.bitmap), (StatusCode::Done, 2, 0b11));
    let p = open_replay(&keys().link, &t[1].1.payload, &[hash_of(&small).prefix()]).unwrap();
    assert_eq!(p, canonical_of(&small));
}

#[cfg(feature = "raptorq")]
#[test]
fn a_push_that_cannot_fit_is_neither_charged_nor_cached() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    d.on_raw(0, &grp_big(1), &mut rng);
    let epoch = d.epoch().unwrap();
    let push = request(
        1,
        stamp(S),
        epoch,
        Op::Push {
            since: 0,
            lacking: 0,
        },
        &far(),
    );
    // 162-byte symbols do not fit along 32 path bytes: nothing is sent, and
    // the machine says so.
    let out = d.on_raw(S, &push, &mut rng);
    assert!(txs(&out).is_empty());
    assert!(matches!(
        out.as_slice(),
        [DepotOutput::Omitted {
            what: Omitted::PushSymbols,
            count: 1,
            path_bytes: 32,
            ..
        }]
    ));
    assert_eq!(d.send_counter(), 0);
    // Not cached: once a packet that fits is held, the same request is
    // answered with a batch of it.
    d.on_raw(2 * S, &grp(2, &Path::empty(2)), &mut rng);
    let t = txs(&d.on_raw(2 * S, &push, &mut rng));
    assert_eq!(kind(&t[0].1), LinkKind::Batch);
    let (_, batch) = crate::link::open_batch(&keys().link, &t[0].1.payload).unwrap();
    assert_eq!(batch.k, 1);
    // Not charged: the path still has its full allowance less this answer.
    let list = Op::List { since: 0, max: 4 };
    for tag in 10..(10 + 32 - t.len() as u32) {
        let t = txs(&d.on_raw(
            2 * S,
            &request(tag, stamp(2 * S), epoch, list.clone(), &far()),
            &mut rng,
        ));
        assert_eq!(kind(&t[0].1), LinkKind::List);
    }
    let t = txs(&d.on_raw(
        2 * S,
        &request(99, stamp(2 * S), epoch, list, &far()),
        &mut rng,
    ));
    assert_eq!(open_status(&t[0].1).1.code, StatusCode::OverLimit);
}

#[test]
fn a_failed_record_write_is_retried_and_nothing_is_used_until_durable() {
    let mut rng = rng();
    let mut d = Depot::with_slot(keys(), vec![], mem(), 0).unpaced();
    assert_eq!(d.on_tick(0, &mut rng), vec![DepotOutput::Persist]);
    let mut now = 0;
    for wait in [S, 10 * S, MIN, 10 * MIN, 10 * MIN] {
        assert!(d.persist_done(now, false, &mut rng).is_empty());
        assert_eq!(d.next_deadline(), Some(now + wait));
        assert!(d.on_tick(now + wait - 1, &mut rng).is_empty());
        now += wait;
        assert_eq!(d.on_tick(now, &mut rng), vec![DepotOutput::Persist]);
        assert!(d.on_raw(now, &grp(1, &Path::empty(2)), &mut rng).is_empty());
    }
    d.persist_done(now, true, &mut rng);
    assert!(d.epoch().is_some());
    d.on_raw(now, &grp(1, &Path::empty(2)), &mut rng);
    assert_eq!(d.store().held(0), 1);
}

// ----- provisioning and revocation -----

#[test]
fn provisioning_bytes_and_revocation_by_invite_version() {
    let mut rng = rng();
    let areas = vec![path(&[0xc1, 0xc2]), path(&[0xd1, 0xd2, 0xe1, 0xe2])];
    let prov = Provisioning {
        keys: keys(),
        area_paths: areas.clone(),
    };
    let bytes = prov.to_bytes().unwrap();
    assert_eq!(bytes.len(), 86 + 3 + 5);
    let back = Provisioning::from_bytes(&bytes).unwrap();
    assert_eq!(back.area_paths, areas);
    assert_eq!(back.keys.depot_id, ID);
    assert!(Provisioning::from_bytes(&bytes[..bytes.len() - 1]).is_err());

    let mut d = Depot::with_slot(back.keys, back.area_paths, mem(), 0).unpaced();
    d.on_tick(0, &mut rng);
    d.persist_done(0, true, &mut rng);
    let epoch = d.epoch().unwrap();

    // Idle announcements go zero-hop and along each provisioned area path.
    let t = txs(&advance(&mut d, &mut rng, 0, 31 * MIN));
    let vias: Vec<Vec<u8>> = t.iter().map(|(_, r)| r.path.bytes().to_vec()).collect();
    assert_eq!(
        vias,
        vec![vec![], vec![0xc1, 0xc2], vec![0xd1, 0xd2, 0xe1, 0xe2]]
    );

    // The organiser revokes the depot: invite version 2 without it. The
    // depot does not read invites; it stores the update like any packet.
    let mut invite = Invite {
        version: 1,
        secret: ChannelSecret(SECRET),
        valid_from: 0,
        valid_until: u32::MAX,
        depots: heapless::Vec::from_slice(&[ID]).unwrap(),
        region: heapless::String::new(),
        event_name: heapless::String::new(),
        espnow_channel: None,
    };
    let update = InviteUpdate {
        version: 2,
        valid_until: u32::MAX,
        depots: heapless::Vec::from_slice(&[DepotId([0x55; 4])]).unwrap(),
    };
    assert!(invite.apply_update(&update));
    assert!(!invite.depots.contains(&d.depot_id()));
    let now = 32 * MIN;
    d.on_raw(now, &grp(3, &Path::empty(2)), &mut rng);
    assert_eq!(d.store().held(0), 1);

    // After the event the organiser removes the channel; a replacement
    // depot ID provisioned into the slot gets a new epoch, and requests
    // sealed for the old depot are ignored.
    d.remove().unwrap();
    let (store, _) = d.into_parts();
    assert_eq!(store.epoch(0), None);
    let new_id = DepotId([0x55; 4]);
    let mut d = Depot::with_slot(
        DepotChannelKeys::for_depot(&member(), new_id),
        vec![],
        store,
        0,
    )
    .unpaced();
    d.on_tick(now, &mut rng);
    d.persist_done(now, true, &mut rng);
    assert_ne!(d.epoch(), Some(epoch));
    let r = request(
        1,
        stamp(now),
        epoch,
        Op::List { since: 0, max: 4 },
        &path(&[1, 2]),
    );
    assert!(d.on_raw(now, &r, &mut rng).is_empty());
}

/// The keyed record reader before version 2 existed: version 1 only, and no
/// rollback time.
fn read_v1_record(b: &[u8]) -> Result<(Slot, StoreEpoch, Vec<StoreEpoch>), Error> {
    let (&version, rest) = b.split_first().ok_or(Error::Truncated)?;
    if version != 1 {
        return Err(Error::UnknownVersion);
    }
    if rest.len() < 4 {
        return Err(Error::Truncated);
    }
    let n = usize::from(rest[3]);
    if n > MAX_EARLIER_EPOCHS {
        return Err(Error::TooLong);
    }
    if rest.len() != 4 + 2 * n {
        return Err(Error::BadLength);
    }
    let mut earlier = Vec::new();
    for c in rest[4..].chunks_exact(2) {
        earlier.push(StoreEpoch(u16::from_le_bytes([c[0], c[1]])));
    }
    Ok((
        rest[0],
        StoreEpoch(u16::from_le_bytes([rest[1], rest[2]])),
        earlier,
    ))
}

#[test]
fn a_depot_that_never_rolled_back_writes_a_version_1_record() {
    let mut rng = rng();
    let d = running(mem(), &mut rng);
    let p = d.persist().unwrap();
    assert_eq!(p.rollback_at, 0);
    let b = p.to_bytes();
    assert_eq!(b[0], 1);
    assert_eq!(b.len(), 5 + 2 * p.earlier.len());
    let (slot, epoch, earlier) = read_v1_record(&b).unwrap();
    assert_eq!((slot, epoch), (p.slot, p.epoch));
    assert_eq!(earlier, p.earlier.to_vec());
    // Version 2 only once a rollback time is saved.
    let rolled = DepotPersist {
        rollback_at: 1,
        ..p
    };
    let b2 = rolled.to_bytes();
    assert_eq!(b2[0], 2);
    assert_eq!(b2.len(), 9 + 2 * rolled.earlier.len());
    assert_eq!(DepotPersist::from_bytes(&b2).unwrap(), rolled);
}

#[test]
fn persist_record_round_trip_and_newer_version() {
    let p = DepotPersist {
        slot: 3,
        epoch: StoreEpoch(0xbeef),
        earlier: heapless::Vec::from_slice(&[StoreEpoch(1), StoreEpoch(2)]).unwrap(),
        rollback_at: 4242,
    };
    let b = p.to_bytes();
    assert_eq!(b.len(), 13);
    assert_eq!(DepotPersist::from_bytes(&b).unwrap(), p);
    let mut newer = b.clone();
    newer[0] = 3;
    assert_eq!(DepotPersist::from_bytes(&newer), Err(Error::UnknownVersion));
    assert_eq!(DepotPersist::from_bytes(&b[..12]), Err(Error::BadLength));
    // A version 1 record has no rollback time.
    let v1 = [1u8, 3, 0xef, 0xbe, 2, 1, 0, 2, 0];
    let old = DepotPersist::from_bytes(&v1).unwrap();
    assert_eq!(
        (old.slot, old.epoch, old.rollback_at),
        (3, StoreEpoch(0xbeef), 0)
    );
    assert_eq!(old.earlier.len(), 2);
}

#[test]
fn the_hourly_limit_is_saved_with_the_epoch_and_survives_a_restart() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let list = Op::List { since: 0, max: 4 };
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let ahead = stamp(now) + 3 * 3600;
    let first = d.epoch().unwrap();
    d.on_raw(
        now,
        &request(1, ahead, first, list.clone(), &reply),
        &mut rng,
    );
    // Not counted until the epoch is in use: the record offered carries it.
    assert!(d.persist().unwrap().rollback_at > 0);
    d.persist_done(now, true, &mut rng);
    let second = d.epoch().unwrap();

    // Power cycle ten minutes later: the limit is still in force.
    let (mut store, persisted) = d.into_parts();
    let persisted = DepotPersist::from_bytes(&persisted.unwrap().to_bytes()).unwrap();
    assert!(persisted.rollback_at > 0);
    assert_eq!(store.restart(), Recovery::Intact);
    let mut d = Depot::new(keys(), vec![], store, Some(persisted)).unpaced();
    let t = 10 * MIN;
    d.on_tick(t, &mut rng);
    let ahead = d.running_secs() + 3 * 3600;
    let out = d.on_raw(t, &request(2, ahead, second, list, &reply), &mut rng);
    assert!(!out.contains(&DepotOutput::Persist), "{out:?}");
    assert_eq!(d.epoch(), Some(second));
}

#[test]
fn a_failed_epoch_write_does_not_start_the_hourly_limit() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let list = Op::List { since: 0, max: 4 };
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let ahead = stamp(now) + 3 * 3600;
    let first = d.epoch().unwrap();
    d.on_raw(now, &request(1, ahead, first, list, &reply), &mut rng);
    // The write fails: the depot has no epoch in use yet, and no limit.
    d.persist_done(now, false, &mut rng);
    assert_eq!(d.epoch(), None);
    assert_eq!(d.rollback_at, 0);
}

// ----- area push -----

#[cfg(feature = "raptorq")]
#[test]
fn push_sends_a_batch_then_symbols_and_needs_get_at_most_3_rounds() {
    use crate::fec::push::BatchDecoder;
    use crate::link::{open_batch, open_push_symbol};

    let mut rng = rng();
    let (mut d, pkts) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let before = d.send_counter();
    let push = request(
        1,
        stamp(now),
        epoch,
        Op::Push {
            since: 0,
            lacking: 1,
        },
        &reply,
    );
    let t = txs(&d.on_raw(now, &push, &mut rng));
    // The batch, then lacking + 2 repair symbols.
    assert_eq!(t.len(), 4);
    assert_eq!(
        d.send_counter(),
        before + 1,
        "a batch takes a send counter value"
    );
    assert_eq!(t[0].0, Priority::Replay);
    let (h, batch) = open_batch(&keys().link, &t[0].1.payload).unwrap();
    assert_eq!(h.epoch, epoch);
    assert_eq!(batch.k, 3);
    // A listener holding packets 0 and 2 decodes packet 1 from the repairs.
    let held = |p: &Prefix| {
        [0, 2]
            .iter()
            .map(|&i| &pkts[i])
            .find(|r| hash_of(r).prefix() == *p)
            .map(|r| r.payload.to_vec())
    };
    let mut dec = BatchDecoder::with_batch(&batch, held);
    for (p, raw) in &t[1..] {
        assert_eq!(*p, Priority::PushSymbol);
        assert_eq!(raw.path.bytes(), &[1, 2]);
        let (_, sym) = open_push_symbol(&keys().link, &raw.payload).unwrap();
        assert!(sym.esi >= 3);
        dec.add_symbol(sym.esi, &sym.symbol);
    }
    let out = dec.decode().unwrap();
    assert!(out.iter().any(|p| p[..] == canonical_of(&pkts[1])[..]));

    // A need with a missing bitmap gets exactly those source symbols.
    let need = |tag, missing| {
        request(
            tag,
            stamp(now),
            epoch,
            Op::Need {
                batch_id: batch.batch_id,
                count: 1,
                missing,
            },
            &reply,
        )
    };
    let t = txs(&d.on_raw(now, &need(2, 0b010), &mut rng));
    let esis: Vec<u16> = t
        .iter()
        .map(|(_, r)| open_push_symbol(&keys().link, &r.payload).unwrap().1.esi)
        .collect();
    assert_eq!(esis, vec![1]);
    // An empty bitmap gets count + 1 repairs; three rounds, then nothing.
    assert_eq!(txs(&d.on_raw(now, &need(3, 0), &mut rng)).len(), 2);
    assert_eq!(txs(&d.on_raw(now, &need(4, 0), &mut rng)).len(), 2);
    assert!(d.on_raw(now, &need(5, 0), &mut rng).is_empty());
    // A need for a batch the depot does not have is ignored.
    let unknown = request(
        6,
        stamp(now),
        epoch,
        Op::Need {
            batch_id: 0x7777,
            count: 1,
            missing: 0,
        },
        &reply,
    );
    assert!(d.on_raw(now, &unknown, &mut rng).is_empty());
}

// ----- transmit order and bounds -----

#[test]
fn outputs_waiting_together_come_out_in_transmit_order() {
    let mut rng = rng();
    let (mut d, pkts) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let prefixes: heapless::Vec<Prefix, 16> = pkts
        .iter()
        .map(|p| hash_of(p).prefix())
        .chain([Prefix([0; 4])])
        .collect();
    let r = request(
        1,
        stamp(10 * S),
        epoch,
        Op::Get { prefixes },
        &path(&[1, 2]),
    );
    let order: Vec<Priority> = txs(&d.on_raw(10 * S, &r, &mut rng))
        .iter()
        .map(|(p, _)| *p)
        .collect();
    assert_eq!(
        order,
        vec![
            Priority::Status,
            Priority::Replay,
            Priority::Replay,
            Priority::Replay
        ]
    );
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted);
}

#[test]
fn a_get_never_makes_more_than_17_packets() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let mut prefixes: heapless::Vec<Prefix, 16> = heapless::Vec::new();
    for n in 0..16u8 {
        let p = grp(n, &Path::empty(2));
        d.on_raw(S, &p, &mut rng);
        prefixes.push(hash_of(&p).prefix()).unwrap();
    }
    let epoch = d.epoch().unwrap();
    let r = request(
        1,
        stamp(10 * S),
        epoch,
        Op::Get { prefixes },
        &path(&[1, 2]),
    );
    let t = txs(&d.on_raw(10 * S, &r, &mut rng));
    assert_eq!(t.len(), 16);
    assert!(t.iter().all(|(p, _)| *p == Priority::Replay));
}

// ----- follow-ups from the depot machine review (spec #135) -----

/// A packet with a 2-byte record number, so tests can store hundreds.
fn grp_n(i: u16, arrival: &Path) -> RawPacket {
    let mut record = [0u8; 20];
    record[..2].copy_from_slice(&i.to_le_bytes());
    let payload = channel::seal(&member(), &record).unwrap();
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: arrival.clone(),
        payload,
    }
}

#[test]
fn evicted_prefixes_are_not_announced() {
    let mut rng = rng();
    // Five blocks: the log turns over many times inside one HOLD.
    let mut d = running(MemStore::new(5, 4096).unwrap(), &mut rng);
    for i in 0..400u16 {
        d.on_raw(S + Millis::from(i), &grp_n(i, &Path::empty(2)), &mut rng);
    }
    assert!(d.store().is_full(0));
    assert!(d.store().held(0) < 400);
    let got = announcements_over(&mut d, &mut rng, S + 400);
    let announced: Vec<Prefix> = got.into_iter().flat_map(|(_, p)| p).collect();
    assert!(!announced.is_empty());
    let mut buf = [0u8; 184];
    for p in &announced {
        assert!(
            d.store_mut()
                .get_by_prefix(0, p, &mut buf)
                .unwrap()
                .is_some(),
            "announced a prefix the store no longer holds"
        );
    }
}

#[test]
fn an_announcement_round_is_not_lost_to_a_failed_counter_raise() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let raw = grp(1, &path(&[0x01, 0x01]));
    d.on_raw(S, &raw, &mut rng);
    let prefix = hash_of(&raw).prefix();
    // One counter value left under the ceiling, and the raise that HOLD
    // needs fails: the store goes STUCK and recovers 10 minutes later.
    let ceiling = d.store_mut().raise_send_ceiling(0).unwrap();
    d.send = ceiling - 1;
    d.store_mut().fail_next_writes(2);
    // Up to the first idle announcement, which lists it again.
    let carrying: Vec<Vec<u8>> = txs(&advance(&mut d, &mut rng, S, 25 * MIN))
        .into_iter()
        .map(|(_, raw)| (raw.path.bytes().to_vec(), open_announce(&raw).1))
        .filter(|(_, a)| a.prefixes.contains(&prefix))
        .map(|(via, _)| via)
        .collect();
    assert_eq!(d.state(), DepotState::Running);
    // Both rounds, each zero-hop and along the arrival path.
    let zero: Vec<u8> = vec![];
    let back = vec![0x01, 0x01];
    assert_eq!(carrying, vec![zero.clone(), back.clone(), zero, back]);
}

#[test]
fn a_record_replaced_during_its_write_is_written_again_before_use() {
    let mut rng = rng();
    let mut d = Depot::with_slot(keys(), vec![], mem(), 0).unpaced();
    assert_eq!(d.on_tick(0, &mut rng), vec![DepotOutput::Persist]);
    let first = d.persist().unwrap().epoch;
    // A second new epoch while the first record's write is unanswered (a
    // new log found during the write): no second write is offered.
    let mut out = Vec::new();
    d.new_epoch(&mut rng, &mut out);
    assert!(out.is_empty());
    let second = d.persist().unwrap();
    assert_ne!(second.epoch, first);
    assert!(second.earlier.contains(&first));
    // The write in flight held the first epoch: it is not used, and the
    // current record is written next.
    assert_eq!(
        d.persist_done(S, true, &mut rng),
        vec![DepotOutput::Persist]
    );
    assert_eq!(d.epoch(), None);
    assert!(d.persist_done(2 * S, true, &mut rng).is_empty());
    assert_eq!(d.epoch(), Some(second.epoch));
}

#[test]
fn a_replaced_record_whose_write_failed_is_retried() {
    let mut rng = rng();
    let mut d = Depot::with_slot(keys(), vec![], mem(), 0).unpaced();
    d.on_tick(0, &mut rng);
    let mut out = Vec::new();
    d.new_epoch(&mut rng, &mut out);
    let second = d.persist().unwrap().epoch;
    assert!(d.persist_done(S, false, &mut rng).is_empty());
    assert_eq!(d.next_deadline(), Some(2 * S));
    assert_eq!(d.on_tick(2 * S, &mut rng), vec![DepotOutput::Persist]);
    d.persist_done(2 * S, true, &mut rng);
    assert_eq!(d.epoch(), Some(second));
}

#[test]
fn a_failed_remove_keeps_the_store_and_can_be_retried() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    d.on_raw(S, &grp(1, &Path::empty(2)), &mut rng);
    // A failed write leaves the store faulted until recovery.
    d.store_mut().set_fail_writes(true);
    assert!(d.store_mut().raise_ceilings(true, None).is_err());
    d.store_mut().set_fail_writes(false);
    assert!(d.remove().is_err());
    // Nothing lost: the depot still holds its store and the channel.
    assert!(d.store().epoch(0).is_some());
    assert_eq!(d.store_mut().recover().unwrap(), Recovery::Intact);
    d.remove().unwrap();
    let (store, _) = d.into_parts();
    assert_eq!(store.epoch(0), None);
}

#[cfg(not(feature = "raptorq"))]
#[test]
fn without_raptorq_a_push_gets_a_code_0_status_and_a_need_nothing() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let push = request(
        1,
        stamp(now),
        epoch,
        Op::Push {
            since: 0,
            lacking: 3,
        },
        &reply,
    );
    let t = txs(&d.on_raw(now, &push, &mut rng));
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].0, Priority::Status);
    assert_eq!(t[0].1.path, reply.reversed());
    let (_, s) = open_status(&t[0].1);
    assert_eq!((s.code, s.n, s.bitmap), (StatusCode::Done, 0, 0));
    let need = request(
        2,
        stamp(now),
        epoch,
        Op::Need {
            batch_id: 1,
            count: 3,
            missing: 0,
        },
        &reply,
    );
    assert!(txs(&d.on_raw(now, &need, &mut rng)).is_empty());
}

// ----- announcement log and area path replacement -----

#[test]
fn announcement_log_keeps_the_newest_eight_first() {
    let mut rng = rng();
    let mut d = Depot::with_slot(keys(), vec![path(&[0xa1, 0xa2])], mem(), 0).unpaced();
    d.on_tick(0, &mut rng);
    d.persist_done(0, true, &mut rng);
    // Idle announcements: each is zero-hop plus area path 1.
    advance(&mut d, &mut rng, S, 3 * HOUR);
    let log: Vec<AnnouncementLog> = d.announcements().copied().collect();
    assert_eq!(log.len(), MAX_ANNOUNCEMENTS);
    assert!(log.windows(2).all(|w| w[0].depot_time >= w[1].depot_time));
    // Newest first: the last one sent is area path 1, before it zero-hop.
    assert_eq!((log[0].kind, log[0].where_), (0, 1));
    assert_eq!((log[1].kind, log[1].where_), (0, 0));
    assert_eq!(log[0].depot_time, log[1].depot_time);
    assert!(log[0].depot_time > log[2].depot_time);
}

#[test]
fn a_hold_announcement_is_logged_as_new_prefixes_by_arrival_path() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let arrival = path(&[0xa1, 0xa2, 0xb1, 0xb2]);
    d.on_raw(5 * S, &grp(1, &arrival), &mut rng);
    d.on_tick(25 * S, &mut rng);
    let log: Vec<AnnouncementLog> = d.announcements().copied().collect();
    assert_eq!(log.len(), 2);
    assert_eq!(
        (log[0].kind, log[0].where_, log[0].prefixes),
        (1, WHERE_ARRIVAL, 1)
    );
    assert_eq!((log[1].kind, log[1].where_, log[1].prefixes), (1, 0, 1));
}

#[test]
fn replacing_area_paths_keeps_epoch_and_store() {
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    d.on_raw(S, &grp(1, &Path::empty(2)), &mut rng);
    let epoch = d.epoch();
    d.set_area_paths(vec![path(&[0xc1, 0xc2])]);
    assert_eq!(d.area_paths(), &[path(&[0xc1, 0xc2])]);
    assert_eq!(d.epoch(), epoch);
    assert_eq!(d.store().held(0), 1);
}

#[test]
fn a_new_epoch_arms_the_idle_deadline_at_once() {
    let mut rng = rng();
    let mut d = Depot::with_slot(keys(), vec![], mem(), 0).unpaced();
    d.on_tick(0, &mut rng);
    d.persist_done(0, true, &mut rng);
    assert!(d.epoch().is_some());
    assert!(d.next_deadline().is_some());
}

#[test]
fn the_announcement_log_holds_the_running_time_that_was_sent() {
    let mut rng = rng();
    let mut d = Depot::with_slot(keys(), vec![path(&[0xa1, 0xa2])], mem(), 0).unpaced();
    d.on_tick(0, &mut rng);
    d.persist_done(0, true, &mut rng);
    let out = advance(&mut d, &mut rng, S, 31 * MIN);
    let sent: Vec<u32> = txs(&out)
        .iter()
        .map(|(_, raw)| open_announce(raw).1.depot_time)
        .collect();
    assert!(!sent.is_empty());
    let logged: Vec<u32> = d.announcements().map(|a| a.depot_time).collect();
    let mut newest_first = sent.clone();
    newest_first.reverse();
    assert_eq!(logged, newest_first);
    assert!(logged[0] >= START_SKIP_S);
    // The last tick was a minute after the announcement.
    assert_eq!(d.running_secs(), logged[0] + 60);
}

// ---- sharing the channel ----

/// Hands the depot its deadlines until nothing waits for the radio; returns
/// when each packet was handed over and its raw length.
fn paced_out(
    d: &mut Depot<MemStore>,
    rng: &mut Xorshift,
    first: Vec<DepotOutput>,
    now: Millis,
) -> Vec<(Millis, usize, RawPacket)> {
    let mut sent: Vec<(Millis, usize, RawPacket)> = Vec::new();
    let mut take = |at: Millis, out: &[DepotOutput]| {
        for o in out {
            if let DepotOutput::Transmit { raw, .. } = o {
                sent.push((at, raw.len(), RawPacket::decode(raw).unwrap()));
            }
        }
    };
    take(now, &first);
    let mut guard = 0;
    while d.waiting() > 0 {
        guard += 1;
        assert!(guard < 1000, "the queue does not drain");
        let at = d.next_deadline().expect("a deadline while packets wait");
        let out = d.on_tick(at, rng);
        take(at, &out);
    }
    sent
}

#[test]
fn replies_wait_out_the_turnaround_and_are_spaced_for_the_path() {
    let mut rng = rng();
    let (mut d, pkts) = with_three(&mut rng);
    // The announcements of the three are over.
    d.on_tick(30 * S, &mut rng);
    d.on_tick(100 * S, &mut rng);
    d.paced = true;
    let epoch = d.epoch().unwrap();
    let want: Vec<Prefix> = pkts.iter().map(|p| hash_of(p).prefix()).collect();
    let radio = RadioParams::UK_NARROW;
    for (reply, hops) in [
        (Path::empty(2), 0usize),
        (path(&[0xa1, 0xa2]), 1),
        (path(&[0xa1, 0xa2, 0xb1, 0xb2]), 2),
        (path(&[0xa1, 0xa2, 0xb1, 0xb2, 0xc1, 0xc2]), 3),
    ] {
        let now = (200 + 100 * hops as Millis) * S;
        let prefixes = heapless::Vec::from_slice(&want).unwrap();
        let req = request(
            10 + hops as u32,
            stamp(now),
            epoch,
            Op::Get { prefixes },
            &reply,
        );
        let out = d.on_raw(now, &req, &mut rng);
        assert!(
            txs(&out).is_empty(),
            "nothing within TURNAROUND of a packet"
        );
        let sent = paced_out(&mut d, &mut rng, out, now);
        assert_eq!(sent.len(), 3);
        assert!(sent.iter().all(|(_, _, p)| kind(p) == LinkKind::Replay));
        assert_eq!(sent[0].0, now + TURNAROUND);
        for k in 1..3 {
            // The airtime of the one before, then BURST_GAP zero-hop, or
            // the time for the first two repeaters to pass it on.
            let len = sent[k - 1].1;
            let gap = match hops {
                0 => crate::radio::BURST_GAP,
                1 => radio.forward_ms(len),
                _ => 2 * radio.forward_ms(len),
            };
            assert_eq!(sent[k].0 - sent[k - 1].0, radio.airtime_ms(len) + gap);
        }
    }
}

#[test]
fn a_packet_heard_while_packets_wait_puts_the_next_one_back() {
    let mut rng = rng();
    let (mut d, pkts) = with_three(&mut rng);
    d.on_tick(30 * S, &mut rng);
    d.on_tick(100 * S, &mut rng);
    d.paced = true;
    let epoch = d.epoch().unwrap();
    let now = 200 * S;
    let prefixes =
        heapless::Vec::from_slice(&[hash_of(&pkts[0]).prefix(), hash_of(&pkts[1]).prefix()])
            .unwrap();
    let req = request(1, stamp(now), epoch, Op::Get { prefixes }, &Path::empty(2));
    d.on_raw(now, &req, &mut rng);
    let first = d.on_tick(now + TURNAROUND, &mut rng);
    assert_eq!(txs(&first).len(), 1);
    let due = d.next_deadline().unwrap();
    // Something is heard just before the second replay is due.
    let out = d.on_raw(due - 1, &grp(9, &Path::empty(2)), &mut rng);
    assert!(txs(&out).is_empty());
    assert!(txs(&d.on_tick(due, &mut rng)).is_empty());
    assert_eq!(d.next_deadline(), Some(due - 1 + TURNAROUND));
    assert_eq!(txs(&d.on_tick(due - 1 + TURNAROUND, &mut rng)).len(), 1);
}

#[test]
fn a_status_goes_ahead_of_replays_already_waiting() {
    let mut rng = rng();
    let (mut d, pkts) = with_three(&mut rng);
    d.on_tick(30 * S, &mut rng);
    d.on_tick(100 * S, &mut rng);
    d.paced = true;
    let epoch = d.epoch().unwrap();
    let now = 200 * S;
    let want: Vec<Prefix> = pkts.iter().map(|p| hash_of(p).prefix()).collect();
    let prefixes = heapless::Vec::from_slice(&want).unwrap();
    let get = request(1, stamp(now), epoch, Op::Get { prefixes }, &Path::empty(2));
    let out = d.on_raw(now, &get, &mut rng);
    let hashes = heapless::Vec::from_slice(&[hash_of(&pkts[0])]).unwrap();
    let check = request(
        2,
        stamp(now),
        epoch,
        Op::Check { hashes },
        &path(&[0xa1, 0xa2]),
    );
    let more = d.on_raw(now + 50, &check, &mut rng);
    assert!(txs(&more).is_empty());
    let sent = paced_out(&mut d, &mut rng, out, now);
    let kinds: Vec<LinkKind> = sent.iter().map(|(_, _, p)| kind(p)).collect();
    assert_eq!(
        kinds,
        vec![
            LinkKind::Status,
            LinkKind::Replay,
            LinkKind::Replay,
            LinkKind::Replay
        ]
    );
}

#[test]
fn hops_are_read_past_transport_codes_and_only_for_direct_packets() {
    // Direct, two hops of two bytes.
    assert_eq!(hops_of(&[0x3e, 0x42, 1, 2, 3, 4, 0x6b]), 2);
    // Zero-hop.
    assert_eq!(hops_of(&[0x3e, 0x00, 0x6b]), 0);
    // Direct with transport codes: path_len follows the four code bytes.
    assert_eq!(hops_of(&[0x3f, 0xaa, 0xbb, 0xcc, 0xdd, 0x41, 1, 2]), 1);
    // A flood, scoped or not, has no hops to wait for.
    assert_eq!(hops_of(&[0x19, 0x42, 1, 2, 3, 4]), 0);
    assert_eq!(hops_of(&[0x18, 0x42, 0xbb, 0xcc, 0xdd, 0x41, 1, 2]), 0);
}

#[test]
fn a_request_from_the_future_in_the_depots_epoch_takes_a_new_epoch() {
    // A member holds a depot time the depot cannot have reported: the depot
    // went back (restored from a snapshot, or wiped and given its old epoch).
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let old = d.epoch().unwrap();
    let list = Op::List { since: 0, max: 4 };
    let now = 10 * S;
    let ahead = stamp(now) + 3 * 3600;
    let reply = path(&[1, 2]);

    // Not answered; a new epoch is drawn and asked to be written.
    let out = d.on_raw(now, &request(1, ahead, old, list.clone(), &reply), &mut rng);
    assert_eq!(out, vec![DepotOutput::Persist]);
    let rec = d.persist().unwrap();
    assert_ne!(rec.epoch, old);
    assert!(rec.earlier.contains(&old));
    // Nothing is used until it is durable.
    assert_eq!(d.epoch(), None);
    d.persist_done(now, true, &mut rng);
    let new = d.epoch().unwrap();
    assert_eq!(new, rec.epoch);

    // The next request, still naming the old epoch, learns the new one.
    let t = txs(&d.on_raw(now, &request(2, ahead, old, list, &reply), &mut rng));
    let (h, s) = open_status(&t[0].1);
    assert_eq!((h.epoch, s.code), (new, StatusCode::Stale));
}

#[test]
fn a_replayed_request_never_moves_a_depot_that_did_not_go_back() {
    // Honest stamps are times the depot reported, so a recorded request is
    // never ahead of the clock of a depot that kept running.
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let epoch = d.epoch().unwrap();
    let list = Op::List { since: 0, max: 4 };
    let reply = path(&[1, 2]);
    let t0 = 10 * S;
    let recorded = request(1, stamp(t0), epoch, list, &reply);
    assert_eq!(txs(&d.on_raw(t0, &recorded, &mut rng)).len(), 1);
    for later in [t0 + MIN, t0 + 3 * MIN, t0 + 30 * MIN] {
        let out = d.on_raw(later, &recorded, &mut rng);
        assert!(!out.contains(&DepotOutput::Persist), "no epoch change");
        assert_eq!(d.epoch(), Some(epoch));
    }
}

#[test]
fn requests_from_the_future_change_the_epoch_at_most_once_an_hour() {
    let mut rng = rng();
    let (mut d, _) = with_three(&mut rng);
    let list = Op::List { since: 0, max: 4 };
    let reply = path(&[1, 2]);
    let now = 10 * S;
    let ahead = stamp(now) + 3 * 3600;
    let first = d.epoch().unwrap();
    d.on_raw(
        now,
        &request(1, ahead, first, list.clone(), &reply),
        &mut rng,
    );
    d.persist_done(now, true, &mut rng);
    let second = d.epoch().unwrap();
    assert_ne!(first, second);

    // Another within the hour, in the new epoch: ignored.
    let out = d.on_raw(
        now + MIN,
        &request(2, ahead, second, list.clone(), &reply),
        &mut rng,
    );
    assert!(out.is_empty());
    assert_eq!(d.epoch(), Some(second));

    // After the hour it is honoured again.
    let later = now + 61 * MIN;
    advance(&mut d, &mut rng, now + MIN, later);
    let ahead = stamp(later) + 3 * 3600;
    let out = d.on_raw(later, &request(3, ahead, second, list, &reply), &mut rng);
    assert_eq!(out, vec![DepotOutput::Persist]);
}

#[test]
fn a_saved_limit_ahead_of_the_clock_does_not_block_a_new_epoch() {
    // The store and its time ceiling are lost, the keyed record is kept:
    // the clock restarts near 0 while the saved time is from the old timeline.
    let mut rng = rng();
    let mut d = running(mem(), &mut rng);
    let list = Op::List { since: 0, max: 4 };
    let reply = path(&[1, 2]);
    let t = 48 * HOUR;
    advance(&mut d, &mut rng, 0, t);
    let e = d.epoch().unwrap();
    let ahead = stamp(t) + 3 * 3600;
    d.on_raw(t, &request(1, ahead, e, list.clone(), &reply), &mut rng);
    d.persist_done(t, true, &mut rng);
    let (mut store, persisted) = d.into_parts();
    let persisted = persisted.unwrap();
    assert!(persisted.rollback_at > 40 * 3600);
    store.lose_log();
    assert!(matches!(store.restart(), Recovery::NewLog(_)));
    let mut d = Depot::new(keys(), vec![], store, Some(persisted)).unpaced();
    assert_eq!(d.on_tick(0, &mut rng), vec![DepotOutput::Persist]);
    d.persist_done(0, true, &mut rng);
    let e2 = d.epoch().unwrap();
    let t2 = 2 * HOUR;
    advance(&mut d, &mut rng, 0, t2);
    let ahead = d.running_secs() + 3 * 3600;
    let out = d.on_raw(t2, &request(2, ahead, e2, list, &reply), &mut rng);
    assert_eq!(out, vec![DepotOutput::Persist]);
}

//! Two members and a real depot on a fake clock, driven the way firmware and
//! the app drive them: each wakes only at its own `next_deadline` (or when a
//! packet arrives). The same scenarios are also stepped every second, ticking
//! everything; both drivers must reach the same outcome, and after a host has
//! done all the work a node asks for, no `next_deadline` may be at or before
//! the current time.

#![cfg(feature = "alloc")]

use meshkeep_core::MessageId;
use meshkeep_core::depot::store::MemStore;
use meshkeep_core::depot::{Depot, DepotOutput};
use meshkeep_core::keys::{ChannelSecret, DepotChannelKeys, MemberKeys};
use meshkeep_core::member::{Member, MemberConfig, MemberEvent, MemberOutput, MemberTerms};
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::raw::{PT_GRP_DATA, RawPacket, Route};
use meshkeep_core::time::{Millis, Now};
use meshkeep_core::types::{DepotId, Path};
use rand_core::RngCore;

const DEPOT: DepotId = DepotId([0xd0, 0xd1, 0xd2, 0xd3]);
const WALL0: u32 = 1_767_300_000;
const S: Millis = 1000;
const MIN: Millis = 60 * S;
/// Every scenario runs once per seed (depot, sender, receiver).
const SEEDS: [u64; 8] = [
    0x5eed_0170,
    0x5eed_1170,
    0x5eed_2170,
    0x5eed_3170,
    0x5eed_4170,
    0x5eed_5170,
    0x5eed_6170,
    0x5eed_7170,
];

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
    MemberKeys::derive(&ChannelSecret(core::array::from_fn(|i| 0x40 + i as u8)))
}

fn now(mono: Millis) -> Now {
    Now::new(mono, Some(WALL0 + (mono / 1000) as u32))
}

fn is_flood(p: &RawPacket) -> bool {
    p.payload_type == PT_GRP_DATA && p.route == Route::Flood
}

/// A repeater hands the sender its own flood back.
fn echo(p: &RawPacket) -> Vec<u8> {
    RawPacket {
        route: Route::Flood,
        payload_type: p.payload_type,
        path: Path::from_wire(0x02, &[0x12, 0x34]).unwrap(),
        payload: p.payload.clone(),
    }
    .encode()
    .unwrap()
    .to_vec()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Drive {
    /// Wake each node only at its own deadline, and jump the clock to the
    /// earliest one.
    Deadline,
    /// Step the clock a second at a time and tick everything every step.
    Fine,
}

struct Node {
    m: Member,
    rng: Xorshift,
    up: bool,
    floods: usize,
    messages: Vec<String>,
}

impl Node {
    fn new(prefix: u8, seed: u64, mono: Millis) -> Self {
        let cfg = MemberConfig::new(keys(), [prefix, 2, 3, 4], MemberTerms::open(&[DEPOT]));
        let mut m = Member::new(cfg);
        let mut rng = Xorshift(seed);
        m.start(now(mono), &mut rng).unwrap();
        m.companion_connected(now(mono), &mut rng);
        Self {
            m,
            rng,
            up: true,
            floods: 0,
            messages: Vec::new(),
        }
    }

    /// Answers every record write at once and, with the link up, takes
    /// every packet the member releases.
    fn drain(&mut self, mono: Millis) -> Vec<RawPacket> {
        while let Some(o) = self.m.poll_output() {
            match o {
                MemberOutput::Event(MemberEvent::Message { text, .. }) => self.messages.push(text),
                MemberOutput::Event(_) => {}
                MemberOutput::Persist { .. } => self.m.persist_done(now(mono), true),
            }
        }
        let mut sent = Vec::new();
        if self.up {
            while let Some(t) = self.m.poll_transmit(now(mono)) {
                let p = RawPacket::decode(&t.raw).unwrap();
                if is_flood(&p) {
                    self.floods += 1;
                }
                sent.push(p);
            }
        }
        sent
    }
}

type DropFn = Box<dyn Fn(&str, &str) -> bool>;

struct World {
    drive: Drive,
    now: Millis,
    depot: Depot<MemStore>,
    drng: Xorshift,
    a: Node,
    b: Node,
    drop: DropFn,
    /// (who, now, deadline) for every deadline at or before `now` left after
    /// the host did all the work asked of it.
    spins: Vec<(&'static str, Millis, Millis)>,
}

impl World {
    fn new(drive: Drive, seed: u64) -> Self {
        let mono = 1000;
        let dkeys = DepotChannelKeys::for_depot(&keys(), DEPOT);
        let store = MemStore::new(40, 4096).unwrap();
        let mut w = Self {
            drive,
            now: mono,
            depot: Depot::with_slot(dkeys, Vec::new(), store, 0),
            drng: Xorshift(seed),
            a: Node::new(0xa1, seed + 1, mono),
            b: Node::new(0xb1, seed + 2, mono),
            drop: Box::new(|_, _| false),
            spins: Vec::new(),
        };
        let out = w.depot.on_tick(mono, &mut w.drng);
        let mut q = Vec::new();
        w.depot_settle(out, &mut q);
        w.settle();
        w
    }

    fn due(&self, d: Option<Millis>) -> bool {
        self.drive == Drive::Fine || d.is_some_and(|d| d <= self.now)
    }

    fn depot_settle(&mut self, first: Vec<DepotOutput>, q: &mut Vec<(&'static str, RawPacket)>) {
        let mut pending = first;
        while !pending.is_empty() {
            let mut again = Vec::new();
            for o in pending {
                match o {
                    DepotOutput::Transmit { raw, .. } => {
                        q.push(("D", RawPacket::decode(&raw).unwrap()))
                    }
                    DepotOutput::Persist => {
                        again.extend(self.depot.persist_done(self.now, true, &mut self.drng))
                    }
                    _ => {}
                }
            }
            pending = again;
        }
    }

    /// Does every piece of work due at `now`: outputs, transmits, ticks and
    /// the packets they cause, until nothing more happens.
    fn settle(&mut self) {
        let mono = self.now;
        for round in 0.. {
            assert!(round < 200, "no settling at {mono}");
            let mut q: Vec<(&'static str, RawPacket)> = Vec::new();
            if self.due(self.a.m.next_deadline()) {
                self.a.m.tick(now(mono), &mut self.a.rng);
            }
            if self.due(self.b.m.next_deadline()) {
                self.b.m.tick(now(mono), &mut self.b.rng);
            }
            q.extend(self.a.drain(mono).into_iter().map(|p| ("A", p)));
            q.extend(self.b.drain(mono).into_iter().map(|p| ("B", p)));
            if self.due(self.depot.next_deadline()) {
                let out = self.depot.on_tick(mono, &mut self.drng);
                self.depot_settle(out, &mut q);
            }
            if q.is_empty() {
                // A deadline still at or before now after all that is one
                // nothing will retire: a host that sleeps until it spins.
                let checks = [
                    ("A", self.a.m.next_deadline()),
                    ("B", self.b.m.next_deadline()),
                    ("D", self.depot.next_deadline()),
                ];
                for (who, d) in checks {
                    if let Some(d) = d.filter(|d| *d <= mono) {
                        self.spins.push((who, mono, d));
                    }
                }
                return;
            }
            while !q.is_empty() {
                let mut next = Vec::new();
                for (from, p) in q {
                    let bytes = p.encode().unwrap().to_vec();
                    if from != "A" && self.a.up && !(self.drop)(from, "A") {
                        self.a.m.on_rx(now(mono), &bytes, &mut self.a.rng);
                    }
                    if from == "A" && is_flood(&p) && self.a.up {
                        self.a.m.on_rx(now(mono), &echo(&p), &mut self.a.rng);
                    }
                    if from != "B" && self.b.up && !(self.drop)(from, "B") {
                        self.b.m.on_rx(now(mono), &bytes, &mut self.b.rng);
                    }
                    if from != "D" && !(self.drop)(from, "D") {
                        let out = self.depot.on_raw(mono, &p, &mut self.drng);
                        self.depot_settle(out, &mut next);
                    }
                }
                q = next;
            }
        }
    }

    fn run(&mut self, ms: Millis) {
        let end = self.now + ms;
        loop {
            let next = match self.drive {
                Drive::Fine => Some(self.now + S),
                Drive::Deadline => [
                    self.a.m.next_deadline(),
                    self.b.m.next_deadline(),
                    self.depot.next_deadline(),
                ]
                .into_iter()
                .flatten()
                // A spin is recorded by settle; skip past it here.
                .filter(|t| *t > self.now)
                .min(),
            };
            match next {
                Some(t) if t <= end => {
                    self.now = t;
                    self.settle();
                }
                _ => break,
            }
        }
        if self.now < end {
            self.now = end;
            self.settle();
        }
    }

    fn send(&mut self, text: &str) -> MessageId {
        let id = self
            .a
            .m
            .send(now(self.now), text, &mut self.a.rng)
            .unwrap()
            .unwrap();
        self.settle();
        id
    }

    fn state(&self, id: &MessageId) -> OutboxState {
        self.a.m.outbox_state(id).unwrap()
    }
}

/// The outcome both drivers must agree on.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    states: Vec<OutboxState>,
    floods: usize,
    b_messages: Vec<String>,
}

fn both(scenario: impl Fn(&mut World) -> Vec<OutboxState>) {
    for seed in SEEDS {
        let mut outcomes = Vec::new();
        for drive in [Drive::Deadline, Drive::Fine] {
            let mut w = World::new(drive, seed);
            let states = scenario(&mut w);
            assert!(
                w.spins.is_empty(),
                "seed {seed:#x} {drive:?}: deadlines at or before now after a tick: {:?}",
                &w.spins[..w.spins.len().min(8)]
            );
            outcomes.push(Outcome {
                states,
                floods: w.a.floods,
                b_messages: w.b.messages.clone(),
            });
        }
        assert_eq!(
            outcomes[0], outcomes[1],
            "seed {seed:#x}: deadline-driven vs fine-stepped"
        );
    }
}

#[test]
fn a_send_is_stored_and_the_receiver_shows_it() {
    both(|w| {
        let id = w.send("Checkpoint 4 clear");
        w.run(2 * MIN);
        assert_eq!(w.state(&id), OutboxState::Stored(1));
        assert_eq!(w.b.messages, ["Checkpoint 4 clear"]);
        vec![w.state(&id)]
    });
}

#[test]
fn a_receiver_that_missed_the_flood_catches_up_from_the_depot() {
    both(|w| {
        w.drop = Box::new(|from, to| from == "A" && to == "B");
        let id = w.send("Checkpoint 4 clear");
        w.run(5 * S);
        assert!(w.b.messages.is_empty());
        w.drop = Box::new(|_, _| false);
        w.run(5 * MIN);
        assert_eq!(w.b.messages, ["Checkpoint 4 clear"]);
        assert_eq!(w.state(&id), OutboxState::Stored(1));
        vec![w.state(&id)]
    });
}

#[test]
fn a_sender_that_drops_before_the_announcement_is_stored_on_return() {
    both(|w| {
        let id = w.send("Checkpoint 4 clear");
        w.run(3 * S);
        assert_eq!(w.state(&id), OutboxState::Sent);
        w.a.up = false;
        w.run(2 * MIN);
        assert_eq!(w.state(&id), OutboxState::Sent);
        w.a.up = true;
        w.a.m.companion_connected(now(w.now), &mut w.a.rng);
        w.settle();
        // One long advance: the host sleeps until each deadline.
        w.run(40 * MIN);
        assert_eq!(w.state(&id), OutboxState::Stored(1));
        assert_eq!(w.a.floods, 1, "never flooded again");
        vec![w.state(&id)]
    });
}

#[test]
fn no_depot_shows_waiting_then_held() {
    both(|w| {
        w.drop = Box::new(|from, to| from == "D" || to == "D");
        let id = w.send("Checkpoint 4 clear");
        w.run(5 * S);
        let s1 = w.state(&id);
        w.run(15 * MIN);
        let s2 = w.state(&id);
        w.run(25 * MIN);
        let s3 = w.state(&id);
        assert_eq!(
            [s1, s2, s3],
            [OutboxState::Sent, OutboxState::Waiting, OutboxState::Held]
        );
        assert_eq!(w.a.floods, 1);
        vec![s1, s2, s3]
    });
}

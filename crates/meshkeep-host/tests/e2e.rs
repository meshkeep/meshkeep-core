//! End to end: the real `mkhost client` and `mkhost depot` code over the simulated mesh.
//!
//! Each host runs its real command logic (`Client`, `DepotHost`, `join`, the invite and
//! provisioning commands, the state directory and the file store in a temp directory) behind a
//! simulated stock companion ([`SimCompanion`]) whose radio is a node in the simulator, in a line
//! of two stock repeaters. Time is the simulator's: the hosts' clocks read it, nothing sleeps.
//!
//! The hosts' own `run` loops wait on a real timer, so these tests drive the same calls the loops
//! make: feed each radio event to `Client::pump` or `DepotHost::handle_event`, then run the timers
//! that are due. Everything a host does goes through the companion protocol and its files.
//!
//! The seeds are fixed here, chosen before the first run, and never changed to make a test pass.
//! The simulator's node settings are the optimistic ones of the simulator's own tests; the
//! realistic variant is ignored until meshkeep-spec#202 and meshkeep-spec#203 are fixed.

// Members are indexed 0 to 2 across parallel arrays (names, nodes, directories).
#![allow(clippy::needless_range_loop)]

use std::cell::RefCell;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use meshkeep_companion::{Clock, Companion, Error as CompError};
use meshkeep_core::depot::Provisioning;
use meshkeep_core::depot::store::Store;
use meshkeep_core::message::MessageId;
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::record::{self, Content, InviteUpdate};
use meshkeep_core::{
    ChannelSecret, Invite, MemberKeys, Millis, PT_GRP_DATA, Path as MeshPath, RawPacket,
    RecordHeader, Route, channel,
};
use meshkeep_host::client_cmd::{Client, StateDir, history, join, status};
use meshkeep_host::clock::{HostClock, Time};
use meshkeep_host::depot_cmd::{
    DepotHost, provision, provisioning_from_toml, provisioning_to_toml,
};
use meshkeep_host::filestore::Config;
use meshkeep_host::invite_cmd::{CreateArgs, create, parse_date, reissue};
use meshkeep_sim::{
    Endpoint, LinkCfg, NodeId, NodeOpts, RadioParams, RepeaterConfig, Rx, Sim, SimCompanion,
    SimConfig, SimNode, SimRng, StockRepeater, Tx,
};
use rand_core::RngCore;

/// Fixed before the first run. Never edited to make a test pass.
const SEEDS: [u64; 4] = [
    0x4d4b_e2e0_0000_0001,
    0x4d4b_e2e0_0000_0002,
    0x4d4b_e2e0_0000_0003,
    0x4d4b_e2e0_0000_0004,
];

/// Carrier sense reports busy after 1 ms and a host answers 40 ms after the radio decodes.
/// Deliberately optimistic, as in the simulator's own tests. Not a measurement.
const OPTIMISTIC: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 40,
    sense_delay_ms: 1,
};

/// The engine's default carrier sense and a 10 ms host round trip. An estimate.
const REALISTIC: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 10,
    sense_delay_ms: 20,
};

/// The longest a member who was away waits to hear of the depot's store: two idle announcements.
const CATCH_UP_MS: Millis = 3_600_000;
type Scenario = fn(u64, NodeOpts) -> u64;
const STORE_CFG: Config = Config {
    block_size: 4096,
    block_count: 40,
    prog_size: 256,
};
const NAMES: [&str; 3] = ["alice", "bob", "carol"];
const START_MS: Millis = 1_000;
/// Time for every member to hear the depot and confirm its store before a scenario starts.
const SETTLED_MS: Millis = 120_000;

// ----- plumbing -----

/// Polls a host future once. Every answer the simulated companion gives is immediate, so a
/// future that is not ready means the host waited on something nothing will ever answer.
fn ready<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("host waited on something the simulation cannot answer"),
    }
}

#[derive(Clone)]
struct Xorshift(u64);

impl Xorshift {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
}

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

/// One host process's clocks, all read from the simulator. The monotonic clock restarts at
/// zero when the process does (`base` is the simulated time it started); the wall clock does not.
#[derive(Clone)]
struct SimClock {
    sim: Arc<AtomicU64>,
    base: Millis,
    wall0: u32,
}

impl Clock for SimClock {
    fn sleep_ms(&self, _ms: u64) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
}

impl HostClock for SimClock {
    fn now_ms(&self) -> Millis {
        self.sim.load(Ordering::Relaxed) - self.base
    }
}

impl Time for SimClock {
    fn mono_ms(&self) -> Millis {
        self.now_ms()
    }
    fn unix(&self) -> u32 {
        self.wall0 + (self.sim.load(Ordering::Relaxed) / 1000) as u32
    }
}

/// A temp directory removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "mkhost-e2e-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fnv(parts: &[String]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for p in parts {
        for b in p.bytes().chain([0xff]) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

// ----- a member: `mkhost client` behind a simulated companion -----

struct ClientNode {
    dir: PathBuf,
    comp: SimCompanion,
    sim: Arc<AtomicU64>,
    wall0: u32,
    seed: u64,
    starts: u64,
    base: Millis,
    host: Option<Client<SimCompanion, SimClock, Xorshift>>,
    /// Every line the client printed.
    log: Vec<String>,
    sent: Vec<MessageId>,
}

impl ClientNode {
    fn new(dir: PathBuf, comp: SimCompanion, wall0: u32, seed: u64) -> Self {
        Self {
            dir,
            comp,
            sim: Arc::new(AtomicU64::new(0)),
            wall0,
            seed,
            starts: 0,
            base: 0,
            host: None,
            log: Vec::new(),
            sent: Vec::new(),
        }
    }

    fn clock(&self) -> SimClock {
        SimClock {
            sim: self.sim.clone(),
            base: self.base,
            wall0: self.wall0,
        }
    }

    fn set_now(&self, now: Millis) {
        self.sim.store(now, Ordering::Relaxed);
        self.comp.set_unix(self.wall0 + (now / 1000) as u32);
    }

    /// The process starts: `mkhost client` connects and reads its state directory.
    fn start(&mut self, now: Millis) -> Vec<Tx> {
        self.comp.set_connected(true);
        self.set_now(now);
        self.base = now;
        self.starts += 1;
        let clock = self.clock();
        let rng = Xorshift::new(self.seed ^ self.starts.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let c = ready(Client::start(
            StateDir::new(&self.dir),
            self.comp.clone(),
            clock.clone(),
            Box::new(clock),
            rng,
        ))
        .expect("client starts");
        self.host = Some(c);
        self.drive()
    }

    /// The companion's cable comes out and the process ends.
    fn disconnect(&mut self) {
        self.host = None;
        self.comp.set_connected(false);
    }

    fn send(&mut self, now: Millis, text: &str) -> Vec<Tx> {
        self.set_now(now);
        let c = self.host.as_mut().expect("client is running");
        ready(c.send(text)).expect("send accepted");
        self.sent.push(c.last_sent().expect("send queued"));
        self.drive()
    }

    /// Handle what the companion has pushed, run due timers, and hand over what it was asked
    /// to send.
    fn drive(&mut self) -> Vec<Tx> {
        if let Some(c) = self.host.as_mut() {
            ready(c.pump()).expect("client pump");
            self.log.extend(c.take_lines());
        }
        self.comp
            .take_sent()
            .into_iter()
            .map(|s| Tx::new(s.raw, s.priority))
            .collect()
    }

    fn state_of(&self, id: &MessageId) -> Option<OutboxState> {
        self.host.as_ref().and_then(|c| c.outbox_state(id))
    }

    fn heard(&self, text: &str) -> bool {
        self.log
            .iter()
            .any(|l| l.starts_with("msg ") && l.ends_with(text))
    }
}

impl SimNode for ClientNode {
    fn on_receive(&mut self, now: Millis, rx: &Rx<'_>, _rng: &mut SimRng) -> Vec<Tx> {
        self.set_now(now);
        self.comp.push_rx(rx.snr_x4, rx.rssi, rx.raw);
        self.drive()
    }

    fn on_timer(&mut self, now: Millis, _rng: &mut SimRng) -> Vec<Tx> {
        self.set_now(now);
        self.drive()
    }

    fn next_deadline(&self) -> Option<Millis> {
        let c = self.host.as_ref()?;
        c.next_deadline().map(|d| d + self.base)
    }
}

// ----- the depot: `mkhost depot` behind a simulated companion -----

struct DepotNode {
    prov: Provisioning,
    data: PathBuf,
    comp: SimCompanion,
    sim: Arc<AtomicU64>,
    wall0: u32,
    seed: u64,
    starts: u64,
    base: Millis,
    host: Option<DepotHost<SimCompanion, SimClock, Xorshift>>,
    logs: Rc<RefCell<Vec<String>>>,
}

impl DepotNode {
    fn clock(&self) -> SimClock {
        SimClock {
            sim: self.sim.clone(),
            base: self.base,
            wall0: self.wall0,
        }
    }

    fn set_now(&self, now: Millis) {
        self.sim.store(now, Ordering::Relaxed);
        self.comp.set_unix(self.wall0 + (now / 1000) as u32);
    }

    /// The process starts: connect as `mkhost depot` does, open the data directory.
    fn start(&mut self, now: Millis) -> Vec<Tx> {
        self.comp.set_connected(true);
        self.set_now(now);
        self.base = now;
        self.starts += 1;
        let clock = self.clock();
        let mut comp = Companion::with_clock(self.comp.clone(), clock.clone(), Some(5000));
        ready(comp.device_query(3)).expect("device query");
        ready(comp.app_start("mkhost")).expect("app start");
        let logs = self.logs.clone();
        let rng = Xorshift::new(self.seed ^ self.starts.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut host = DepotHost::open(
            self.prov.clone(),
            &self.data,
            STORE_CFG,
            comp,
            clock,
            rng,
            Box::new(move |s| logs.borrow_mut().push(s.to_string())),
        )
        .expect("depot opens");
        ready(host.tick()).expect("first tick");
        self.host = Some(host);
        self.drive()
    }

    /// The process dies: nothing is flushed that was not already written.
    fn kill(&mut self) {
        self.host = None;
        self.comp.set_connected(false);
    }

    fn drive(&mut self) -> Vec<Tx> {
        if let Some(h) = self.host.as_mut() {
            loop {
                let ev = ready(h.companion_mut().expect("connected").next_event());
                match ev {
                    Ok(ev) => ready(h.handle_event(ev)).expect("depot event"),
                    Err(CompError::Closed) => break,
                    Err(e) => panic!("depot companion: {e}"),
                }
            }
            ready(h.tick()).expect("depot tick");
        }
        self.comp
            .take_sent()
            .into_iter()
            .map(|s| Tx::new(s.raw, s.priority))
            .collect()
    }

    fn held(&self) -> u64 {
        let h = self.host.as_ref().expect("depot is running");
        u64::from(h.depot().store().held(h.depot().slot()))
    }
}

impl SimNode for DepotNode {
    fn on_receive(&mut self, now: Millis, rx: &Rx<'_>, _rng: &mut SimRng) -> Vec<Tx> {
        self.set_now(now);
        self.comp.push_rx(rx.snr_x4, rx.rssi, rx.raw);
        self.drive()
    }

    fn on_timer(&mut self, now: Millis, _rng: &mut SimRng) -> Vec<Tx> {
        self.set_now(now);
        self.drive()
    }

    fn next_deadline(&self) -> Option<Millis> {
        let h = self.host.as_ref()?;
        h.next_deadline().map(|d| d + self.base)
    }
}

// ----- the field test -----

/// Organiser, depot, three members and two repeaters, set up in the field-test order: invite
/// created, depot provisioned, invite reissued with the depot, members joined.
struct Field {
    sim: Sim,
    clients: [NodeId; 3],
    depot: NodeId,
    organiser: NodeId,
    invite: Invite,
    wall0: u32,
    secret: [u8; 16],
    rng: Xorshift,
    dirs: [PathBuf; 3],
    _tmp: TempDir,
}

fn prefix_key(prefix: [u8; 4]) -> [u8; 32] {
    let mut k = [0x5a; 32];
    k[..4].copy_from_slice(&prefix);
    k
}

impl Field {
    fn new(seed: u64, opts: NodeOpts) -> Self {
        let tmp = TempDir::new("field");
        let mut rng = Xorshift::new(seed);
        let day = parse_date("2027-03-06").unwrap();
        let wall0 = day + 9 * 3600;

        // The organiser: create version 1, provision the depot from it, reissue with the depot.
        let v1 = create(
            &CreateArgs {
                event: "Field test",
                from: "2027-03-06",
                until: "2027-03-07",
                espnow_channel: None,
            },
            &mut rng,
        )
        .expect("invite created");
        assert_eq!(v1.version, 1);
        assert!(v1.depots.is_empty());
        // One area path: out through r1 then r2, so the depot's announcements reach every member.
        let areas = ["2:51526162".to_string()];
        let prov = provision(&v1.to_text(), &areas, &mut rng).expect("depot provisioned");
        // The provisioning file the depot host would read.
        let toml_path = tmp.path().join("depot.toml");
        fs::write(&toml_path, provisioning_to_toml(&prov)).unwrap();
        let prov = provisioning_from_toml(&fs::read_to_string(&toml_path).unwrap()).unwrap();
        let depot_id = prov.keys.depot_id;
        let invite = reissue(&v1.to_text(), &hex(&depot_id.0)).expect("invite reissued");
        assert_eq!(invite.version, 2);
        assert_eq!(invite.depots.as_slice(), &[depot_id]);
        assert_eq!(invite.secret.0, v1.secret.0);

        let mut sim = Sim::new(SimConfig::new(seed));
        let rep =
            |hash: [u8; 3]| StockRepeater::new(RepeaterConfig::new(hash, RadioParams::UK_NARROW));
        let r1 = sim.add_node("r1", rep([0x51, 0x52, 0x53]));
        let r2 = sim.add_node("r2", rep([0x61, 0x62, 0x63]));

        let depot_sim = Arc::new(AtomicU64::new(0));
        let depot = sim.add_node_with(
            "depot",
            DepotNode {
                prov,
                data: tmp.path().join("depot-data"),
                comp: SimCompanion::new(prefix_key([0xd1, 0, 0, 1]), "depot", 40, wall0),
                sim: depot_sim,
                wall0,
                seed: seed ^ 0xde90,
                starts: 0,
                base: 0,
                host: None,
                logs: Rc::default(),
            },
            opts,
        );

        // Members join with the reissued invite, each on its own companion and state directory.
        let prefixes = [[0xa1, 1, 1, 1], [0xb2, 2, 2, 2], [0xc3, 3, 3, 3]];
        let mut clients = [0; 3];
        let mut dirs: [PathBuf; 3] = Default::default();
        for i in 0..3 {
            let dir = tmp.path().join(NAMES[i]);
            let comp = SimCompanion::new(prefix_key(prefixes[i]), NAMES[i], 40, wall0);
            let node = ClientNode::new(dir.clone(), comp.clone(), wall0, seed ^ (i as u64 + 1));
            let clock = node.clock();
            let lines = ready(join(
                &StateDir::new(&dir),
                comp.clone(),
                clock.clone(),
                &clock,
                &mut rng,
                &invite.to_text(),
            ))
            .expect("member joins");
            assert!(
                lines[0].starts_with("joined Field test slot 0 depots 1 "),
                "{}",
                lines[0]
            );
            let (name, secret) = comp.slot(0).expect("slot 0");
            assert_eq!((name.as_str(), secret), ("Field test", invite.secret.0));
            dirs[i] = dir;
            node.set_now(0);
            // Hosts differ in how long a command takes to reach the radio, so two that hear
            // the same packet do not answer in the same millisecond.
            let own = NodeOpts {
                latency_ms: opts.latency_ms + 7 * i as u64,
                ..opts
            };
            clients[i] = sim.add_node_with(NAMES[i], node, own);
        }
        let organiser = sim.add_node("organiser", Endpoint::new());

        // Alice, bob and the depot are near r1; carol is near r2, the next repeater in the line.
        // The organiser is in range of both.
        for n in [clients[0], clients[1], depot, organiser] {
            sim.link_both(n, r1, LinkCfg::perfect());
        }
        for n in [clients[2], organiser] {
            sim.link_both(n, r2, LinkCfg::perfect());
        }
        sim.link_both(r1, r2, LinkCfg::perfect());
        // The stations at r1 are within reach of each other, so they sense each other's
        // transmissions.
        sim.link_both(clients[0], clients[1], LinkCfg::perfect());
        sim.link_both(clients[0], depot, LinkCfg::perfect());
        sim.link_both(clients[1], depot, LinkCfg::perfect());

        let mut f = Field {
            sim,
            clients,
            depot,
            organiser,
            invite,
            wall0,
            secret: v1.secret.0,
            rng,
            dirs,
            _tmp: tmp,
        };
        f.sim.run_until(START_MS).unwrap();
        f.sim
            .with_node::<DepotNode, _>(f.depot, |d, now, _| ((), d.start(now)));
        for i in 0..3 {
            f.start_client(i);
        }
        f.sim.run_until(SETTLED_MS).unwrap();
        f
    }

    fn start_client(&mut self, i: usize) {
        self.sim
            .with_node::<ClientNode, _>(self.clients[i], |c, now, _| ((), c.start(now)));
    }

    fn run_for(&mut self, ms: Millis) {
        self.sim.run_for(ms).unwrap();
    }

    fn say(&mut self, i: usize, text: &str) {
        self.sim
            .with_node::<ClientNode, _>(self.clients[i], |c, now, _| ((), c.send(now, text)));
    }

    /// A radio check before the scenario proper: it is the traffic that makes the depot
    /// announce, which is how every member first learns its store.
    fn radio_check(&mut self, seed: u64) {
        self.say(0, "radio check");
        self.run_for(120_000);
        assert_eq!(
            self.outbox(0, 0),
            Some(OutboxState::Stored(1)),
            "seed {seed:#x}"
        );
        for i in 1..3 {
            assert!(
                self.client(i).heard("radio check"),
                "seed {seed:#x}: {}",
                NAMES[i]
            );
        }
    }

    /// Runs on in 30 s steps until member `i` has been shown `text`, at most `cap` ms. A member
    /// who was away learns of the depot's store from its next idle announcement (every 30
    /// minutes along the area path), so the wait is long but bounded.
    fn run_until_heard(&mut self, i: usize, text: &str, cap: Millis) {
        let end = self.sim.now() + cap;
        while !self.client(i).heard(text) && self.sim.now() < end {
            self.run_for(30_000);
        }
    }

    fn client(&self, i: usize) -> &ClientNode {
        self.sim.node::<ClientNode>(self.clients[i])
    }

    fn depot(&self) -> &DepotNode {
        self.sim.node::<DepotNode>(self.depot)
    }

    /// The sender's last message, as the sender's outbox sees it.
    fn outbox(&self, i: usize, n: usize) -> Option<OutboxState> {
        let c = self.client(i);
        c.state_of(&c.sent[n])
    }

    fn disconnect(&mut self, i: usize) {
        self.sim
            .with_node::<ClientNode, _>(self.clients[i], |c, _, _| {
                ((), {
                    c.disconnect();
                    Vec::new()
                })
            });
    }

    fn assert_everyone_has(&self, seed: u64, text: &str) {
        for i in 0..3 {
            let c = self.client(i);
            let lines = c.host.as_ref().unwrap().history_lines();
            let shown = lines.iter().any(|l| l.contains(text));
            assert!(
                shown || c.heard(text) || i == 0 && !c.sent.is_empty(),
                "seed {seed:#x}: {} does not show {text:?}: {lines:?}",
                NAMES[i]
            );
            // On disk too: `mkhost client history` reads only the state directory.
            let on_disk = history(&StateDir::new(&self.dirs[i])).unwrap();
            assert!(
                on_disk.iter().any(|l| l.contains(text)),
                "seed {seed:#x}: {} history file lacks {text:?}: {on_disk:?}",
                NAMES[i]
            );
        }
    }

    /// Everything a run did, as one number: the simulator's trace, every host's output and the
    /// stored invites.
    fn digest(&self) -> u64 {
        let mut parts = vec![self.sim.trace_text()];
        for i in 0..3 {
            parts.extend(self.client(i).log.iter().cloned());
            let inv = fs::read_to_string(self.dirs[i].join("invite.txt")).unwrap_or_default();
            parts.push(inv);
        }
        parts.extend(self.depot().logs.borrow().iter().cloned());
        fnv(&parts)
    }
}

/// Message sent by alice reaches the depot and everyone: the field-test flow.
fn basic(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    f.say(0, "checkpoint 3 clear");
    f.run_for(120_000);
    assert_eq!(
        f.outbox(0, 0),
        Some(OutboxState::Stored(1)),
        "seed {seed:#x}"
    );
    f.assert_everyone_has(seed, "checkpoint 3 clear");
    for i in [1, 2] {
        assert!(
            f.client(i).heard("checkpoint 3 clear"),
            "seed {seed:#x}: {} was not shown the message: {:?}",
            NAMES[i],
            f.client(i).log
        );
    }
    assert_eq!(f.depot().held(), 1, "seed {seed:#x}");
    f.digest()
}

/// Bob's companion is unplugged while alice sends; when he reconnects he catches up from the
/// depot (and the other members already have it).
fn recovery(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    f.radio_check(seed);
    f.disconnect(1);
    f.say(0, "route closed at the bridge");
    f.run_for(90_000);
    assert_eq!(
        f.outbox(0, 1),
        Some(OutboxState::Stored(1)),
        "seed {seed:#x}"
    );
    assert!(
        f.client(2).heard("route closed at the bridge"),
        "seed {seed:#x}"
    );
    assert!(
        !f.client(1).heard("route closed at the bridge"),
        "seed {seed:#x}"
    );
    f.start_client(1);
    f.run_until_heard(1, "route closed at the bridge", CATCH_UP_MS);
    assert!(
        f.client(1).heard("route closed at the bridge"),
        "seed {seed:#x}: bob did not catch up: {:?}",
        f.client(1).log
    );
    f.assert_everyone_has(seed, "route closed at the bridge");
    assert_eq!(f.depot().held(), 2, "seed {seed:#x}");
    f.digest()
}

/// The depot process dies and restarts on the same data directory between two messages, with
/// bob away throughout; nothing stored is lost, both messages reach Stored, bob then recovers
/// both from the restarted depot.
fn depot_restart(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    f.radio_check(seed);
    f.disconnect(1);
    f.say(0, "first");
    f.run_for(90_000);
    assert_eq!(
        f.outbox(0, 1),
        Some(OutboxState::Stored(1)),
        "seed {seed:#x}"
    );
    assert_eq!(f.depot().held(), 2, "seed {seed:#x}");

    f.sim.with_node::<DepotNode, _>(f.depot, |d, _, _| {
        ((), {
            d.kill();
            Vec::new()
        })
    });
    f.run_for(20_000);
    f.sim
        .with_node::<DepotNode, _>(f.depot, |d, now, _| ((), d.start(now)));
    assert_eq!(
        f.depot().held(),
        2,
        "seed {seed:#x}: stored message lost on restart"
    );
    {
        let logs = f.depot().logs.borrow();
        let starts: Vec<&String> = logs.iter().filter(|l| l.starts_with("start ")).collect();
        assert_eq!(starts.len(), 2, "{starts:?}");
        assert!(
            starts[1].contains("store=intact") && starts[1].contains("record=found"),
            "seed {seed:#x}: {}",
            starts[1]
        );
    }

    f.run_for(30_000);
    f.say(0, "second");
    f.run_for(150_000);
    for n in 0..3 {
        assert_eq!(
            f.outbox(0, n),
            Some(OutboxState::Stored(1)),
            "seed {seed:#x}: message {n}"
        );
    }
    assert_eq!(f.depot().held(), 3, "seed {seed:#x}");

    f.start_client(1);
    f.run_until_heard(1, "second", CATCH_UP_MS);
    f.run_for(120_000);
    for text in ["radio check", "first", "second"] {
        f.assert_everyone_has(seed, text);
    }
    f.digest()
}

/// An invite reissued with a new depot ID reaches members over the air: each accepts it, stores
/// it and lists both depots.
fn reissued_invite(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    let first = f.invite.depots[0];
    for i in 0..3 {
        let lines = status(&StateDir::new(&f.dirs[i])).unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!("depot {} ", hex(&first.0)))),
            "seed {seed:#x}: {lines:?}"
        );
    }

    // The organiser provisions a second depot from the current invite and reissues.
    let second = provision(&f.invite.to_text(), &[], &mut f.rng)
        .unwrap()
        .keys
        .depot_id;
    let v3 = reissue(&f.invite.to_text(), &hex(&second.0)).unwrap();
    assert_eq!(v3.version, 3);
    assert_eq!(v3.depots.as_slice(), &[first, second]);

    // It goes out as an invite update record on the channel.
    let keys = MemberKeys::derive(&ChannelSecret(f.secret));
    let hdr = RecordHeader {
        version: 1,
        kind: 3,
        attempt: 0,
        sender_prefix: [0x0e, 0x0e, 0x0e, 0x0e],
        sender_epoch: 0x1234,
        sequence: 0,
        timestamp: f.wall0,
    };
    let update = InviteUpdate {
        invite_version: v3.version,
        valid_until: v3.valid_until,
        depots: heapless::Vec::from_slice(&v3.depots).unwrap(),
    };
    let rec = record::build(&keys, &hdr, &Content::InviteUpdate(update)).unwrap();
    let pkt = RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: MeshPath::empty(1),
        payload: channel::seal(&keys, &rec).unwrap(),
    };
    let raw = pkt.encode().unwrap().to_vec();
    f.sim
        .with_node::<Endpoint, _>(f.organiser, |e, _, _| ((), e.send(raw)));
    f.run_for(120_000);

    for i in 0..3 {
        let stored = Invite::from_text(
            &fs::read_to_string(f.dirs[i].join("invite.txt")).expect("invite file"),
        )
        .unwrap();
        assert_eq!(
            stored.version, 3,
            "seed {seed:#x}: {} kept v{}",
            NAMES[i], stored.version
        );
        assert_eq!(stored.depots.as_slice(), &[first, second], "seed {seed:#x}");
        assert!(
            f.client(i).log.iter().any(|l| l.starts_with("invite v3 ")),
            "seed {seed:#x}: {:?}",
            f.client(i).log
        );
        let lines = status(&StateDir::new(&f.dirs[i])).unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!("depot {} ", hex(&second.0)))),
            "seed {seed:#x}: {lines:?}"
        );
    }
    // Messages still flow after the update.
    f.say(1, "after the update");
    f.run_for(120_000);
    f.assert_everyone_has(seed, "after the update");
    f.digest()
}

#[test]
fn join_send_and_every_member_shows_the_message_stored() {
    for seed in SEEDS {
        basic(seed, OPTIMISTIC);
    }
}

#[test]
fn a_member_who_was_unplugged_catches_up_from_the_depot() {
    for seed in SEEDS {
        recovery(seed, OPTIMISTIC);
    }
}

#[test]
fn the_depot_restarts_on_its_file_store_and_loses_nothing() {
    for seed in SEEDS {
        depot_restart(seed, OPTIMISTIC);
    }
}

#[test]
fn a_reissued_invite_is_accepted_by_every_member() {
    for seed in SEEDS {
        reissued_invite(seed, OPTIMISTIC);
    }
}

#[test]
fn same_seed_same_trace() {
    let all: [(&str, Scenario); 4] = [
        ("basic", basic),
        ("recovery", recovery),
        ("depot_restart", depot_restart),
        ("reissued_invite", reissued_invite),
    ];
    for (name, run) in all {
        for seed in SEEDS {
            assert_eq!(
                run(seed, OPTIMISTIC),
                run(seed, OPTIMISTIC),
                "{name} seed {seed:#x}"
            );
        }
    }
}

/// Fails at realistic settings: meshkeep-spec#202 (a member's reply collides with the depot's
/// back-to-back replies) and meshkeep-spec#203 (one lost sync reply leaves a member idle until
/// the next depot beacon). Not tuned away.
#[test]
#[ignore = "meshkeep-spec#202 and meshkeep-spec#203"]
fn a_member_who_was_unplugged_catches_up_from_the_depot_at_realistic_settings() {
    for seed in SEEDS {
        recovery(seed, REALISTIC);
    }
}

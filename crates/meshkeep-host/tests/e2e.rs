//! End to end: the real `mkhost client` and `mkhost depot` code over the simulated mesh.
//!
//! Each host runs its real command logic (`Client`, `DepotHost`, `join`, the invite and
//! provisioning commands, the state directory and the file store in a temp directory) behind a
//! simulated stock companion ([`SimCompanion`]) whose radio is a node in the simulator, in a line
//! of two stock repeaters. Time is the simulator's: the hosts' clocks read it, nothing sleeps.
//!
//! The real `Client::run` and `DepotHost::run` futures are driven, on simulated time: after each
//! simulator event the loop is polled once and left waiting, and the simulated companion's
//! `recv` is pending when it has nothing, as a serial port is. Both loops are cancel-safe and
//! make their sleep afresh each time round, so `SimClock` keeps the deadline of the sleep that
//! was left waiting (what a suspended loop would have kept). Differences from a loop that stays
//! suspended: `DepotHost::run` starts with a tick, which here runs at every poll, so a depot is
//! ticked after every event and timer starvation under a busy channel would not show; and the
//! client's loop chooses at random between an event and a due timer, so the test holds a due
//! timer back while an event is handled (and runs due timers first) to stay repeatable.
//!
//! The seeds are fixed here, chosen before the first run, and never changed to make a test pass.
//! Most scenarios keep the optimistic node settings they were written with; the recovery
//! scenario also runs at the realistic ones (meshkeep-spec#202, meshkeep-spec#203).

// Members are indexed 0 to 2 across parallel arrays (names, nodes, directories).
#![allow(clippy::needless_range_loop)]

mod common;

use std::cell::RefCell;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use meshkeep_companion::{Clock, Companion};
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
/// Deliberately optimistic. Not a measurement.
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
/// Where the stations stand.
#[derive(Clone, Copy, Debug)]
enum Topology {
    /// Only the sender and late receiver have a link to the depot.
    Isolated,
    /// What the passing tests use.
    Near,
    /// Alice and the depot near r1, bob and carol near r2: the recovering member is a repeater
    /// away from the depot.
    Far,
    /// The depot and bob near r1, alice and carol near r2: the sender is a repeater away.
    Behind,
}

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

/// Value of `SimClock::armed` when no timer is armed.
const NO_TIMER: u64 = u64::MAX;
/// Most timers one poll of a run loop may create before it is called spinning.
const SPIN_LIMIT: u64 = 100_000;

/// One host process's clocks, all read from the simulator. The monotonic clock restarts at
/// zero when the process does (`base` is the simulated time it started); the wall clock does not.
///
/// A run loop is polled once per simulator event and left. The loop is cancel-safe and builds
/// its timer afresh each time round, so left and polled again it would restart its sleep and
/// never reach a deadline. `armed` keeps the deadline of the sleep that was left waiting, which
/// is what a loop that stayed suspended would have kept; the test clears it when something
/// other than a timer completes the wait.
#[derive(Clone)]
struct SimClock {
    sim: Arc<AtomicU64>,
    armed: Arc<AtomicU64>,
    /// False while an event is being handled: a timer then waits for its own turn.
    timers: Arc<AtomicBool>,
    /// True while a run loop that is being left is dropped.
    leaving: Arc<AtomicBool>,
    sleeps: Arc<AtomicU64>,
    base: Millis,
    wall0: u32,
}

impl SimClock {
    fn new(sim: Arc<AtomicU64>, base: Millis, wall0: u32) -> Self {
        Self {
            sim,
            timers: Arc::new(AtomicBool::new(true)),
            leaving: Arc::new(AtomicBool::new(false)),
            armed: Arc::new(AtomicU64::new(NO_TIMER)),
            sleeps: Arc::new(AtomicU64::new(0)),
            base,
            wall0,
        }
    }

    /// Something other than the timer ended the wait: the next sleep is a new one.
    fn disarm(&self) {
        self.armed.store(NO_TIMER, Ordering::Relaxed);
    }

    fn allow_timers(&self, on: bool) {
        self.timers.store(on, Ordering::Relaxed);
    }

    fn start_poll(&self) {
        self.sleeps.store(0, Ordering::Relaxed);
    }
}

/// A sleep on the simulator's time. It arms the clock's deadline when first polled, not when
/// made: a command timeout is made and never polled.
struct SimSleep {
    clock: SimClock,
    polled: bool,
    made_at: Millis,
    ms: u64,
}

impl Future for SimSleep {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        self.polled = true;
        let c = &self.clock;
        let armed = c.armed.load(Ordering::Relaxed);
        let deadline = if armed == NO_TIMER {
            let d = self.made_at.saturating_add(self.ms);
            c.armed.store(d, Ordering::Relaxed);
            d
        } else {
            armed
        };
        // The client's run loop picks at random when an event and its timer are both ready (the
        // depot's prefers the event). The timer is held back while an event is handled, and
        // due timers are run first, so the order is the same every time.
        if c.sim.load(Ordering::Relaxed) >= deadline && c.timers.load(Ordering::Relaxed) {
            c.armed.store(NO_TIMER, Ordering::Relaxed);
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for SimSleep {
    /// A sleep dropped because the loop moved on (an event ended the wait) disarms the timer; one
    /// dropped because the loop is being left keeps it for the next poll.
    fn drop(&mut self) {
        if self.polled && !self.clock.leaving.load(Ordering::Relaxed) {
            self.clock.disarm();
        }
    }
}

impl Clock for SimClock {
    fn sleep_ms(&self, ms: u64) -> impl Future<Output = ()> + Send {
        assert!(
            self.sleeps.fetch_add(1, Ordering::Relaxed) < SPIN_LIMIT,
            "a run loop is spinning on timers that are already due"
        );
        SimSleep {
            clock: self.clone(),
            polled: false,
            made_at: self.sim.load(Ordering::Relaxed),
            ms,
        }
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

#[test]
fn scratch_roots_leave_another_runs_files_alone() {
    let parent = TempDir::new("collision");
    let first = common::Root::claim(parent.path());
    let marker = first.path().join("pending");
    fs::write(&marker, b"still in use").unwrap();
    let second = common::Root::claim(parent.path());
    assert_ne!(first.path(), second.path());
    let claimed = second.path().to_owned();
    drop(second);
    assert!(!claimed.exists());
    assert_eq!(fs::read(marker).unwrap(), b"still in use");
}

/// A temp directory removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = common::temp_path(tag);
        fs::create_dir(&p).unwrap();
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
    clock: Option<SimClock>,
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
            clock: None,
            host: None,
            log: Vec::new(),
            sent: Vec::new(),
        }
    }

    fn clock(&self) -> SimClock {
        self.clock
            .clone()
            .unwrap_or_else(|| SimClock::new(self.sim.clone(), self.base, self.wall0))
    }

    fn set_now(&self, now: Millis) {
        self.sim.store(now, Ordering::Relaxed);
        self.comp.set_unix(self.wall0 + (now / 1000) as u32);
    }

    /// The process starts: `mkhost client` connects and reads its state directory.
    fn start(&mut self, now: Millis) -> Vec<Tx> {
        self.comp.set_powered(true);
        self.comp.set_connected(true);
        self.set_now(now);
        self.base = now;
        self.starts += 1;
        self.clock = None;
        let clock = self.clock();
        self.clock = Some(clock.clone());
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
        self.run_loop()
    }

    /// The cable comes out and the process ends. The radio stays on and keeps queueing.
    fn unplug(&mut self) {
        self.host = None;
        self.comp.set_connected(false);
    }

    /// The companion loses power: nothing is heard and its queue is lost.
    fn power_off(&mut self) {
        self.host = None;
        self.comp.set_powered(false);
    }

    fn send(&mut self, now: Millis, text: &str) -> Vec<Tx> {
        self.set_now(now);
        let clock = self.clock();
        clock.disarm();
        let c = self.host.as_mut().expect("client is running");
        ready(c.send(text)).expect("send accepted");
        self.sent.push(c.last_sent().expect("send queued"));
        self.run_loop()
    }

    /// Polls the real `Client::run` once: it handles what the companion has pushed and the
    /// timers that are due, then waits. Anything it asked the radio to send is handed on.
    fn run_loop(&mut self) -> Vec<Tx> {
        if let Some(c) = self.host.as_mut() {
            let clock = self.clock.clone().expect("started");
            clock.start_poll();
            let log = &mut self.log;
            let mut out = |l: &str| log.push(l.to_string());
            let mut run = Box::pin(c.run(None, &mut out, &|_| false));
            if let Poll::Ready(r) = run.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                panic!("client run ended: {r:?}");
            }
            clock.leaving.store(true, Ordering::Relaxed);
            drop(run);
            clock.leaving.store(false, Ordering::Relaxed);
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
        // A timer that is due goes first, so the loop's wait never has two things ready.
        let mut out = self.run_loop();
        self.comp.push_rx(rx.snr_x4, rx.rssi, rx.raw);
        if let Some(c) = &self.clock {
            c.disarm();
            c.allow_timers(false);
        }
        out.extend(self.run_loop());
        if let Some(c) = &self.clock {
            c.allow_timers(true);
        }
        out
    }

    fn on_timer(&mut self, now: Millis, _rng: &mut SimRng) -> Vec<Tx> {
        self.set_now(now);
        self.run_loop()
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
    clock: Option<SimClock>,
    host: Option<DepotHost<SimCompanion, SimClock, Xorshift>>,
    logs: Rc<RefCell<Vec<String>>>,
}

impl DepotNode {
    fn set_now(&self, now: Millis) {
        self.sim.store(now, Ordering::Relaxed);
        self.comp.set_unix(self.wall0 + (now / 1000) as u32);
    }

    /// The process starts: connect as `mkhost depot` does, open the data directory.
    fn start(&mut self, now: Millis) -> Vec<Tx> {
        self.comp.set_powered(true);
        self.comp.set_connected(true);
        self.set_now(now);
        self.base = now;
        self.starts += 1;
        let clock = SimClock::new(self.sim.clone(), self.base, self.wall0);
        self.clock = Some(clock.clone());
        let mut comp = Companion::with_clock(self.comp.clone(), clock.clone(), Some(5000));
        ready(comp.device_query(3)).expect("device query");
        ready(comp.app_start("mkhost")).expect("app start");
        let logs = self.logs.clone();
        let rng = Xorshift::new(self.seed ^ self.starts.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let host = DepotHost::open(
            self.prov.clone(),
            &self.data,
            STORE_CFG,
            comp,
            clock,
            rng,
            Box::new(move |s| logs.borrow_mut().push(s.to_string())),
        )
        .expect("depot opens");
        self.host = Some(host);
        self.run_loop()
    }

    /// The process dies: nothing is flushed that was not already written.
    fn kill(&mut self) {
        self.host = None;
        self.comp.set_connected(false);
    }

    /// Polls the real `DepotHost::run` once. It is made afresh for each poll, so its first
    /// tick runs every time; its select is biased to events over the timer as in the field.
    fn run_loop(&mut self) -> Vec<Tx> {
        if let Some(h) = self.host.as_mut() {
            let clock = self.clock.clone().expect("started");
            clock.start_poll();
            let mut run = Box::pin(h.run());
            if let Poll::Ready(r) = run.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                panic!("depot run ended: {r:?}");
            }
            clock.leaving.store(true, Ordering::Relaxed);
            drop(run);
            clock.leaving.store(false, Ordering::Relaxed);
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
        if let Some(c) = &self.clock {
            c.disarm();
        }
        self.run_loop()
    }

    fn on_timer(&mut self, now: Millis, _rng: &mut SimRng) -> Vec<Tx> {
        self.set_now(now);
        self.run_loop()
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
        Self::with(seed, opts, Topology::Near)
    }

    fn with(seed: u64, opts: NodeOpts, topology: Topology) -> Self {
        Self::site(seed, opts, topology, 0)
    }

    // Identical invite material, independent provisioning and storage for each site.
    fn site(seed: u64, opts: NodeOpts, topology: Topology, site: u8) -> Self {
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
        for _ in 0..site {
            rng.next_u64();
        }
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
                clock: None,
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
                latency_ms: match topology {
                    Topology::Near => opts.latency_ms + 7 * i as u64,
                    Topology::Isolated | Topology::Far | Topology::Behind => opts.latency_ms,
                },
                ..opts
            };
            clients[i] = sim.add_node_with(NAMES[i], node, own);
        }
        let organiser = sim.add_node("organiser", Endpoint::new());

        // The repeaters are a line, r1 to r2. The organiser is in range of both.
        sim.link_both(r1, r2, LinkCfg::perfect());
        sim.link_both(organiser, r1, LinkCfg::perfect());
        sim.link_both(organiser, r2, LinkCfg::perfect());
        match topology {
            Topology::Isolated => {
                for n in [clients[0], clients[1]] {
                    sim.link_both(n, depot, LinkCfg::perfect());
                }
            }
            // CONCESSIONS. Every scenario here fails without them, as tried:
            // - A member that needs the depot's replies (alice for Stored, bob to catch up) near
            //   r2 while the depot is near r1: alice's message never got past Sent, and bob did
            //   not catch up within an hour (meshkeep-spec#218, since fixed: see the `far`
            //   tests, which run without this concession).
            //   So alice, bob and the depot are all near r1; only carol, who needs no replies
            //   because she hears the flood, is near r2.
            // - Co-located stations without direct links to each other are hidden from each
            //   other: alice and bob answered the same announcement together and collided at r1,
            //   and basic never reached Stored. So the stations at r1 hear each other.
            // - Hosts with the same latency answer in the same millisecond even with carrier
            //   sense, so each member's latency differs by 7 ms (see below).
            Topology::Near => {
                for n in [clients[0], clients[1], depot] {
                    sim.link_both(n, r1, LinkCfg::perfect());
                }
                sim.link_both(clients[2], r2, LinkCfg::perfect());
                sim.link_both(clients[0], clients[1], LinkCfg::perfect());
                sim.link_both(clients[0], depot, LinkCfg::perfect());
                sim.link_both(clients[1], depot, LinkCfg::perfect());
            }
            // The topologies the issue asks for, with none of the concessions above.
            Topology::Far => {
                for n in [clients[0], depot] {
                    sim.link_both(n, r1, LinkCfg::perfect());
                }
                for n in [clients[1], clients[2]] {
                    sim.link_both(n, r2, LinkCfg::perfect());
                }
            }
            Topology::Behind => {
                for n in [clients[1], depot] {
                    sim.link_both(n, r1, LinkCfg::perfect());
                }
                for n in [clients[0], clients[2]] {
                    sim.link_both(n, r2, LinkCfg::perfect());
                }
            }
        }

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

    fn comp(&self, i: usize) -> &SimCompanion {
        &self.client(i).comp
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

    /// The cable comes out of member `i`'s companion; its radio stays on.
    fn unplug(&mut self, i: usize) {
        self.sim
            .with_node::<ClientNode, _>(self.clients[i], |c, _, _| {
                ((), {
                    c.unplug();
                    Vec::new()
                })
            });
    }

    /// Member `i`'s companion loses power.
    fn power_off(&mut self, i: usize) {
        self.sim
            .with_node::<ClientNode, _>(self.clients[i], |c, _, _| {
                ((), {
                    c.power_off();
                    Vec::new()
                })
            });
    }

    /// Every member's channel history, live and on disk, shows the text exactly once: a
    /// record a stock companion hands over twice (log push and offline queue), or again from
    /// the depot, must not show twice.
    fn assert_everyone_has(&self, seed: u64, text: &str) {
        for i in 0..3 {
            let lines = self.client(i).host.as_ref().unwrap().history_lines();
            let n = lines.iter().filter(|l| l.contains(text)).count();
            assert_eq!(
                n, 1,
                "seed {seed:#x}: {} shows {text:?} {n} times: {lines:?}",
                NAMES[i]
            );
            // On disk too: `mkhost client history` reads only the state directory.
            let on_disk = history(&StateDir::new(&self.dirs[i])).unwrap();
            let n = on_disk.iter().filter(|l| l.contains(text)).count();
            assert_eq!(
                n, 1,
                "seed {seed:#x}: {} history file has {text:?} {n} times: {on_disk:?}",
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
    basic_in(seed, opts, Topology::Near)
}

fn basic_in(seed: u64, opts: NodeOpts, topology: Topology) -> u64 {
    let mut f = Field::with(seed, opts, topology);
    f.say(0, "checkpoint 3 clear");
    // Near the depot the first announcement (HOLD, 20 s) or the second (ANN_GAP later) shows
    // it Stored. Two repeaters out the sender has first to confirm the depot's epoch through a
    // repeater that cannot hear the depot, so a confirming list or its reply can collide there
    // and go again after REQ_WAIT and RETRY (40 to 50 s a time): room for three.
    let wait = match topology {
        Topology::Behind => 300_000,
        _ => 120_000,
    };
    let mut waited = 0;
    while waited < wait && f.outbox(0, 0) != Some(OutboxState::Stored(1)) {
        f.run_for(5_000);
        waited += 5_000;
    }
    f.run_for(wait - waited);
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
    recovery_in(seed, opts, Topology::Near)
}

fn recovery_in(seed: u64, opts: NodeOpts, topology: Topology) -> u64 {
    let mut f = Field::with(seed, opts, topology);
    f.radio_check(seed);
    f.power_off(1);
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

/// Bob's companion is unplugged with its radio on while alice sends: it queues the record, and
/// when bob's client starts again he has it at once, from the queue, once.
fn unplugged_queue(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    f.radio_check(seed);
    f.unplug(1);
    f.say(0, "route closed at the bridge");
    f.run_for(90_000);
    assert_eq!(f.comp(1).queued(), 1, "seed {seed:#x}");
    assert!(!f.client(1).heard("route closed at the bridge"));
    f.start_client(1);
    f.run_for(60_000);
    assert!(
        f.client(1).heard("route closed at the bridge"),
        "seed {seed:#x}: bob was not handed the queued record: {:?}",
        f.client(1).log
    );
    f.assert_everyone_has(seed, "route closed at the bridge");
    f.digest()
}

/// Bob is unplugged while alice sends 20 messages: his companion keeps the newest 16 and drops
/// the 4 oldest. On return he has the 16 from the queue and fetches the 4 from the depot, and
/// nothing shows twice.
fn queue_overflow(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    f.radio_check(seed);
    f.unplug(1);
    let texts: Vec<String> = (1..=20).map(|n| format!("note {n:02}")).collect();
    for t in &texts {
        f.say(0, t);
        f.run_for(20_000);
    }
    f.run_for(60_000);
    assert_eq!(
        f.comp(1).queued(),
        meshkeep_sim::OFFLINE_QUEUE,
        "seed {seed:#x}"
    );
    assert_eq!(f.comp(1).queue_dropped(), 4, "seed {seed:#x}");
    f.start_client(1);
    f.run_for(120_000);
    for t in &texts[4..] {
        assert!(f.client(1).heard(t), "seed {seed:#x}: queued {t:?} missing");
    }
    // The four the companion dropped come from the depot.
    f.run_until_heard(1, &texts[0], CATCH_UP_MS);
    f.run_for(CATCH_UP_MS);
    for t in &texts {
        f.assert_everyone_has(seed, t);
    }
    f.digest()
}

/// The depot process dies and restarts on the same data directory between two messages, with
/// bob away throughout; nothing stored is lost, both messages reach Stored, bob then recovers
/// both from the restarted depot.
fn depot_restart(seed: u64, opts: NodeOpts) -> u64 {
    let mut f = Field::new(seed, opts);
    f.radio_check(seed);
    f.power_off(1);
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
    assert_eq!(
        f.outbox(1, 0),
        Some(OutboxState::Stored(1)),
        "seed {seed:#x}: bob's message"
    );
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
fn a_companion_that_was_unplugged_hands_over_its_queue() {
    for seed in SEEDS {
        unplugged_queue(seed, OPTIMISTIC);
    }
}

#[test]
fn a_full_offline_queue_is_made_up_from_the_depot() {
    for seed in SEEDS {
        queue_overflow(seed, OPTIMISTIC);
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
    let all: [(&str, Scenario); 6] = [
        ("unplugged_queue", unplugged_queue),
        ("queue_overflow", queue_overflow),
        ("basic", basic),
        ("recovery", recovery),
        ("depot_restart", depot_restart),
        ("reissued_invite", reissued_invite),
    ];
    // Two seeds: each run writes real files, and the test runs every scenario twice.
    for (name, run) in all {
        for seed in &SEEDS[..2] {
            let seed = *seed;
            assert_eq!(
                run(seed, OPTIMISTIC),
                run(seed, OPTIMISTIC),
                "{name} seed {seed:#x}"
            );
        }
    }
}

/// Members a repeater away from the depot: the recovering member (bob near r2) catches up.
/// It did not before the depot spaced its replies and the member asked again on its own timer
/// (meshkeep-spec#202, #203, #218).
#[test]
fn a_member_a_repeater_away_catches_up_from_the_depot() {
    for seed in SEEDS {
        recovery_in(seed, OPTIMISTIC, Topology::Far);
    }
}

/// A sender two repeaters from the depot (alice near r2), on her first contact with it: her
/// message reaches Stored (meshkeep-spec#218). She has to confirm the depot's epoch first; the
/// announcement she heard before that counts once she has.
#[test]
fn a_sender_a_repeater_away_reaches_stored() {
    for seed in SEEDS {
        basic_in(seed, OPTIMISTIC, Topology::Behind);
    }
}

/// The recovery scenario at realistic carrier sense and host latency: meshkeep-spec#202 (a
/// member's reply collided with the depot's back-to-back replies) and meshkeep-spec#203 (one
/// lost sync reply left a member idle until the next depot beacon).
#[test]
fn a_member_who_was_unplugged_catches_up_from_the_depot_at_realistic_settings() {
    for seed in SEEDS {
        recovery(seed, REALISTIC);
    }
}

#[path = "e2e/custody.rs"]
mod custody;

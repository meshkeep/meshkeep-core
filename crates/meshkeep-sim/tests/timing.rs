//! Timing and liveness of member recovery at realistic radio settings
//! (meshkeep-spec#202, #203): members that were out of range come back and
//! catch up from the depot, directly or through one or two stock repeaters,
//! alone or several at once that cannot hear one another, on clean and on
//! lossy links.
//!
//! Every scenario runs seeds 0 to 200, fixed before the first run. What is
//! asserted is that all 201 recover, and a ceiling above the worst of those
//! 201 runs as a regression guard. The ceilings are not bounds on recovery:
//! under loss the time has a long tail. The `sweep` test prints the whole
//! table with percentiles.

use meshkeep_core::depot::store::{MemStore, Store};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, MemberConfig, MemberEvent, MemberKeys, MemberTerms,
    Millis, Now,
};
use meshkeep_sim::{
    DepotNode, LinkCfg, MemberNode, NodeId, NodeOpts, RadioParams, RepeaterConfig, Rx, Sim,
    SimConfig, SimNode, SimRng, StockRepeater, TraceEvent,
};

const DEPOT: DepotId = DepotId([0xd1, 0x22, 0x33, 0x44]);
const WALL0: u32 = 1_800_000_000;
const SECRET: [u8; 16] = [7; 16];

const REALISTIC: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 10,
    sense_delay_ms: 20,
};

fn member(prefix: [u8; 4]) -> MemberNode {
    let keys = MemberKeys::derive(&ChannelSecret(SECRET));
    let cfg = MemberConfig::new(keys, prefix, MemberTerms::open(&[DEPOT]));
    MemberNode::new(cfg, WALL0)
}

#[derive(Clone, Copy, Debug)]
struct Case {
    /// Repeaters between the returning members and the depot. 0: they hear
    /// the depot too.
    hops: usize,
    /// Messages the depot takes while they are away.
    missed: usize,
    /// Returning members. None hears another: hidden stations at one
    /// repeater.
    members: usize,
    /// Loss on every link, each way, once they are back.
    loss: f64,
    opts: NodeOpts,
}

struct Outcome {
    /// From the return to the last missed text reaching the last member, if
    /// every member got them all.
    recovered_ms: Option<Millis>,
    /// Airtime from the return to the end of the run, per node kind.
    depot_air_ms: u64,
    member_air_ms: u64,
    collisions: u64,
}

fn rep(n: u8) -> StockRepeater {
    StockRepeater::new(RepeaterConfig::new(
        [n, n + 1, n + 2],
        RadioParams::UK_NARROW,
    ))
}

fn missed_texts(m: &MemberNode) -> Vec<Millis> {
    m.events
        .iter()
        .filter_map(|(t, e)| match e {
            MemberEvent::Message { text, .. } if text.starts_with("missed") => Some(*t),
            _ => None,
        })
        .collect()
}

/// One run. The chain is depot, rep1, then rep2 with two hops. Alice and the
/// returning members sit at its far end and hear only the repeater there
/// (and, with no hops, the depot): no member hears another.
fn run(seed: u64, c: Case, horizon: Millis) -> Outcome {
    let mut sim = Sim::new(SimConfig::new(seed));
    let alice = sim.add_node_with("alice", member([0xa1, 1, 1, 1]), c.opts);
    let bobs: Vec<NodeId> = (0..c.members)
        .map(|i| {
            let n = i as u8;
            sim.add_node_with(&format!("bob{i}"), member([0xb0 + n, 2, 2, n]), c.opts)
        })
        .collect();
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
    let store = MemStore::new(40, 4096).unwrap();
    let depot = sim.add_node_with("depot", DepotNode::new(keys, vec![], store, None), c.opts);
    let r1 = sim.add_node("rep1", rep(0x51));
    let mut links: Vec<(NodeId, NodeId)> = vec![(depot, r1)];
    let far = if c.hops >= 2 {
        let r2 = sim.add_node("rep2", rep(0x61));
        links.push((r1, r2));
        r2
    } else {
        r1
    };
    links.push((alice, far));
    let mut bob_links = Vec::new();
    for &b in &bobs {
        bob_links.push((b, far));
        if c.hops == 0 {
            bob_links.push((b, depot));
        }
    }
    for &(a, b) in links.iter().chain(&bob_links) {
        sim.link_both(a, b, LinkCfg::perfect());
    }
    for &n in bobs.iter().chain([&alice]) {
        sim.with_node::<MemberNode, _>(n, |m, now, rng| ((), m.start(now, rng)));
    }
    // Everyone syncs with the depot once, so they know it and a path to it.
    sim.run_until(5_000).unwrap();
    sim.with_node::<MemberNode, _>(alice, |m, now, rng| m.send_text(now, "first", rng));
    sim.run_until(600_000).unwrap();
    for &b in &bobs {
        assert_eq!(sim.node::<MemberNode>(b).texts(), vec!["first".to_string()]);
    }
    // The members are out of range.
    for &(a, b) in &bob_links {
        sim.link_both(a, b, LinkCfg::lossy(1.0));
    }
    // Carol's floods reach the depot and nobody else: she is given no radio,
    // so what the depot holds does not depend on her luck on a shared channel.
    let mut carol = member([0xc3, 3, 3, 3]);
    let mut carol_rng = SimRng::derive(seed, 0xca01);
    carol.start(sim.now(), &mut carol_rng);
    for i in 0..c.missed {
        let (id, tx) = carol.send_text(sim.now(), &format!("missed {i}"), &mut carol_rng);
        assert!(id.is_some());
        for t in tx {
            sim.with_node::<DepotNode<MemStore>, _>(depot, |d, now, rng| {
                let rx = Rx {
                    raw: &t.raw,
                    snr_x4: 40,
                    rssi: -90,
                };
                ((), d.on_receive(now, &rx, rng))
            });
        }
        sim.run_for(5_000).unwrap();
    }
    {
        let d = sim.node::<DepotNode<MemStore>>(depot);
        assert_eq!(d.depot.store().held(d.depot.slot()) as usize, 1 + c.missed);
    }
    // Its announcements of them are over before the members return.
    sim.run_for(300_000).unwrap();
    // They are back, their companions reconnect, and every link is lossy.
    let back = sim.now();
    for &(a, b) in links.iter().chain(&bob_links) {
        sim.link_both(a, b, LinkCfg::lossy(c.loss));
    }
    for &b in &bobs {
        sim.with_node::<MemberNode, _>(b, |m, now, rng| {
            let n = Now::new(now, Some(WALL0 + (now / 1000) as u32));
            m.member.companion_connected(n, rng);
            ((), Vec::new())
        });
    }
    let air = |sim: &Sim, nodes: &[NodeId]| -> u64 {
        nodes.iter().map(|&n| sim.stats(n).tx_airtime_ms).sum()
    };
    let before = (air(&sim, &[depot]), air(&sim, &bobs));
    let collided = |sim: &Sim| -> u64 {
        (0..sim.node_count())
            .map(|n| sim.stats(n).rx_collisions)
            .sum()
    };
    let collisions = collided(&sim);
    if std::env::var("MK_TRACE").is_ok() {
        let mark = sim.trace().len();
        sim.run_until(back + horizon).unwrap();
        for e in &sim.trace()[mark..] {
            if let TraceEvent::Tx { at, node, raw, .. } = e {
                println!(
                    "{:>9} {} {}",
                    at - back,
                    sim.node_name(*node),
                    describe(raw)
                );
            }
        }
    }
    sim.run_until(back + horizon).unwrap();
    let mut last = Some(0);
    for &b in &bobs {
        let times = missed_texts(sim.node::<MemberNode>(b));
        let done = (times.len() == c.missed).then(|| times.iter().max().map_or(0, |t| t - back));
        last = last.zip(done).map(|(a, b)| a.max(b));
    }
    Outcome {
        recovered_ms: last,
        depot_air_ms: air(&sim, &[depot]) - before.0,
        member_air_ms: air(&sim, &bobs) - before.1,
        collisions: collided(&sim) - collisions,
    }
}

/// What a traced packet is, for `MK_TRACE=1`.
fn describe(raw: &[u8]) -> String {
    let hops = (raw[1] & 0x3f) as usize;
    let n = hops * if raw[1] & 0x40 != 0 { 2 } else { 1 };
    let payload = &raw[(2 + n).min(raw.len())..];
    if raw[0] == 0x3e && payload.len() > 2 && payload[0] == 0x6b {
        let kind = [
            "?", "announce", "request", "status", "list", "replay", "batch", "symbol",
        ]
        .get(usize::from(payload[1] & 0x0f))
        .copied()
        .unwrap_or("?");
        format!("{kind} hops={hops} len={}", raw.len())
    } else {
        format!("header={:02x} hops={hops} len={}", raw[0], raw.len())
    }
}

const SEEDS: std::ops::RangeInclusive<u64> = 0..=200;
/// How long a run may take before it counts as not recovered.
const HORIZON: Millis = 4 * 3_600_000;

struct Summary {
    recovered: usize,
    /// Recovery times in seconds, sorted.
    secs: Vec<u64>,
    depot_air_s: f64,
    member_air_s: f64,
    collisions: f64,
}

impl Summary {
    fn pct(&self, p: usize) -> u64 {
        match self.secs.len() {
            0 => 0,
            n => self.secs[(n - 1) * p / 100],
        }
    }

    fn max(&self) -> u64 {
        self.secs.last().copied().unwrap_or(0)
    }
}

fn summarise(c: Case) -> Summary {
    let n = SEEDS.count() as f64;
    let mut secs = Vec::new();
    let (mut depot, mut members, mut collisions) = (0u64, 0u64, 0u64);
    for seed in SEEDS {
        let o = run(seed, c, HORIZON);
        secs.extend(o.recovered_ms.map(|ms| ms.div_ceil(1000)));
        depot += o.depot_air_ms;
        members += o.member_air_ms;
        collisions += o.collisions;
    }
    secs.sort_unstable();
    Summary {
        recovered: secs.len(),
        secs,
        depot_air_s: depot as f64 / 1000.0 / n,
        member_air_s: members as f64 / 1000.0 / n / c.members as f64,
        collisions: collisions as f64 / n,
    }
}

fn case(hops: usize, missed: usize, members: usize, loss: f64) -> Case {
    Case {
        hops,
        missed,
        members,
        loss,
        opts: REALISTIC,
    }
}

/// Every one of the 201 seeds recovers, the slowest within `ceiling_s` of the
/// return. The ceiling is a regression guard set above the worst of these 201
/// runs. It is not a bound on recovery: the time has a long tail, and more
/// seeds find slower runs (each test says how much slower).
fn assert_worst_of_201(c: Case, ceiling_s: u64) {
    let s = summarise(c);
    assert_eq!(
        s.recovered,
        SEEDS.count(),
        "{c:?}: not every seed recovered"
    );
    assert!(s.max() <= ceiling_s, "{c:?}: slowest {} s", s.max());
}

/// Clean links. A member back in range lists after `RECONNECT_WAIT` (2 min),
/// then gets up to 8 packets, or asks for a push of more. With nothing lost
/// that is a few packets each way, spaced for the repeaters on the path.
/// Worst of 201 seeds: 212 s from the return (12 packets through two
/// repeaters), 120 s of it the reconnect wait. The review's 4001 seeds
/// reached 213 s, so 5 minutes is close to a true bound here.
#[test]
fn clean_links_worst_of_201_seeds_is_under_5_minutes() {
    for hops in [0, 1, 2] {
        for missed in [1, 12] {
            assert_worst_of_201(case(hops, missed, 1, 0.0), 300);
        }
    }
}

/// Four members come back at the same moment and none hears another, so
/// their first requests collide at the repeater. Each asks again after
/// `REQ_WAIT` and a `RETRY` drawn from 10 to 20 s, which parts them. 5
/// packets missed, clean links. Worst of 201 seeds: 369 s direct, 764 s and
/// 837 s through one and two repeaters (p99 356 s, 604 s, 635 s). Not a
/// bound: the review's 4001 seeds reached 983 s.
#[test]
fn four_hidden_members_5_missed_worst_of_201_seeds_is_under_15_minutes() {
    for hops in [0, 1, 2] {
        assert_worst_of_201(case(hops, 5, 4, 0.0), 900);
    }
}

/// One packet in ten lost on every link, each way, 12 packets missed. Worst
/// of 201 seeds from the return: 343 s direct, 875 s through one repeater,
/// 2907 s through two (p99 328 s, 582 s, 1614 s). Not bounds: the review's
/// 4001 seeds reached 2287 s through one repeater and 5772 s through two.
#[test]
fn ten_percent_loss_12_missed_worst_of_201_seeds() {
    assert_worst_of_201(case(0, 12, 1, 0.1), 15 * 60);
    assert_worst_of_201(case(1, 12, 1, 0.1), 30 * 60);
    assert_worst_of_201(case(2, 12, 1, 0.1), 60 * 60);
}

/// One packet in five lost on every link, each way, 12 packets missed: a
/// request and its reply through one repeater both arrive 41 times in 100.
/// Worst of 201 seeds from the return: 985 s direct, 6034 s through one
/// repeater (p90 373 s and 985 s, p99 481 s and 2853 s). Not bounds: the
/// review's 4001 seeds reached 1029 s direct and 13204 s through one
/// repeater, and 24 missed takes longer (the `sweep` table). The direct
/// worst was 482 s before the outbox changes of meshkeep-spec#231 and #234
/// with the percentiles where they are now: one run moved into the tail, so
/// the ceiling is 30 minutes. Through two repeaters, where an exchange
/// succeeds 26 times in 100, nothing is asserted.
#[test]
fn twenty_percent_loss_12_missed_worst_of_201_seeds() {
    assert_worst_of_201(case(0, 12, 1, 0.2), 30 * 60);
    assert_worst_of_201(case(1, 12, 1, 0.2), 2 * 3600);
}

/// Prints the table for the pull request:
/// `cargo test -p meshkeep-sim --test timing sweep -- --ignored --nocapture`.
/// `MK_SWEEP=hops,missed,members,loss` prints one row.
#[test]
#[ignore = "evidence table, several minutes"]
fn sweep() {
    println!(
        "hops missed members loss  recovered  p50 s  p90 s  p99 s  max s  depot air s  member air s  collisions"
    );
    let mut cases = Vec::new();
    for hops in [0, 1, 2] {
        for missed in [1, 5, 12, 24] {
            for loss in [0.0, 0.1, 0.2, 0.3] {
                cases.push(case(hops, missed, 1, loss));
            }
        }
        for loss in [0.0, 0.1, 0.2] {
            cases.push(case(hops, 5, 4, loss));
        }
    }
    // `MK_SWEEP=hops,missed,members,loss` prints that row alone.
    if let Ok(only) = std::env::var("MK_SWEEP") {
        let v: Vec<f64> = only.split(',').filter_map(|x| x.parse().ok()).collect();
        assert_eq!(v.len(), 4, "MK_SWEEP=hops,missed,members,loss");
        cases = vec![case(v[0] as usize, v[1] as usize, v[2] as usize, v[3])];
    }
    for c in cases {
        let s = summarise(c);
        println!(
            "{:>4} {:>6} {:>7} {:>4.1} {:>6}/{:<3} {:>6} {:>6} {:>6} {:>6} {:>12.1} {:>13.1} {:>11.1}",
            c.hops,
            c.missed,
            c.members,
            c.loss,
            s.recovered,
            SEEDS.count(),
            s.pct(50),
            s.pct(90),
            s.pct(99),
            s.max(),
            s.depot_air_s,
            s.member_air_s,
            s.collisions,
        );
    }
}

/// Drive a single short packet through the depot's admission path. No sender
/// retries and no other path to the late receiver. This fixture isolates
/// eviction from contention on the uplink.
fn deposit(
    sim: &mut Sim,
    depot: NodeId,
    sender: &mut MemberNode,
    rng: &mut SimRng,
    text: &str,
) -> meshkeep_core::message::MessageId {
    let (id, tx) = sender.send_text(sim.now(), text, rng);
    // Ignore directed retries of older reports that also became due.
    let mut tx = tx.iter().filter(|t| {
        let raw = meshkeep_core::RawPacket::decode(&t.raw).unwrap();
        raw.payload_type == meshkeep_core::PT_GRP_DATA && raw.route != meshkeep_core::Route::Direct
    });
    let flood = tx.next().unwrap();
    assert!(tx.next().is_none());
    sim.with_node::<DepotNode<MemStore>, _>(depot, |d, now, rng| {
        let rx = Rx {
            raw: &flood.raw,
            snr_x4: 40,
            rssi: -90,
        };
        let slot = d.depot.slot();
        let before = d.depot.store().newest_index(slot);
        let replies = d.on_receive(now, &rx, rng);
        assert_eq!(d.depot.store().newest_index(slot), before + 1);
        ((), replies)
    });
    sim.run_for(5_000).unwrap();
    id.unwrap()
}

#[test]
fn a_partition_outlasts_depot_retention() {
    let mut sim = Sim::new(SimConfig::new(0));
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
    let depot = sim.add_node_with(
        "small",
        DepotNode::new(keys, vec![], MemStore::new(5, 4096).unwrap(), None),
        REALISTIC,
    );
    let late = sim.add_node_with("returning", member([0xb2; 4]), REALISTIC);
    sim.link_both(late, depot, LinkCfg::perfect());
    sim.with_node::<MemberNode, _>(late, |m, now, rng| ((), m.start(now, rng)));
    sim.run_for(5_000).unwrap();
    let mut rng = SimRng::derive(0, 1);
    let mut alice = member([0xa1; 4]);
    alice.start(sim.now(), &mut rng);
    deposit(&mut sim, depot, &mut alice, &mut rng, "before");
    sim.run_for(600_000).unwrap();
    assert_eq!(sim.node::<MemberNode>(late).texts(), ["before"]);
    sim.link_both(late, depot, LinkCfg::lossy(1.0));
    let missing = deposit(&mut sim, depot, &mut alice, &mut rng, "missing");
    // Force multiple segment rotations while the member cannot hear the depot.
    for i in 0..12 {
        let mut other = member([0xc1, i, 0, 0]);
        other.start(sim.now(), &mut rng);
        for j in 0..16 {
            deposit(
                &mut sim,
                depot,
                &mut other,
                &mut rng,
                &format!("traffic {i} {j}"),
            );
        }
    }
    sim.with_node::<DepotNode<MemStore>, _>(depot, |d, _, _| {
        let slot = d.depot.slot();
        let s = d.depot.store_mut();
        let (entries, _) = s.list_since(slot, 0, 1).unwrap();
        assert!(entries[0].0 > 2);
        println!(
            "admitted={} retained={} oldest={}",
            s.newest_index(slot),
            s.held(slot),
            entries[0].0
        );
        ((), vec![])
    });
    let stream = (missing.sender_prefix, missing.sender_epoch);
    let has_gap = |s: &Sim| {
        s.node::<MemberNode>(late).events.iter().any(|(_,e)|
        matches!(e,MemberEvent::Gap{stream:k,sequence} if *k==stream && *sequence==missing.sequence))
    };
    assert!(!has_gap(&sim));
    sim.link_both(late, depot, LinkCfg::perfect());
    let next = deposit(&mut sim, depot, &mut alice, &mut rng, "after");
    assert_eq!(next.sequence, missing.sequence + 1);
    sim.run_for(HORIZON).unwrap();
    let texts = sim.node::<MemberNode>(late).texts();
    assert!(!texts.iter().any(|t| t == "missing"));
    assert_eq!(texts.iter().filter(|t| *t == "after").count(), 1);
    assert!(has_gap(&sim));
}

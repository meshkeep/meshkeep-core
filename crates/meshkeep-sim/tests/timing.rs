//! Timing and liveness of member recovery at realistic radio settings
//! (meshkeep-spec#202, #203): members that were out of range come back and
//! catch up from the depot, directly or through one or two stock repeaters,
//! alone or several at once that cannot hear one another, on clean and on
//! lossy links.
//!
//! Every scenario runs seeds 0 to 200, fixed before the first run. The
//! bounds asserted are stated in each test; the `sweep` test prints the
//! whole table.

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

/// Every seed recovers, the slowest within `bound_s` of the return.
fn assert_bound(c: Case, bound_s: u64) {
    let s = summarise(c);
    assert_eq!(
        s.recovered,
        SEEDS.count(),
        "{c:?}: not every seed recovered"
    );
    assert!(s.max() <= bound_s, "{c:?}: slowest {} s", s.max());
}

/// Clean links. A member back in range lists after `RECONNECT_WAIT` (2 min),
/// then gets up to 8 packets, or asks for a push of more. With nothing lost
/// that is a few packets each way, spaced for the repeaters on the path: the
/// bound is 5 minutes from the return, 2 of them the reconnect wait
/// (slowest measured: 212 s, 12 packets through two repeaters).
#[test]
fn clean_links_recover_within_5_minutes_of_the_return() {
    for hops in [0, 1, 2] {
        for missed in [1, 12] {
            assert_bound(case(hops, missed, 1, 0.0), 300);
        }
    }
}

/// Four members come back at the same moment and none hears another, so
/// their first requests collide at the repeater. Each asks again after
/// `REQ_WAIT` and a `RETRY` drawn from 10 to 20 s, which parts them. Bound:
/// 15 minutes from the return on clean links (slowest measured: 647 s).
#[test]
fn hidden_members_returning_together_recover_within_15_minutes() {
    for hops in [0, 1, 2] {
        assert_bound(case(hops, 5, 4, 0.0), 900);
    }
}

/// One packet in ten lost on every link, each way. Bounds from the return:
/// 15 minutes direct, 30 minutes through one repeater, 1 hour through two
/// (slowest measured: 341 s, 870 s and 2907 s).
#[test]
fn ten_percent_loss_recovers_within_the_stated_bounds() {
    assert_bound(case(0, 12, 1, 0.1), 15 * 60);
    assert_bound(case(1, 12, 1, 0.1), 30 * 60);
    assert_bound(case(2, 12, 1, 0.1), 60 * 60);
}

/// One packet in five lost on every link, each way: a request and its reply
/// through one repeater both arrive 41 times in 100. Bounds from the return:
/// 15 minutes direct, 2 hours through one repeater (slowest measured: 481 s
/// and 6034 s; 9 in 10 through one repeater are done in 16 minutes). Nothing
/// is claimed through two repeaters, where an exchange succeeds 26 times in
/// 100: the `sweep` table has those rows.
#[test]
fn twenty_percent_loss_recovers_within_the_stated_bounds() {
    assert_bound(case(0, 12, 1, 0.2), 15 * 60);
    assert_bound(case(1, 12, 1, 0.2), 2 * 3600);
}

/// Prints the table for the pull request:
/// `cargo test -p meshkeep-sim --test timing sweep -- --ignored --nocapture`.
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

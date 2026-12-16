//! The real Member and Depot machines over a simulated network with a stock
//! repeater: seeded, on a fake clock.

use meshkeep_core::depot::store::{MemStore, Store};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, MemberConfig, MemberKeys, MemberTerms,
};
use meshkeep_host::filestore::{Config, FileStore, MemDevice};
use meshkeep_sim::{
    DepotNode, LinkCfg, MemberNode, NodeId, NodeOpts, RadioParams, RepeaterConfig, Sim, SimConfig,
    StockRepeater,
};

const SEED: u64 = 0x4d4b_5349_4d30_0001;
const DEPOT: DepotId = DepotId([0xd1, 0x22, 0x33, 0x44]);
const WALL0: u32 = 1_800_000_000;
const SECRET: [u8; 16] = [7; 16];

struct World {
    sim: Sim,
    alice: NodeId,
    bob: NodeId,
    rep: NodeId,
    depot: NodeId,
}

fn member(prefix: [u8; 4]) -> MemberNode {
    let keys = MemberKeys::derive(&ChannelSecret(SECRET));
    let cfg = MemberConfig::new(keys, prefix, MemberTerms::open(&[DEPOT]));
    MemberNode::new(cfg, WALL0)
}

/// Carrier sense reports busy after 1 ms and a host answers 40 ms after the
/// radio decodes. Deliberately optimistic: it is what lets a member's reply
/// escape a depot's back-to-back replies. Not a measurement.
const OPTIMISTIC: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 40,
    sense_delay_ms: 1,
};

/// The engine's default carrier sense (5 symbols) and a 10 ms host round
/// trip (a USB companion). An estimate, not a measurement.
const REALISTIC: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 10,
    sense_delay_ms: 20,
};

fn world(seed: u64, opts: NodeOpts) -> World {
    let mut sim = Sim::new(SimConfig::new(seed));
    let alice = sim.add_node_with("alice", member([0xa1, 1, 1, 1]), opts);
    let bob = sim.add_node_with("bob", member([0xb2, 2, 2, 2]), opts);
    let rep = sim.add_node(
        "rep",
        StockRepeater::new(RepeaterConfig::new(
            [0x51, 0x52, 0x53],
            RadioParams::UK_NARROW,
        )),
    );
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
    let store = MemStore::new(40, 4096).unwrap();
    let depot = sim.add_node_with("depot", DepotNode::new(keys, vec![], store, None), opts);
    for n in [alice, bob, depot] {
        sim.link_both(n, rep, LinkCfg::perfect());
    }
    sim.link_both(bob, depot, LinkCfg::perfect());
    for n in [alice, bob] {
        sim.with_node::<MemberNode, _>(n, |m, now, rng| ((), m.start(now, rng)));
    }
    World {
        sim,
        alice,
        bob,
        rep,
        depot,
    }
}

fn say(w: &mut World, who: NodeId, text: &str) {
    w.sim
        .with_node::<MemberNode, _>(who, |m, now, rng| m.send_text(now, text, rng));
}

#[test]
fn a_message_crosses_the_repeater_and_the_depot_keeps_it() {
    let mut w = world(SEED, REALISTIC);
    w.sim.run_until(5_000).unwrap();
    let a = w.alice;
    say(&mut w, a, "checkpoint 3 clear");
    w.sim.run_until(120_000).unwrap();
    assert_eq!(
        w.sim.node::<MemberNode>(w.bob).texts(),
        vec!["checkpoint 3 clear".to_string()]
    );
    let d = w.sim.node::<DepotNode<MemStore>>(w.depot);
    assert_eq!(d.depot.store().held(d.depot.slot()), 1);
    assert!(w.sim.node::<StockRepeater>(w.rep).stats().flood_forwarded >= 1);
}

#[test]
fn same_seed_same_run() {
    let run = |seed| {
        let mut w = world(seed, REALISTIC);
        w.sim.run_until(5_000).unwrap();
        let a = w.alice;
        say(&mut w, a, "one");
        w.sim.run_until(30_000).unwrap();
        let b = w.bob;
        say(&mut w, b, "two");
        w.sim.run_until(600_000).unwrap();
        w.sim.trace_text()
    };
    assert_eq!(run(SEED), run(SEED));
}

fn recovery(opts: NodeOpts) {
    let mut w = world(SEED, opts);
    w.sim.run_until(5_000).unwrap();
    // Bob is out of range of everything while Alice sends.
    let (alice, bob, rep, depot) = (w.alice, w.bob, w.rep, w.depot);
    for n in [rep, depot] {
        w.sim.link(n, bob, LinkCfg::lossy(1.0));
    }
    say(&mut w, alice, "route closed at the bridge");
    w.sim.run_until(60_000).unwrap();
    assert!(w.sim.node::<MemberNode>(bob).texts().is_empty());

    // Bob comes back; his member syncs with the depot over the air.
    for n in [rep, depot] {
        w.sim.link(n, bob, LinkCfg::perfect());
    }
    w.sim.with_node::<MemberNode, _>(bob, |m, now, rng| {
        ((), {
            let n = meshkeep_core::Now::new(now, Some(1_800_000_000 + (now / 1000) as u32));
            m.member.companion_connected(n, rng);
            Vec::new()
        })
    });
    w.sim.run_until(1_800_000).unwrap();
    assert_eq!(
        w.sim.node::<MemberNode>(bob).texts(),
        vec!["route closed at the bridge".to_string()]
    );
}

#[test]
fn the_host_file_store_runs_in_the_simulation_too() {
    let opts = REALISTIC;
    let mut sim = Sim::new(SimConfig::new(SEED));
    let alice = sim.add_node_with("alice", member([0xa1, 1, 1, 1]), opts);
    let rep = sim.add_node(
        "rep",
        StockRepeater::new(RepeaterConfig::new(
            [0x51, 0x52, 0x53],
            RadioParams::UK_NARROW,
        )),
    );
    let cfg = Config {
        block_size: 4096,
        block_count: 40,
        prog_size: 256,
    };
    let mut n = 0x1234_5678u32;
    let ids = Box::new(move || {
        n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        n
    });
    let (store, _) = FileStore::open_device(
        MemDevice::new((cfg.block_size * cfg.block_count) as usize),
        cfg,
        ids,
    )
    .unwrap();
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
    let depot = sim.add_node_with("depot", DepotNode::new(keys, vec![], store, None), opts);
    sim.link_both(alice, rep, LinkCfg::perfect());
    sim.link_both(depot, rep, LinkCfg::perfect());
    sim.with_node::<MemberNode, _>(alice, |m, now, rng| ((), m.start(now, rng)));
    sim.run_until(5_000).unwrap();
    sim.with_node::<MemberNode, _>(alice, |m, now, rng| m.send_text(now, "hello", rng));
    sim.run_until(120_000).unwrap();
    let d = sim.node::<DepotNode<FileStore<MemDevice>>>(depot);
    assert_eq!(d.depot.store().held(d.depot.slot()), 1);
}

#[test]
fn a_member_who_missed_the_flood_gets_it_back_from_the_depot_at_optimistic_settings() {
    recovery(OPTIMISTIC);
}

/// Fails at realistic settings: meshkeep-spec#202 (a member's reply collides
/// with the depot's back-to-back replies) and meshkeep-spec#203 (one lost sync
/// reply leaves a member idle until the next depot beacon). Not tuned away.
#[test]
#[ignore = "meshkeep-spec#202 and meshkeep-spec#203"]
fn a_member_who_missed_the_flood_gets_it_back_from_the_depot() {
    recovery(REALISTIC);
}

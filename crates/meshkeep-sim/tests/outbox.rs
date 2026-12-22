//! The sender's side at realistic radio settings (meshkeep-spec#218, #231,
//! #234): a member one or two repeaters from the depot sends, and every
//! message ends Stored. Seeds 0 to 200, fixed before the first run.

use meshkeep_core::depot::store::{MemStore, Store};
use meshkeep_core::message::MessageId;
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, MemberConfig, MemberEvent, MemberKeys, MemberTerms,
    Millis, Path,
};
use meshkeep_sim::{
    DepotNode, LinkCfg, MemberNode, NodeId, NodeOpts, RadioParams, RepeaterConfig, Sim, SimConfig,
    StockRepeater,
};

const DEPOT: DepotId = DepotId([0xd1, 0x22, 0x33, 0x44]);
const WALL0: u32 = 1_800_000_000;
const SECRET: [u8; 16] = [7; 16];
const SEEDS: std::ops::RangeInclusive<u64> = 0..=200;

/// Carrier sense that hears a signal after 20 ms and a 10 ms host round
/// trip. Estimates, not measurements.
const REALISTIC: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 10,
    sense_delay_ms: 20,
};

thread_local! {
    /// Whether this test's members behave as under `mkhost client`.
    static HOST_STYLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` twice: members told when a packet is on air (the firmware's own
/// sends), then not told (a stock companion behind the host tools).
fn both_ways(f: impl Fn()) {
    for host in [false, true] {
        HOST_STYLE.with(|h| h.set(host));
        f();
    }
}

fn member(prefix: [u8; 4]) -> MemberNode {
    let keys = MemberKeys::derive(&ChannelSecret(SECRET));
    let cfg = MemberConfig::new(keys, prefix, MemberTerms::open(&[DEPOT]));
    let m = MemberNode::new(cfg, WALL0);
    if HOST_STYLE.with(|h| h.get()) {
        m.host_style()
    } else {
        m
    }
}

fn rep(n: u8) -> StockRepeater {
    StockRepeater::new(RepeaterConfig::new(
        [n, n + 1, n + 2],
        RadioParams::UK_NARROW,
    ))
}

struct World {
    sim: Sim,
    alice: NodeId,
    bob: NodeId,
    depot: NodeId,
    reps: Vec<NodeId>,
}

/// The chain depot, rep1, then rep2 with two hops; Alice and Bob at its far
/// end, hidden from each other. With no hops both are in earshot of the
/// depot, which then has no area path. Every link loses `loss` each way.
fn world(seed: u64, hops: usize, loss: f64) -> World {
    let mut sim = Sim::new(SimConfig::new(seed));
    let alice = sim.add_node_with("alice", member([0xa1, 1, 1, 1]), REALISTIC);
    let bob = sim.add_node_with("bob", member([0xb2, 2, 2, 2]), REALISTIC);
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
    let store = MemStore::new(40, 4096).unwrap();
    // The depot is provisioned with the path to the members' area, as an
    // event's depot is, so its idle announcements reach them: a member that
    // has never heard its depot can do nothing else (meshkeep-spec#235).
    let areas = match hops {
        0 => vec![],
        1 => vec![Path::from_wire(0x41, &[0x51, 0x52]).unwrap()],
        _ => vec![Path::from_wire(0x42, &[0x51, 0x52, 0x61, 0x62]).unwrap()],
    };
    let depot = sim.add_node_with("depot", DepotNode::new(keys, areas, store, None), REALISTIC);
    let mut reps = Vec::new();
    let mut far = depot;
    for n in [0x51, 0x61].into_iter().take(hops) {
        let r = sim.add_node(if n == 0x51 { "rep1" } else { "rep2" }, rep(n));
        sim.link_both(far, r, LinkCfg::lossy(loss));
        reps.push(r);
        far = r;
    }
    for n in [alice, bob] {
        sim.link_both(n, far, LinkCfg::lossy(loss));
        sim.with_node::<MemberNode, _>(n, |m, now, rng| ((), m.start(now, rng)));
    }
    sim.run_until(5_000).unwrap();
    World {
        sim,
        alice,
        bob,
        depot,
        reps,
    }
}

fn say(w: &mut World, text: &str) -> Option<MessageId> {
    w.sim
        .with_node::<MemberNode, _>(w.alice, |m, now, rng| m.send_text(now, text, rng))
}

/// The last state reported for each of Alice's messages, with its time.
fn last_states(w: &World) -> Vec<(MessageId, Millis, OutboxState)> {
    let mut v: Vec<(MessageId, Millis, OutboxState)> = Vec::new();
    for (t, e) in &w.sim.node::<MemberNode>(w.alice).events {
        if let MemberEvent::State { message, state } = e {
            match v.iter_mut().find(|(id, _, _)| id == message) {
                Some(x) => (x.1, x.2) = (*t, *state),
                None => v.push((*message, *t, *state)),
            }
        }
    }
    v
}

fn stored(s: &OutboxState) -> bool {
    matches!(s, OutboxState::Stored(_) | OutboxState::Retired { .. })
}

/// Alice sends `n` messages a minute apart and the run goes on for
/// `horizon`. Returns the time from each send to its Stored, if all were.
fn send_and_wait(seed: u64, hops: usize, loss: f64, n: usize, horizon: Millis) -> Option<Millis> {
    let mut w = world(seed, hops, loss);
    let mut sent = Vec::new();
    for i in 0..n {
        let id = say(&mut w, &format!("report {i}")).expect("the outbox takes it");
        sent.push((id, w.sim.now()));
        w.sim.run_for(60_000).unwrap();
    }
    w.sim.run_for(horizon).unwrap();
    let states = last_states(&w);
    let mut worst = 0;
    for (id, at) in sent {
        let (_, t, s) = states.iter().find(|(m, _, _)| *m == id)?;
        if !stored(s) {
            return None;
        }
        worst = worst.max(t - at);
    }
    let d = w.sim.node::<DepotNode<MemStore>>(w.depot);
    // Two attempts of one message may both land (distinct packets, same
    // message), so the depot can hold more records than messages.
    assert!(d.depot.store().held(d.depot.slot()) as usize >= n);
    Some(worst)
}

/// Every seed given ends with all messages Stored; returns the worst time
/// from a send to its Stored, in seconds.
fn all_stored(
    seeds: impl Iterator<Item = u64>,
    hops: usize,
    loss: f64,
    n: usize,
    horizon: Millis,
) -> u64 {
    let mut worst = 0;
    for seed in seeds {
        let t = send_and_wait(seed, hops, loss, n, horizon).unwrap_or_else(|| {
            panic!("seed {seed}, {hops} hops, loss {loss}: a message is not Stored")
        });
        worst = worst.max(t);
    }
    worst.div_ceil(1000)
}

/// meshkeep-spec#218: clean links, the sender one or two repeaters out, and
/// this her first contact with the depot. Stored comes from the depot's
/// announcement once she has confirmed its epoch, or from her first check at
/// `CHECK0` (3 min); if collisions with the other member's traffic at the
/// far repeater strike her only path, her sync lists at once to restore it.
/// Worst of 201 seeds: 438 s through one repeater, 252 s through two (p99
/// 277 s and 212 s). Not a bound: 1202 other seeds reached 496 s and 459 s.
/// 10 minutes is asserted as a ceiling.
#[test]
fn a_sender_one_or_two_repeaters_out_reaches_stored_on_clean_links() {
    both_ways(|| {
        for hops in [1, 2] {
            let worst = all_stored(SEEDS, hops, 0.0, 3, 1_800_000);
            println!("{hops} hops, clean: worst {worst} s");
            assert!(worst <= 600, "{hops} hops: {worst} s");
        }
    });
}

/// meshkeep-spec#234: one packet in five lost on every link. A resend along
/// the path counts as sent once the first repeater passes it on, and beyond
/// that it is lost often enough that two in a row fail. That used to mark
/// the depot "not storing" until its next epoch and hold the message for
/// good. Now the mark is withdrawn when the depot announces again or after
/// `CHECK_MAX`, and a path that member sync restores takes a message out of
/// Held, so every message ends Stored. It can take long (meshkeep-spec#242): the outbox's checks
/// back off to an hour (worst of 201 seeds: 63530 s through one repeater,
/// 115887 s through two), so the run is 48 hours and no time is asserted.
/// Seeking a depot (meshkeep-spec#236) cannot help a sender beyond earshot
/// and does not slow her. The worst of 201 through one repeater was 33096 s
/// before it: seeking draws random numbers and adds attempt values, so each
/// run goes differently, and the worst of a long tail moves. Over 1501
/// seeds, before and after: mean 3547 and 3613 s, 99 in 100 within 27052
/// and 26666 s through one repeater; mean 17175 and 17465 s, 99 in 100
/// within 102937 and 103029 s through two.
/// Every tenth seed here; all 201 in the ignored test below.
#[test]
fn a_sender_behind_lossy_repeaters_is_never_left_held_for_good() {
    both_ways(|| {
        for hops in [1, 2] {
            all_stored(SEEDS.step_by(10), hops, 0.2, 3, 48 * 3_600_000);
        }
    });
}

/// The same over all 201 seeds: about 4 minutes.
#[test]
#[ignore = "4 minutes; every tenth seed runs unignored"]
fn a_sender_behind_lossy_repeaters_is_never_left_held_for_good_all_seeds() {
    both_ways(|| {
        for hops in [1, 2] {
            let worst = all_stored(SEEDS, hops, 0.2, 3, 48 * 3_600_000);
            println!("{hops} hops, 1 in 5 lost: worst {worst} s");
        }
    });
}

/// meshkeep-spec#231: 40 reports, one a minute, through one repeater on
/// clean links. The outbox holds 32, and a Stored copy used to hold its
/// place for 30 days, so the 33rd send was refused. Now the oldest Stored
/// copy gives way: none is refused and the depot ends with all 40.
#[test]
fn forty_reports_in_a_row_are_all_taken_and_all_stored() {
    both_ways(|| {
        for seed in SEEDS.step_by(10) {
            assert!(
                send_and_wait(seed, 1, 0.0, 40, 1_800_000).is_some(),
                "seed {seed}"
            );
        }
    });
}

/// meshkeep-spec#236: a sender in earshot of a depot it has never heard,
/// one packet in five lost on every link. When the flood is lost on its way
/// to the depot, or both announcements on their way back, she has no path to
/// check along, and used to wait for the idle announcement, up to 30
/// minutes. Now the outbox seeks the depot with zero-hop resends from
/// `CHECK0`, so every seed is Stored inside 40 minutes. Worst of 201 seeds:
/// 585 s. Not a bound: 2001 seeds reached 1283 s. Before the rule 14 of the
/// 201 were not Stored in 40 minutes.
#[test]
fn a_sender_in_earshot_that_never_heard_the_depot_is_stored_at_one_in_five_lost() {
    both_ways(|| {
        let worst = all_stored(SEEDS, 0, 0.2, 1, 40 * 60_000);
        println!("in earshot, 1 in 5 lost: worst {worst} s");
    });
}

/// Prints the table for meshkeep-spec#236: one message, 40 minutes, seeds 0
/// to 200, with the airtime each kind of node spends per run.
/// `cargo test -p meshkeep-sim --test outbox seek_evidence -- --ignored --nocapture`.
/// `MK_SEEDS=2000` runs seeds 0 to 2000, as the figures in the spec's
/// airtime.md and ADR 0038 were.
#[test]
#[ignore = "evidence table, a minute or two"]
fn seek_evidence() {
    println!("hops loss  stored   p50 s  p99 s  max s  sender air s  repeater air s  depot air s");
    for (hops, loss) in [
        (0, 0.0),
        (0, 0.1),
        (0, 0.2),
        (0, 1.0),
        (1, 0.0),
        (1, 0.2),
        (2, 0.0),
        (2, 0.2),
    ] {
        let last: u64 = std::env::var("MK_SEEDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(*SEEDS.end());
        let n = (last + 1) as f64;
        let mut secs = Vec::new();
        let (mut a, mut r, mut d) = (0u64, 0u64, 0u64);
        for seed in 0..=last {
            let mut w = world(seed, hops, loss);
            let id = say(&mut w, "report").expect("the outbox takes it");
            let at = w.sim.now();
            w.sim.run_for(40 * 60_000).unwrap();
            if let Some((_, t, s)) = last_states(&w).iter().find(|(m, _, _)| *m == id)
                && stored(s)
            {
                secs.push((t - at).div_ceil(1000));
            }
            a += w.sim.stats(w.alice).tx_airtime_ms;
            r += w
                .reps
                .iter()
                .map(|&x| w.sim.stats(x).tx_airtime_ms)
                .sum::<u64>();
            d += w.sim.stats(w.depot).tx_airtime_ms;
        }
        secs.sort_unstable();
        let pct = |p: usize| {
            let i = (secs.len() * p / 100).min(secs.len().saturating_sub(1));
            secs.get(i).map_or("-".to_string(), |s| s.to_string())
        };
        println!(
            "{hops:>4} {loss:>4.1} {:>3}/{:<3} {:>6} {:>6} {:>6} {:>13.2} {:>15.2} {:>12.2}",
            secs.len(),
            n,
            pct(50),
            pct(99),
            pct(100),
            a as f64 / 1000.0 / n,
            r as f64 / 1000.0 / n,
            d as f64 / 1000.0 / n,
        );
    }
}

// A clean idle announcement supplies an actual route and store epoch.
// Apply the specified packet loss to every link only after this warm-up.
fn with_path(seed: u64, hops: usize, loss: f64) -> World {
    let mut w = world(seed, hops, 0.);
    for _ in 0..8 {
        w.sim.run_for(31 * 60_000).unwrap();
        let member = &w.sim.node::<MemberNode>(w.alice).member;
        if member.best_path(DEPOT).is_some() && !member.epochs(DEPOT).is_empty() {
            break;
        }
    }
    let member = &w.sim.node::<MemberNode>(w.alice).member;
    assert!(
        member.best_path(DEPOT).is_some() && !member.epochs(DEPOT).is_empty(),
        "no initial path at {seed}, hops={hops}"
    );
    let mut from = w.depot;
    for &to in &w.reps {
        w.sim.link_both(from, to, LinkCfg::lossy(loss));
        from = to;
    }
    for to in [w.alice, w.bob] {
        w.sim.link_both(from, to, LinkCfg::lossy(loss));
    }
    w
}

fn airtime(w: &World) -> [u64; 3] {
    [
        w.sim.stats(w.alice).tx_airtime_ms,
        w.reps.iter().map(|&x| w.sim.stats(x).tx_airtime_ms).sum(),
        w.sim.stats(w.depot).tx_airtime_ms,
    ]
}

/// Count the whole population at each decision deadline (meshkeep-spec#374).
/// MK_SEEDS is the inclusive last seed, as in seek_evidence. The two modes
/// exercise firmware transmit reports and a host with a stock companion.
#[test]
#[ignore = "evidence table for the disconnected delivery experiments"]
fn confirmation_deadlines() {
    let last = std::env::var("MK_SEEDS").map_or(2000, |s| s.parse::<u64>().unwrap());
    println!(
        "mode,start,hops,loss,minutes,target_pct,runs,path,held,confirmed,unknown_held,unknown_without_path,alice_ms,repeater_ms,depot_ms,path_p50_s,held_p50_s,confirmed_p50_s"
    );
    both_ways(|| {
        let mode = HOST_STYLE.with(|h| if h.get() { "host" } else { "firmware" });
        for start in ["cold", "warm"] {
            for (hops, loss, minutes, target) in [
                (0, 0.0, 5, 99),
                (1, 0.0, 5, 99),
                (2, 0.0, 5, 99),
                (2, 0.1, 10, 95),
                (1, 0.2, 15, 95),
                (2, 0.2, 30, 90),
                (2, 1.0, 40, 0),
            ] {
                if start == "warm" && loss == 1.0 {
                    continue;
                }
                let (mut path, mut held, mut confirmed, mut unknown_held, mut unknown_no_path) =
                    (0, 0, 0, 0, 0);
                let (mut a, mut r, mut d) = (0u64, 0u64, 0u64);
                let mut times = [Vec::new(), Vec::new(), Vec::new()];
                for seed in 0..=last {
                    let mut w = if start == "warm" {
                        with_path(seed, hops, loss)
                    } else {
                        world(seed, hops, loss)
                    };
                    let before = airtime(&w);
                    let id = say(&mut w, "report").unwrap();
                    let at = w.sim.now();
                    let end = at + minutes * 60_000;
                    let (mut route, mut saved) = (false, false);
                    // Sample at one-second resolution. Only one user packet is needed
                    // for this report. A retry may create further physical records.
                    while w.sim.now() < end && !(route && saved) {
                        w.sim.run_for(1_000).unwrap();
                        let sec = (w.sim.now() - at) / 1_000;
                        let alice = w.sim.node::<MemberNode>(w.alice);
                        if !route && alice.member.best_path(DEPOT).is_some() {
                            route = true;
                            times[0].push(sec);
                        }
                        let depot = &w.sim.node::<DepotNode<MemStore>>(w.depot).depot;
                        if !saved && depot.store().held(depot.slot()) > 0 {
                            saved = true;
                            times[1].push(sec);
                        }
                    }
                    w.sim.run_until(end).unwrap();
                    let events = &w.sim.node::<MemberNode>(w.alice).events;
                    let seen = events.iter().find(|(_, event)| {
                    matches!(event, MemberEvent::State { message, state: OutboxState::Stored(_) } if *message == id)
                });
                    if let Some((when, _)) = seen {
                        times[2].push((when - at).div_ceil(1_000));
                    }
                    let seen = seen.is_some();
                    assert!(!seen || saved, "seed {seed}: a receipt without a record");
                    let after = airtime(&w);
                    a += after[0] - before[0];
                    r += after[1] - before[1];
                    d += after[2] - before[2];
                    if loss == 1.0 {
                        assert!(!saved && !seen);
                        assert!(
                            last_states(&w)
                                .iter()
                                .any(|(m, _, s)| *m == id && *s == OutboxState::Held)
                        );
                        let air = w.sim.stats(w.alice).tx_airtime_ms;
                        w.sim.run_for(60 * 60_000).unwrap();
                        assert_eq!(air, w.sim.stats(w.alice).tx_airtime_ms);
                    }
                    path += u64::from(route);
                    held += u64::from(saved);
                    confirmed += u64::from(seen);
                    unknown_held += u64::from(saved && !seen);
                    unknown_no_path += u64::from(!route && !seen);
                }
                let n = last + 1;
                // Unconditional median. Missing observations count as later than
                // the deadline, never silently removed from the denominator.
                let [tp, th, tc] = times.map(|mut t| {
                    t.sort_unstable();
                    t.get((n / 2) as usize)
                        .map_or("-".to_owned(), |v| v.to_string())
                });
                println!(
                    "{mode},{start},{hops},{loss},{minutes},{target},{n},{path},{held},{confirmed},{unknown_held},{unknown_no_path},{},{},{},{tp},{th},{tc}",
                    a / n,
                    r / n,
                    d / n
                );
            }
        }
    });
}

/// Two hidden senders at the far end of the same path through two repeaters.
/// The late member only has a path to the depot, never to either sender.
#[test]
#[ignore = "load and partition evidence (meshkeep-spec#376)"]
fn interrupted_load() {
    for loss in [0.0, 0.2] {
        for stagger in [0, 250, 500, 1_000, 2_000, 5_000, 10_000] {
            let mut collisions = 0;
            let (mut confirmed, mut recovered, mut pairs, mut copies) = (0, 0, 0, 0);
            let (mut outbound, mut relay, mut depot, mut catchup) = (0, 0, 0, 0);
            for seed in SEEDS {
                let mut w = world(seed, 2, loss);
                let far = w.reps[1];
                let start = w.sim.now();
                let id1 = say(&mut w, "A at CP4").unwrap();
                w.sim.run_for(stagger).unwrap();
                let id2 = w
                    .sim
                    .with_node::<MemberNode, _>(w.bob, |m, now, rng| {
                        m.send_text(now, "B at CP5", rng)
                    })
                    .unwrap();
                w.sim.run_for(30 * 60_000).unwrap();
                let senders = [(w.alice, id1), (w.bob, id2)];
                let mut known = Vec::new();
                for (n, id) in senders {
                    let events = &w.sim.node::<MemberNode>(n).events;
                    // Both deadlines are relative to the corresponding submission.
                    let deadline = start + 30 * 60_000 + if n == w.bob { stagger } else { 0 };
                    if events.iter().any(|(t, event)| {
                        *t <= deadline
                            && matches!(event,
                            MemberEvent::State { message, state: OutboxState::Stored(_) }
                            if *message == id)
                    }) {
                        known.push(id);
                    }
                    outbound += w.sim.stats(n).tx_airtime_ms;
                    w.sim.link_both(n, far, LinkCfg::lossy(1.0));
                }
                collisions += w.sim.stats(far).rx_collisions;
                confirmed += known.len();
                let d = &w.sim.node::<DepotNode<MemStore>>(w.depot).depot;
                copies += d.store().held(d.slot());
                let [_, r, d] = airtime(&w);
                relay += r;
                depot += d;

                let late = w
                    .sim
                    .add_node_with("late", member([0xc3, 3, 3, 3]), REALISTIC);
                w.sim.link_both(late, w.depot, LinkCfg::perfect());
                w.sim
                    .with_node::<MemberNode, _>(late, |m, now, rng| ((), m.start(now, rng)));
                w.sim.run_for(4 * 3_600_000).unwrap();
                let mut shown = Vec::new();
                for (_, ev) in &w.sim.node::<MemberNode>(late).events {
                    if let MemberEvent::Message { id, .. } = ev {
                        assert!([id1, id2].contains(id));
                        assert!(!shown.contains(id), "duplicate at seed {seed}");
                        shown.push(*id);
                    }
                }
                assert!(
                    known.iter().all(|id| shown.contains(id)),
                    "missing confirmed report at seed {seed}, loss {loss}, offset {stagger}"
                );
                recovered += shown.len();
                pairs += usize::from(shown.len() == 2);
                catchup += w.sim.stats(late).tx_airtime_ms;
            }
            println!(
                "loss={loss} offset_ms={stagger} confirmed={confirmed}/402 recovered={recovered}/402 both={pairs}/201 packets={copies} collisions={collisions} mean_ms senders={} repeaters={} depot={} late={}",
                outbound / 201,
                relay / 201,
                depot / 201,
                catchup / 201
            );
        }
    }
}

/// Keep both senders connected for four hours with no late receiver to
/// distinguish a missed deadline from permanent failure.
#[test]
#[ignore = "long tail after a simultaneous start"]
fn simultaneous_recovery() {
    use meshkeep_sim::TraceEvent;
    for loss in [0., 0.2] {
        let mut both = [0; 4];
        let mut collisions = 0;
        let mut times = Vec::new();
        for seed in SEEDS {
            let mut w = world(seed, 2, loss);
            let start = w.sim.now();
            let id1 = say(&mut w, "A at CP4").unwrap();
            let id2 = w
                .sim
                .with_node::<MemberNode, _>(w.bob, |m, now, rng| m.send_text(now, "B at CP5", rng))
                .unwrap();
            w.sim.run_for(10_000).unwrap();
            for sender in [w.alice, w.bob] {
                let first = w
                    .sim
                    .trace()
                    .iter()
                    .find_map(|e| match e {
                        TraceEvent::Tx { node, id, .. } if *node == sender => Some(*id),
                        _ => None,
                    })
                    .unwrap();
                if w.sim.trace().iter().any(|e|matches!(e,TraceEvent::RxFail{node,id,..} if *node==w.reps[1] && *id==first)) {
                    collisions+=1;
                }
            }
            w.sim.run_until(start + 4 * 3_600_000).unwrap();
            let latest=[(w.alice,id1),(w.bob,id2)].map(|(node,id)| {
                w.sim.node::<MemberNode>(node).events.iter().find_map(|(t,event)| {
                    matches!(event,MemberEvent::State{message,state:OutboxState::Stored(_)} if *message==id).then_some(*t-start)
                })
            });
            if let [Some(a), Some(b)] = latest {
                let t = a.max(b);
                times.push(t);
                for (count, minutes) in both.iter_mut().zip([30, 40, 60, 240]) {
                    *count += usize::from(t <= minutes * 60_000);
                }
            }
        }
        times.sort_unstable();
        println!(
            "loss={loss} first_tx_collisions={collisions}/402 both_by_30_40_60_240={both:?} median_pair_ms={:?} last_observed_pair_ms={:?}",
            times.get(100),
            times.last()
        );
    }
}

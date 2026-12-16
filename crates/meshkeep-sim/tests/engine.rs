//! Engine behaviour: airtime, collisions, half duplex, carrier sense, the
//! transmit queue and the airtime budget. All on simulated time.

use meshkeep_core::{Path, RawPacket, Route};
use meshkeep_sim::{Endpoint, LinkCfg, NodeOpts, RadioParams, Sim, SimConfig, TraceEvent, Tx};

const SEED: u64 = 0x4d45_5348_4b45_4550;

fn flood(payload: Vec<u8>) -> Vec<u8> {
    RawPacket {
        route: Route::Flood,
        payload_type: 0x06,
        path: Path::empty(2),
        payload: heapless::Vec::from_slice(&payload).unwrap(),
    }
    .encode()
    .unwrap()
    .to_vec()
}

fn payload(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag.wrapping_add(i as u8)).collect()
}

fn send(sim: &mut Sim, node: usize, raw: Vec<u8>, priority: u8) {
    sim.with_node::<Endpoint, _>(node, |_, _, _| ((), vec![Tx::new(raw, priority)]));
}

fn tx_starts(sim: &Sim) -> Vec<(u64, usize, u8)> {
    sim.trace()
        .iter()
        .filter_map(|e| match e {
            TraceEvent::Tx {
                at, node, priority, ..
            } => Some((*at, *node, *priority)),
            _ => None,
        })
        .collect()
}

#[test]
fn packet_arrives_after_its_airtime() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    let raw = flood(payload(1, 30));
    let air = RadioParams::UK_NARROW.airtime_ms(raw.len());
    send(&mut sim, a, raw.clone(), 0);
    sim.run_until(10_000).unwrap();
    let heard = &sim.node::<Endpoint>(b).heard;
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].at, air);
    assert_eq!(heard[0].raw, raw);
    // The link is one way: a hears nothing.
    assert!(sim.node::<Endpoint>(a).heard.is_empty());
}

#[test]
fn overlapping_receptions_are_both_lost() {
    // a and c cannot hear each other; both are heard by b.
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    let c = sim.add_node("c", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    sim.link(c, b, LinkCfg::perfect());
    send(&mut sim, a, flood(payload(1, 40)), 0);
    send(&mut sim, c, flood(payload(2, 40)), 0);
    sim.run_until(10_000).unwrap();
    assert!(sim.node::<Endpoint>(b).heard.is_empty());
    assert_eq!(sim.stats(b).rx_collisions, 2);
}

#[test]
fn receptions_that_only_touch_both_arrive() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    let c = sim.add_node("c", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    sim.link(c, b, LinkCfg::perfect());
    let first = flood(payload(1, 40));
    let air = RadioParams::UK_NARROW.airtime_ms(first.len());
    send(&mut sim, a, first, 0);
    sim.run_until(air).unwrap();
    // c starts exactly as a ends; c cannot hear a, so carrier sense is quiet.
    send(&mut sim, c, flood(payload(2, 40)), 0);
    sim.run_until(10_000).unwrap();
    assert_eq!(sim.node::<Endpoint>(b).heard.len(), 2);
    assert_eq!(sim.stats(b).rx_collisions, 0);
}

#[test]
fn a_node_cannot_hear_while_it_transmits() {
    // a and b hear each other but start together: carrier sense sees nothing
    // yet, so both go, and neither hears the other.
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    sim.link_both(a, b, LinkCfg::perfect());
    send(&mut sim, a, flood(payload(1, 40)), 0);
    send(&mut sim, b, flood(payload(2, 40)), 0);
    sim.run_until(10_000).unwrap();
    assert!(sim.node::<Endpoint>(a).heard.is_empty());
    assert!(sim.node::<Endpoint>(b).heard.is_empty());
    assert_eq!(sim.stats(a).rx_collisions, 1);
    assert_eq!(sim.stats(b).rx_collisions, 1);
}

#[test]
fn carrier_sense_defers_a_transmit_to_a_busy_channel() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    sim.link_both(a, b, LinkCfg::perfect());
    let long = flood(payload(1, 150));
    let air = RadioParams::UK_NARROW.airtime_ms(long.len());
    send(&mut sim, a, long, 0);
    sim.run_until(100).unwrap();
    send(&mut sim, b, flood(payload(2, 30)), 0);
    sim.run_until(20_000).unwrap();
    let starts = tx_starts(&sim);
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0], (0, a, 0));
    assert_eq!(starts[1].1, b);
    assert!(starts[1].0 >= air, "b started at {}", starts[1].0);
    // The retry backoff is 120, 240 or 360 ms steps, so b goes soon after.
    assert!(starts[1].0 < air + 400);
    assert_eq!(sim.node::<Endpoint>(a).heard.len(), 1);
    assert_eq!(sim.node::<Endpoint>(b).heard.len(), 1);
    assert_eq!(sim.stats(a).rx_collisions + sim.stats(b).rx_collisions, 0);
}

#[test]
fn lower_priority_number_goes_first_and_ties_keep_queue_order() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    sim.with_node::<Endpoint, _>(a, |_, _, _| {
        (
            (),
            vec![
                Tx::new(flood(payload(1, 20)), 3),
                Tx::new(flood(payload(2, 20)), 1),
                Tx::new(flood(payload(3, 20)), 1),
                Tx::new(flood(payload(4, 20)), 0),
            ],
        )
    });
    sim.run_until(60_000).unwrap();
    let order: Vec<u8> = sim
        .node::<Endpoint>(b)
        .heard
        .iter()
        .map(|h| RawPacket::decode(&h.raw).unwrap().payload[0])
        .collect();
    assert_eq!(order, vec![4, 2, 3, 1]);
}

#[test]
fn a_delayed_packet_waits_and_does_not_block_a_due_one() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    sim.with_node::<Endpoint, _>(a, |_, _, _| {
        (
            (),
            vec![
                Tx::new(flood(payload(1, 20)), 0).delayed(5_000),
                Tx::new(flood(payload(2, 20)), 9),
            ],
        )
    });
    sim.run_until(60_000).unwrap();
    let starts = tx_starts(&sim);
    assert_eq!(starts[0], (0, a, 9));
    assert_eq!(starts[1], (5_000, a, 0));
}

#[test]
fn a_full_pool_drops_new_packets() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node_with(
        "a",
        Endpoint::new(),
        NodeOpts {
            pool: 3,
            ..NodeOpts::default()
        },
    );
    let b = sim.add_node("b", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    sim.with_node::<Endpoint, _>(a, |_, _, _| {
        (
            (),
            (0..5).map(|i| Tx::new(flood(payload(i, 20)), 0)).collect(),
        )
    });
    sim.run_until(60_000).unwrap();
    assert_eq!(sim.stats(a).pool_drops, 2);
    assert_eq!(sim.node::<Endpoint>(b).heard.len(), 3);
}

#[test]
fn link_loss_is_seeded_and_total_loss_hears_nothing() {
    let run = |loss: f64| {
        let mut sim = Sim::new(SimConfig::new(SEED));
        let a = sim.add_node("a", Endpoint::new());
        let b = sim.add_node("b", Endpoint::new());
        sim.link(a, b, LinkCfg::lossy(loss));
        for i in 0..200u32 {
            send(&mut sim, a, flood(payload(i as u8, 20)), 0);
            sim.run_for(2_000).unwrap();
        }
        (sim.node::<Endpoint>(b).heard.len(), sim.trace_text())
    };
    assert_eq!(run(1.0).0, 0);
    assert_eq!(run(0.0).0, 200);
    let (n, text) = run(0.5);
    assert!((60..=140).contains(&n), "{n}");
    assert_eq!(run(0.5), (n, text));
}

#[test]
fn asymmetric_links_work_each_way_independently() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node("a", Endpoint::new());
    let b = sim.add_node("b", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    sim.link(b, a, LinkCfg::lossy(1.0));
    send(&mut sim, a, flood(payload(1, 20)), 0);
    sim.run_until(5_000).unwrap();
    send(&mut sim, b, flood(payload(2, 20)), 0);
    sim.run_until(20_000).unwrap();
    assert_eq!(sim.node::<Endpoint>(b).heard.len(), 1);
    assert!(sim.node::<Endpoint>(a).heard.is_empty());
}

#[test]
fn airtime_budget_caps_a_factor_nine_node_at_ten_percent() {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let a = sim.add_node_with(
        "a",
        Endpoint::new(),
        NodeOpts {
            airtime_factor: 9.0,
            pool: 1000,
            ..NodeOpts::default()
        },
    );
    let b = sim.add_node("b", Endpoint::new());
    sim.link(a, b, LinkCfg::perfect());
    // Capacity is 6 minutes, full at the start.
    assert_eq!(sim.budget_ms(a), 360_000);
    let big = flood(payload(7, 170));
    let air = RadioParams::UK_NARROW.airtime_ms(big.len());
    sim.with_node::<Endpoint, _>(a, |_, _, _| {
        ((), (0..400).map(|_| Tx::new(big.clone(), 0)).collect())
    });
    sim.run_until(3_600_000).unwrap();
    // An hour allows the full bucket plus one hour of refill at 10% (720 s)
    // at most. The bucket cannot go negative and a send needs half a maximum
    // packet of budget, so a saturated node falls somewhat short.
    let used = sim.stats(a).tx_airtime_ms;
    assert!(used <= 720_000 + air, "used {used}");
    assert!(used >= 600_000, "used {used}");
}

#[test]
fn same_seed_same_trace_and_a_different_seed_differs() {
    let run = |seed: u64| {
        let mut sim = Sim::new(SimConfig::new(seed));
        let n: Vec<_> = (0..5)
            .map(|i| sim.add_node(&format!("n{i}"), Endpoint::new()))
            .collect();
        for i in 0..5 {
            for j in 0..5 {
                if i != j {
                    sim.link(n[i], n[j], LinkCfg::lossy(0.3));
                }
            }
        }
        for k in 0..30u8 {
            send(&mut sim, n[usize::from(k) % 5], flood(payload(k, 25)), 0);
            sim.run_for(700).unwrap();
        }
        sim.run_until(120_000).unwrap();
        sim.trace_text()
    };
    let a = run(SEED);
    assert!(a.contains(" loss "));
    assert_eq!(a, run(SEED));
    assert_ne!(a, run(SEED + 1));
}

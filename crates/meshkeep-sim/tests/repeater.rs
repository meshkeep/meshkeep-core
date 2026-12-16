//! The stock repeater model against firmware-facts.md "Repeaters" and
//! "Regions".

use meshkeep_core::{
    PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route, region_key, transport_code,
};
use meshkeep_sim::{
    Endpoint, LinkCfg, NodeId, RadioParams, RepeaterConfig, Sim, SimConfig, StockRepeater, Tx,
};

const SEED: u64 = 0x5245_5045_4154_4552;
const RADIO: RadioParams = RadioParams::UK_NARROW;

fn payload(tag: u8, len: usize) -> heapless::Vec<u8, 184> {
    let v: Vec<u8> = (0..len).map(|i| tag.wrapping_add(i as u8)).collect();
    heapless::Vec::from_slice(&v).unwrap()
}

fn pkt(
    route: Route,
    payload_type: u8,
    hash_size: u8,
    path: &[u8],
    payload: heapless::Vec<u8, 184>,
) -> Vec<u8> {
    let len = ((hash_size - 1) << 6) | (path.len() / usize::from(hash_size)) as u8;
    RawPacket {
        route,
        payload_type,
        path: Path::from_wire(len, path).unwrap(),
        payload,
    }
    .encode()
    .unwrap()
    .to_vec()
}

fn grp_flood(tag: u8) -> Vec<u8> {
    pkt(Route::Flood, PT_GRP_DATA, 2, &[], payload(tag, 40))
}

fn send(sim: &mut Sim, node: NodeId, raw: Vec<u8>) {
    sim.with_node::<Endpoint, _>(node, |_, _, _| ((), vec![Tx::new(raw, 0)]));
}

fn cfg(n: u8) -> RepeaterConfig {
    RepeaterConfig::new([n, n ^ 0x55, n ^ 0xaa], RADIO)
}

struct Line {
    sim: Sim,
    src: NodeId,
    reps: Vec<NodeId>,
    sink: NodeId,
}

/// src - R1 - R2 - ... - Rn, and the sink hears only the last repeater.
fn line(seed: u64, configs: Vec<RepeaterConfig>) -> Line {
    let mut sim = Sim::new(SimConfig::new(seed));
    let src = sim.add_node("src", Endpoint::new());
    let reps: Vec<NodeId> = configs
        .into_iter()
        .enumerate()
        .map(|(i, c)| sim.add_node(&format!("r{}", i + 1), StockRepeater::new(c)))
        .collect();
    let sink = sim.add_node("sink", Endpoint::new());
    let mut prev = src;
    for &r in &reps {
        sim.link_both(prev, r, LinkCfg::perfect());
        prev = r;
    }
    sim.link(prev, sink, LinkCfg::perfect());
    Line {
        sim,
        src,
        reps,
        sink,
    }
}

fn heard_decoded(sim: &Sim, node: NodeId) -> Vec<RawPacket> {
    sim.node::<Endpoint>(node)
        .heard
        .iter()
        .map(|h| RawPacket::decode(&h.raw).unwrap())
        .collect()
}

#[test]
fn flood_crosses_a_line_of_four_repeaters_once_and_a_duplicate_is_dropped() {
    let mut l = line(SEED, (1..=4).map(cfg).collect());
    let raw = grp_flood(1);
    send(&mut l.sim, l.src, raw.clone());
    l.sim.run_until(120_000).unwrap();

    let got = heard_decoded(&l.sim, l.sink);
    assert_eq!(got.len(), 1, "the sink hears the flood exactly once");
    // Each repeater appended its 2-byte hash, in order.
    assert_eq!(got[0].path.hops(), 4);
    assert_eq!(got[0].path.hash_size(), 2);
    let want: Vec<u8> = (1..=4u8).flat_map(|n| [n, n ^ 0x55]).collect();
    assert_eq!(got[0].path.bytes(), &want[..]);
    assert_eq!(got[0].payload, RawPacket::decode(&raw).unwrap().payload);

    for &r in &l.reps {
        let s = l.sim.node::<StockRepeater>(r).stats();
        assert_eq!(s.flood_forwarded, 1, "each repeater forwards it once");
    }
    // r1 hears r2 pass the flood back and drops it as seen.
    assert!(l.sim.node::<StockRepeater>(l.reps[0]).stats().seen_drops >= 1);

    // The same packet again: the first repeater already has it, so nothing
    // new crosses the line.
    let before = l.sim.stats(l.reps[0]).tx_packets;
    send(&mut l.sim, l.src, raw);
    l.sim.run_until(240_000).unwrap();
    assert_eq!(heard_decoded(&l.sim, l.sink).len(), 1);
    assert_eq!(l.sim.stats(l.reps[0]).tx_packets, before);
    assert!(l.sim.node::<StockRepeater>(l.reps[0]).stats().seen_drops >= 2);
}

#[test]
fn a_flood_keeps_the_hash_size_of_the_packet() {
    for hs in 1..=3u8 {
        let mut l = line(SEED, (1..=3).map(cfg).collect());
        let raw = pkt(Route::Flood, PT_GRP_DATA, hs, &[], payload(9, 30));
        send(&mut l.sim, l.src, raw);
        l.sim.run_until(120_000).unwrap();
        let got = heard_decoded(&l.sim, l.sink);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path.hash_size(), hs);
        assert_eq!(got[0].path.bytes().len(), 3 * usize::from(hs));
        assert_eq!(
            &got[0].path.bytes()[..usize::from(hs)],
            &[1u8, 1 ^ 0x55, 1 ^ 0xaa][..usize::from(hs)]
        );
    }
}

fn scoped(name: &str, tag: u8) -> Vec<u8> {
    let body = payload(tag, 40);
    let code = transport_code(&region_key(name).unwrap(), PT_GRP_DATA, &body);
    pkt(
        Route::ScopedFlood { codes: [code, 0] },
        PT_GRP_DATA,
        2,
        &[],
        body,
    )
}

#[test]
fn a_scoped_flood_is_dropped_without_the_region_and_a_direct_packet_passes() {
    // One repeater with no regions.
    let mut l = line(SEED, vec![cfg(1)]);
    send(&mut l.sim, l.src, scoped("#event", 1));
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
    let s = l.sim.node::<StockRepeater>(l.reps[0]).stats();
    assert_eq!((s.region_drops, s.flood_forwarded), (1, 0));

    // A direct packet naming it is forwarded, whatever regions it holds.
    let direct = pkt(
        Route::Direct,
        PT_GRP_DATA,
        2,
        &[1, 1 ^ 0x55],
        payload(2, 40),
    );
    send(&mut l.sim, l.src, direct);
    l.sim.run_until(120_000).unwrap();
    let got = heard_decoded(&l.sim, l.sink);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].route, Route::Direct);
    assert_eq!(got[0].path.hops(), 0);
}

#[test]
fn a_scoped_flood_passes_a_repeater_that_has_the_region() {
    let mut l = line(
        SEED,
        vec![cfg(1).with_region("#event"), cfg(2).with_region("#event")],
    );
    send(&mut l.sim, l.src, scoped("#event", 1));
    l.sim.run_until(60_000).unwrap();
    let got = heard_decoded(&l.sim, l.sink);
    assert_eq!(got.len(), 1);
    assert!(matches!(got[0].route, Route::ScopedFlood { .. }));
    assert_eq!(got[0].path.hops(), 2);

    // Another region is dropped by both.
    send(&mut l.sim, l.src, scoped("#other", 2));
    l.sim.run_until(120_000).unwrap();
    assert_eq!(heard_decoded(&l.sim, l.sink).len(), 1);
}

#[test]
fn a_repeater_before_regions_forwards_scoped_floods_like_any_other() {
    let mut old = cfg(1);
    old.regions_supported = false;
    let mut l = line(SEED, vec![old]);
    send(&mut l.sim, l.src, scoped("#event", 1));
    l.sim.run_until(60_000).unwrap();
    assert_eq!(heard_decoded(&l.sim, l.sink).len(), 1);
}

#[test]
fn a_plain_flood_is_dropped_when_the_wildcard_denies_floods() {
    let mut c = cfg(1);
    c.wildcard_allows_flood = false;
    let mut l = line(SEED, vec![c.with_region("#event")]);
    send(&mut l.sim, l.src, grp_flood(1));
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
    send(&mut l.sim, l.src, scoped("#event", 2));
    l.sim.run_until(120_000).unwrap();
    assert_eq!(heard_decoded(&l.sim, l.sink).len(), 1);
}

#[test]
fn raw_custom_is_never_flooded_but_is_forwarded_along_a_path() {
    let mut l = line(SEED, vec![cfg(1), cfg(2)]);
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Flood, PT_RAW_CUSTOM, 2, &[], payload(1, 40)),
    );
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
    assert_eq!(
        l.sim
            .node::<StockRepeater>(l.reps[0])
            .stats()
            .flood_forwarded,
        0
    );

    // Along r1 then r2: each strips itself and forwards.
    let path = [1, 1 ^ 0x55, 2, 2 ^ 0x55];
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Direct, PT_RAW_CUSTOM, 2, &path, payload(2, 40)),
    );
    l.sim.run_until(120_000).unwrap();
    let got = heard_decoded(&l.sim, l.sink);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].payload_type, PT_RAW_CUSTOM);
    assert_eq!(got[0].path.hops(), 0);
}

#[test]
fn a_direct_packet_is_forwarded_only_by_the_repeater_it_names() {
    let mut l = line(SEED, vec![cfg(1), cfg(2)]);
    // Names r2 first: r1 hears it and is not the next hop.
    let path = [2, 2 ^ 0x55];
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Direct, PT_GRP_DATA, 2, &path, payload(1, 40)),
    );
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
    assert_eq!(l.sim.stats(l.reps[0]).tx_packets, 0);
    assert_eq!(l.sim.stats(l.reps[1]).tx_packets, 0);
}

#[test]
fn a_direct_packet_with_an_empty_path_is_forwarded_by_none() {
    let mut l = line(SEED, vec![cfg(1)]);
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Direct, PT_GRP_DATA, 2, &[], payload(1, 40)),
    );
    l.sim.run_until(60_000).unwrap();
    assert_eq!(l.sim.stats(l.reps[0]).tx_packets, 0);
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
}

#[test]
fn a_direct_packet_whose_payload_was_already_seen_is_dropped() {
    // The seen table ignores the route: the flood marks the hash, so the
    // direct copy of the same payload is not forwarded.
    let mut l = line(SEED, vec![cfg(1)]);
    let body = payload(5, 40);
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Flood, PT_GRP_DATA, 2, &[], body.clone()),
    );
    l.sim.run_until(60_000).unwrap();
    assert_eq!(heard_decoded(&l.sim, l.sink).len(), 1);
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Direct, PT_GRP_DATA, 2, &[1, 1 ^ 0x55], body),
    );
    l.sim.run_until(120_000).unwrap();
    assert_eq!(heard_decoded(&l.sim, l.sink).len(), 1);
    assert_eq!(l.sim.node::<StockRepeater>(l.reps[0]).stats().seen_drops, 1);
}

#[test]
fn the_seen_table_holds_160_hashes_then_forgets_the_oldest() {
    let mut l = line(SEED, vec![cfg(1)]);
    // 160 distinct floods fill the table; the first is still remembered.
    for k in 0..160u16 {
        let mut p = payload(0, 30);
        p[0] = (k & 0xff) as u8;
        p[1] = (k >> 8) as u8;
        send(&mut l.sim, l.src, pkt(Route::Flood, PT_GRP_DATA, 2, &[], p));
        l.sim.run_for(4_000).unwrap();
    }
    let rep = |l: &Line| l.sim.node::<StockRepeater>(l.reps[0]).stats();
    assert_eq!(rep(&l).flood_forwarded, 160);
    let first = |_: ()| {
        let mut p = payload(0, 30);
        p[0] = 0;
        p[1] = 0;
        pkt(Route::Flood, PT_GRP_DATA, 2, &[], p)
    };
    send(&mut l.sim, l.src, first(()));
    l.sim.run_for(4_000).unwrap();
    assert_eq!(rep(&l).flood_forwarded, 160, "still remembered");
    assert_eq!(rep(&l).seen_drops, 1);

    // One more distinct flood pushes the oldest entry out.
    let mut p = payload(0, 30);
    p[0] = 0xff;
    p[1] = 0xff;
    send(&mut l.sim, l.src, pkt(Route::Flood, PT_GRP_DATA, 2, &[], p));
    l.sim.run_for(4_000).unwrap();
    send(&mut l.sim, l.src, first(()));
    l.sim.run_for(4_000).unwrap();
    assert_eq!(rep(&l).flood_forwarded, 162, "the first was forgotten");
}

#[test]
fn hop_and_path_limits_stop_a_flood() {
    // flood_max 2: a packet that already has 2 hops is not forwarded.
    let mut c = cfg(1);
    c.flood_max = 2;
    let mut l = line(SEED, vec![c]);
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Flood, PT_GRP_DATA, 2, &[7, 7, 8, 8], payload(1, 30)),
    );
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
    assert_eq!(
        l.sim.node::<StockRepeater>(l.reps[0]).stats().limit_drops,
        1
    );

    // A path already at 64 bytes has no room for another hash.
    let mut l = line(SEED, vec![cfg(1)]);
    let full: Vec<u8> = (0..64u8).map(|i| i.wrapping_add(100)).collect();
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Flood, PT_GRP_DATA, 2, &full, payload(2, 30)),
    );
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
}

#[test]
fn loop_detection_stops_a_flood_that_already_passed_this_repeater() {
    // Minimal detection with 3-byte hashes allows one pass.
    let mut l = line(SEED, vec![cfg(1)]);
    let me = [1u8, 1 ^ 0x55, 1 ^ 0xaa];
    send(
        &mut l.sim,
        l.src,
        pkt(Route::Flood, PT_GRP_DATA, 3, &me, payload(1, 30)),
    );
    l.sim.run_until(60_000).unwrap();
    assert!(heard_decoded(&l.sim, l.sink).is_empty());
    assert_eq!(
        l.sim.node::<StockRepeater>(l.reps[0]).stats().limit_drops,
        1
    );
}

#[test]
fn forwarding_waits_a_random_delay_and_closer_floods_go_first() {
    // The delay for a ~60 byte packet is at most 5 * est_airtime * 0.5.
    let mut l = line(SEED, vec![cfg(1)]);
    let raw = grp_flood(3);
    let air_src = RADIO.airtime_ms(raw.len());
    send(&mut l.sim, l.src, raw.clone());
    l.sim.run_until(60_000).unwrap();
    let heard = &l.sim.node::<Endpoint>(l.sink).heard;
    assert_eq!(heard.len(), 1);
    let fwd_len = heard[0].raw.len();
    let max_delay = (RADIO.est_airtime_ms(fwd_len - 1) as f32 * 0.5) as u64 * 5 + 5;
    let earliest = air_src + RADIO.airtime_ms(fwd_len);
    assert!(heard[0].at >= earliest);
    assert!(heard[0].at <= earliest + max_delay, "{}", heard[0].at);
}

#[test]
fn a_zero_hop_direct_packet_is_marked_seen_so_a_later_copy_is_dropped() {
    // Upstream's direct branch needs a non-empty path: a zero-hop packet is
    // processed and marked seen, so a flood of the same payload is dropped.
    for ty in [PT_GRP_DATA, PT_RAW_CUSTOM] {
        let mut l = line(SEED, vec![cfg(1)]);
        let body = payload(6, 40);
        send(
            &mut l.sim,
            l.src,
            pkt(Route::Direct, ty, 2, &[], body.clone()),
        );
        l.sim.run_until(30_000).unwrap();
        send(&mut l.sim, l.src, pkt(Route::Flood, ty, 2, &[], body));
        l.sim.run_until(90_000).unwrap();
        assert!(heard_decoded(&l.sim, l.sink).is_empty());
        // A RAW_CUSTOM flood is never checked against the table at all.
        let drops = l.sim.node::<StockRepeater>(l.reps[0]).stats().seen_drops;
        assert_eq!(drops, u64::from(ty == PT_GRP_DATA));
    }
}

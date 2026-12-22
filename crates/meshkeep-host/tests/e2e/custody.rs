//! Host process restarts on simulated links. No real device power cycles.
use super::*;

const REPORT: &str = "walker 19 through CP4";

fn isolated(seed: u64) -> Field {
    let mut f = Field::with(seed, REALISTIC, Topology::Isolated);
    f.power_off(1);
    f.power_off(2);
    f
}

fn restart(f: &mut Field) {
    f.sim.with_node::<DepotNode, _>(f.depot, |d, now, _| {
        d.kill();
        ((), d.start(now))
    });
}

fn count(f: &Field, text: &str) -> usize {
    let lines = f.client(1).host.as_ref().unwrap().history_lines();
    let live = lines.iter().filter(|l| l.contains(text)).count();
    let disk = history(&StateDir::new(&f.dirs[1])).unwrap();
    assert_eq!(live, disk.iter().filter(|l| l.contains(text)).count());
    live
}

fn wait_stored(f: &mut Field, n: usize) {
    let end = f.sim.now() + CATCH_UP_MS;
    while f.outbox(0, n) != Some(OutboxState::Stored(1)) {
        assert!(f.sim.now() < end, "unconfirmed {:?}", f.outbox(0, n));
        f.run_for(1_000);
    }
}

#[test]
fn restart_around_local_custody() {
    for seed in SEEDS {
        for before_arrival in [true, false] {
            let mut f = isolated(seed);
            let start = f.sim.now();
            // No return traffic. In the first case the report itself is lost too.
            f.sim.link(f.depot, f.clients[0], LinkCfg::lossy(1.0));
            if before_arrival {
                f.sim.link(f.clients[0], f.depot, LinkCfg::lossy(1.0));
            }
            f.say(0, REPORT);
            f.run_for(60_000);
            let held = u64::from(!before_arrival);
            assert_eq!(f.depot().held(), held);
            assert!(matches!(f.outbox(0, 0), Some(s) if !matches!(s, OutboxState::Stored(_))));
            restart(&mut f);
            assert_eq!(f.depot().held(), held);
            f.sim.link_both(f.clients[0], f.depot, LinkCfg::perfect());
            wait_stored(&mut f, 0);
            let confirmed = f.sim.now() - start;
            let id = f.client(0).sent[0];
            // A fresh seek can produce a different packet for the same MessageId.
            // Count records separately from messages in the late member's history.
            let packets = f.depot().held();
            assert!(packets >= 1);
            f.power_off(0);
            restart(&mut f);
            assert_eq!(f.depot().held(), packets);
            f.start_client(1);
            f.run_until_heard(1, REPORT, CATCH_UP_MS);
            f.run_for(60_000);
            assert_eq!(count(&f, REPORT), 1);
            println!(
                "seed={seed:x} id={id:?} held_at_60s={held} confirmed_ms={confirmed} packets={packets} history=1"
            );
        }
    }
}

// The test link carries the canonical record, without a MeshCore path or sender keys.
// These tiny fixtures have no prefix collisions and fit on a single listing page.
fn records(f: &mut Field) -> Vec<Vec<u8>> {
    f.sim.with_node::<DepotNode, _>(f.depot, |d, _, _| {
        let depot = d.host.as_mut().unwrap().depot_mut();
        let slot = depot.slot();
        let store = depot.store_mut();
        let (entries, more) = store.list_since(slot, 0, 16).unwrap();
        assert!(!more);
        let mut records = Vec::new();
        for (_, prefix) in entries {
            let mut buf = [0; 184];
            let n = store
                .get_by_prefix(slot, &prefix, &mut buf)
                .unwrap()
                .unwrap();
            assert!(!records.contains(&buf[..n].to_vec()), "ambiguous fixture");
            records.push(buf[..n].to_vec());
        }
        (records, vec![])
    })
}

// Present bytes to the host's normal admission path via its simulated radio log.
// Never bypass admission by copying files or directly inserting into the store.
fn offer(f: &mut Field, payload: &[u8]) -> bool {
    let raw = RawPacket {
        route: Route::Direct,
        payload_type: PT_GRP_DATA,
        path: MeshPath::empty(2),
        payload: heapless::Vec::from_slice(payload).unwrap(),
    }
    .encode()
    .unwrap();
    f.sim.with_node::<DepotNode, _>(f.depot, |d, now, _| {
        d.set_now(now);
        assert!(d.comp.push_rx(24, -70, &raw));
        d.clock.as_ref().unwrap().disarm();
        ((), d.run_loop())
    });
    records(f).iter().any(|p| p == payload)
}

fn send_then_disconnect(a: &mut Field, n: usize) -> Vec<Vec<u8>> {
    a.say(0, REPORT);
    wait_stored(a, n);
    a.power_off(0);
    restart(a);
    let stored = records(a);
    assert!(!stored.is_empty());
    stored
}

fn far_site() -> Field {
    let mut b = Field::site(SEEDS[0], REALISTIC, Topology::Isolated, 1);
    for i in 0..3 {
        b.power_off(i);
    }
    b
}

fn recover_first(first: &[Vec<u8>]) -> Field {
    let mut b = far_site();
    assert_eq!(first.len(), 1);

    // A damaged payload fails admission even though it arrived on the test link.
    let mut invalid = first[0].clone();
    *invalid.last_mut().unwrap() ^= 1;
    assert!(!offer(&mut b, &invalid));
    assert!(records(&mut b).is_empty());

    // B writes the report. Lose the response and restart B before A retries.
    assert!(offer(&mut b, &first[0]));
    restart(&mut b);
    assert_eq!(records(&mut b), first);
    assert!(offer(&mut b, &first[0]));
    assert_eq!(records(&mut b), first);

    // The late receiver can only hear B.
    b.start_client(1);
    b.run_until_heard(1, REPORT, CATCH_UP_MS);
    assert_eq!(count(&b, REPORT), 1);
    b
}

#[test]
fn separated_depots_lose_a_receipt_then_rejoin() {
    let mut a = isolated(SEEDS[0]);
    let first = send_then_disconnect(&mut a, 0);
    let mut b = recover_first(&first);
    assert_ne!(a.invite.depots, b.invite.depots);

    // Control run with A still off. Let the late station and B run for
    // the same interval in the experiment while A accepts another report.
    let mut control = recover_first(&first);
    control.run_for(300_000);
    a.start_client(0);
    let all = send_then_disconnect(&mut a, 1);
    assert_ne!(a.client(0).sent[0], a.client(0).sent[1]);
    assert!(all.len() > first.len());
    b.run_for(300_000);
    assert_eq!(control.sim.trace_text(), b.sim.trace_text());
    assert_eq!(count(&control, REPORT), 1);
    assert_eq!(count(&b, REPORT), 1);
    assert_eq!(records(&mut b), first);

    // Exchange only the difference while the receiver is off, then pull the
    // link again. A fresh send of the same text must survive deduplication.
    b.power_off(1);
    for record in all.iter().filter(|r| !first.contains(r)) {
        assert!(offer(&mut b, record));
    }
    restart(&mut b);
    assert_eq!(records(&mut b), all);
    b.start_client(1);
    let end = b.sim.now() + CATCH_UP_MS;
    while count(&b, REPORT) < 2 && b.sim.now() < end {
        b.run_for(30_000);
    }
    b.run_for(60_000);
    assert_eq!(count(&b, REPORT), 2);
    println!(
        "A records={} B records={} history=2, sender airtime={}ms, B airtime={}ms",
        all.len(),
        b.depot().held(),
        a.sim.stats(a.clients[0]).tx_airtime_ms,
        b.sim.stats(b.depot).tx_airtime_ms
    );
}

/// Driver for the optional DAPPS integration fixture in spikes/disconnected.
/// One line per transfer on stdin/stdout. Only test data crosses this boundary.
#[test]
#[ignore = "driven by the external DAPPS integration fixture"]
fn packet_link() {
    fn receive() -> Vec<u8> {
        let mut line = String::new();
        assert!(std::io::stdin().read_line(&mut line).unwrap() > 0);
        let line = line.trim();
        assert!(line.is_ascii() && line.len().is_multiple_of(2));
        (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect()
    }
    let mut a = isolated(SEEDS[0]);
    let mut b = far_site();
    let first = send_then_disconnect(&mut a, 0);
    assert_eq!(first.len(), 1);
    println!("\nMK send {}", hex(&first[0]));
    let payload = receive();
    assert_eq!(payload, first[0]);
    assert!(offer(&mut b, &payload));
    restart(&mut b);
    assert_eq!(records(&mut b), first);
    println!("MK reopened");
    let retry = receive();
    assert_eq!(retry, payload);
    assert!(offer(&mut b, &retry));
    assert_eq!(records(&mut b), first);
    let receipt = meshkeep_core::content_hash(&retry);
    println!("MK committed {}", hex(&receipt.0));
    assert_eq!(receive(), meshkeep_core::content_hash(&first[0]).0);
    println!("MK confirmed");
    assert_eq!(receive(), b"offline");
    b.start_client(1);
    b.run_until_heard(1, REPORT, CATCH_UP_MS);
    b.run_for(60_000);
    assert_eq!(count(&b, REPORT), 1);
    println!("MK recovered");
}

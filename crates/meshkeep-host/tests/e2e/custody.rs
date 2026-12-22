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

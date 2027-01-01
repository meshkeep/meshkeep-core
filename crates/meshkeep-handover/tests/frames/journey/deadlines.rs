//! Isolated simulated sender. All commits succeed after an assumed 100 ms.
//! Separate file tests cover interrupted writes. No service can see the oracle.
use super::*;
use meshkeep_handover::ATTEMPTS;
use meshkeep_sim::{Rx, SimNode, SimRng, Tx};
use std::io::{BufWriter, Write};

const COMMIT: u64 = 100;
const PERIOD: u64 = 90_000;
const END: u64 = 3 * 3_600_000;

struct East {
    depot: Depot,
    first: Option<u64>,
}

impl SimNode for East {
    fn on_receive(&mut self, now: u64, rx: &Rx<'_>, _: &mut SimRng) -> Vec<Tx> {
        let Some((offer, route, token)) = parse_offer(rx.raw) else {
            return vec![];
        };
        let at = now + COMMIT;
        let result = self.depot.admit("Alice", &offer, Some(START + at / 1000));
        assert!(result.is_ok());
        self.first.get_or_insert(at);
        let raw = answer(&offer, &route, token, result).unwrap();
        vec![Tx::new(raw, 0).delayed(COMMIT)]
    }
    fn on_timer(&mut self, _: u64, _: &mut SimRng) -> Vec<Tx> {
        vec![]
    }
    fn next_deadline(&self) -> Option<u64> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum RouteSource {
    Cold,
    Supplied,
    Warm,
}

#[derive(Default, Debug, PartialEq)]
struct Outcome {
    admission: Option<u64>,
    recorded: Option<u64>,
    // sender, all repeaters together, depot
    traffic: [(u64, u64); 3],
}

fn run(seed: u64, hops: u8, loss: u8, source: RouteSource, deaf: bool) -> Outcome {
    let route = path(3, hops);
    let site = East {
        depot: Depot::new(east(), access(), 1),
        first: None,
    };
    let link = LinkCfg::lossy(f64::from(loss) / 100.);
    let Line {
        mut sim,
        left,
        right,
        last,
    } = Line::configured(&route, true, seed, link, site);
    if deaf {
        sim.link(right, last, LinkCfg::lossy(1.));
    }
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let mut model = Sender::new("Alice".into(), 7, access());
    model
        .submit(PRESS, TEXT, &object(TEXT).unwrap(), east(), START)
        .unwrap();
    let mut sender = Journal {
        model,
        offers: vec![],
        answers: vec![],
    };
    let mut result = Outcome::default();
    let mut jitter = SimRng::derive(seed, 0x3810);
    let mut reserved_ms = 0;
    let budget = ATTEMPTS as u64 * RadioParams::UK_NARROW.airtime_ms(RAW);
    let tries = if source == RouteSource::Cold {
        1
    } else {
        ATTEMPTS
    };
    for i in 0..tries {
        let start = if i == 0 {
            0
        } else {
            i as u64 * PERIOD + jitter.below(10_001)
        };
        assert!(sim.now() <= start);
        sim.run_until(start + COMMIT).unwrap();
        let offer = sender.reserve(START + start / 1000).unwrap();
        let cold = i == 0 && source != RouteSource::Warm;
        let raw = make_offer(&offer, &route, cold);
        reserved_ms += RadioParams::UK_NARROW.airtime_ms(raw.len());
        assert!(reserved_ms <= budget);
        let before = sim.node::<Endpoint>(left).heard.len();
        sim.with_node::<Endpoint, _>(left, |node, _, _| ((), node.send(raw)));
        // Process one isolated exchange to quiescence. Use actual reception
        // timestamps for decisions, never the end of this drain interval.
        sim.run_for(75_000).unwrap();
        assert!(sim.idle());
        for rx in &sim.node::<Endpoint>(left).heard[before..] {
            let at = rx.at + COMMIT;
            assert!(at <= sim.now());
            if let Some(answer) = sender.observe(&rx.raw, &key, START + at / 1000) {
                assert_eq!(answer.unwrap().0, Decision::Satisfied);
                result.recorded.get_or_insert(at);
            }
        }
        if result.recorded.is_some() {
            break;
        }
    }
    let view = |ms| {
        sender
            .model
            .view(PRESS, &east(), Some(START + ms / 1000))
            .unwrap()
    };
    for at in [40 * 60_000, END] {
        sim.run_until(at).unwrap();
        if result.recorded.is_none() {
            assert_eq!(
                view(at),
                if source == RouteSource::Cold {
                    View::Unconfirmed
                } else {
                    View::Held
                }
            );
        } else {
            assert!(matches!(view(at), View::Protected(_)));
        }
    }
    // Inspect the other station only after the sender has finished.
    let site = sim.node::<East>(right);
    result.admission = site.first;
    assert_eq!(site.depot.count(), usize::from(site.first.is_some()));
    if let Some(at) = result.recorded {
        assert!(site.first.unwrap() < at);
    }
    for id in 0..sim.node_count() {
        let stats = sim.stats(id);
        let role = if id == left {
            0
        } else if id == right {
            2
        } else {
            1
        };
        result.traffic[role].0 += stats.tx_packets;
        result.traffic[role].1 += stats.tx_airtime_ms;
    }
    let task = sender.model.task(PRESS).unwrap();
    assert_eq!(task.original(), TEXT);
    assert_eq!(result.traffic[0], (task.spent() as u64, reserved_ms));
    result
}

#[test]
fn isolated_controls() {
    use RouteSource::*;
    for source in [Cold, Supplied, Warm] {
        let ok = run(381000, 2, 0, source, false);
        assert!(ok.recorded.unwrap() < 300_000);
        assert_eq!(ok.traffic.map(|t| t.0), [1, 4, 1]);
        let n = if source == Cold { 1 } else { 7 };
        let isolated = run(381000, 2, 100, source, false);
        assert_eq!(isolated.traffic.map(|t| t.0), [n, 0, 0]);
        assert!(isolated.admission.is_none() && isolated.recorded.is_none());
        let one_way = run(381000, 2, 0, source, true);
        assert_eq!(one_way.traffic.map(|t| t.0), [n, 2 * n, n]);
        assert!(one_way.admission.is_some() && one_way.recorded.is_none());
    }
}

#[test]
#[ignore = "isolated sender evidence, run optimised with HANDOVER_RESULTS set to a new file"]
fn isolated_matrix() -> io::Result<()> {
    let file = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    let mut output = BufWriter::new(file);
    writeln!(
        output,
        "seed,hops,loss,route,admission_ms,recorded_ms,sender_tx,sender_ms,relay_tx,relay_ms,site_tx,site_ms"
    )?;
    let value = |v: Option<u64>| v.map(|t| t.to_string()).unwrap_or_default();
    for base in [381000, 481000] {
        for (hops, loss) in [(0, 0), (1, 0), (2, 0), (2, 10), (1, 20), (2, 20)] {
            for seed in base..=base + 2000 {
                for source in [RouteSource::Cold, RouteSource::Supplied, RouteSource::Warm] {
                    let result = run(seed, hops, loss, source, false);
                    write!(
                        output,
                        "{seed},{hops},{loss},{source:?},{},{}",
                        value(result.admission),
                        value(result.recorded)
                    )?;
                    for (tx, ms) in result.traffic {
                        write!(output, ",{tx},{ms}")?;
                    }
                    writeln!(output)?;
                }
            }
        }
    }
    output.flush()
}

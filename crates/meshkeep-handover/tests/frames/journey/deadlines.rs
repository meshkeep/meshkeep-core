//! Isolated simulated sender. All commits succeed after an assumed 100 ms.
//! Separate file tests cover interrupted writes. No service can see the oracle.
use super::*;
use meshkeep_core::depot::limits::{Grant, ReplyLimits};
use meshkeep_handover::ATTEMPTS;
use meshkeep_sim::{Rx, SimNode, SimRng, Tx};
use std::io::{BufWriter, Write};

const COMMIT: u64 = 100;
const PERIOD: u64 = 90_000;
const END: u64 = 3 * 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Replies {
    Single,
    Identical,
    Second,
    Listen,
}

pub(super) struct Pending {
    pub(super) at: u64,
    pub(super) route: Path,
    pub(super) initial: Vec<u8>,
    pub(super) repeat: Vec<u8>,
}

impl Pending {
    // A forwarded direct packet loses exactly the first hash. Hearing this
    // says nothing about what arrived beyond that first repeater.
    pub(super) fn forwarded(&self, raw: &[u8]) -> bool {
        let (Ok(first), Ok(next)) = (RawPacket::decode(&self.initial), RawPacket::decode(raw))
        else {
            return false;
        };
        let width = usize::from(self.route.hash_size());
        next.route == Route::Direct
            && next.payload_type == PT_RAW_CUSTOM
            && next.path.hash_size() == self.route.hash_size()
            && self.route.bytes().get(width..) == Some(next.path.bytes())
            && first.payload == next.payload
    }
}

struct East {
    depot: Depot,
    first: Option<u64>,
    policy: Replies,
    limits: ReplyLimits,
    pending: Option<Pending>,
}

impl SimNode for East {
    fn on_receive(&mut self, now: u64, rx: &Rx<'_>, _: &mut SimRng) -> Vec<Tx> {
        if self.policy == Replies::Listen
            && self.pending.as_ref().is_some_and(|p| p.forwarded(rx.raw))
        {
            self.pending = None;
            return vec![];
        }
        let Some((offer, route, token)) = parse_offer(rx.raw) else {
            return vec![];
        };
        let at = now + COMMIT;
        let result = self.depot.admit("Alice", &offer, Some(START + at / 1000));
        assert!(result.is_ok());
        self.first.get_or_insert(at);
        assert!(matches!(self.limits.grant(at, &route, 1), Grant::Send(1)));
        let raw = answer(&offer, &route, token, result.clone(), false).unwrap();
        if self.policy != Replies::Single {
            assert!(self.pending.is_none());
            let repeat = if self.policy == Replies::Identical {
                raw.clone()
            } else {
                // Same request, duration and storage commitment. Only the
                // signed response code changes. Never renew the reservation.
                answer(&offer, &route, token, result, true).unwrap()
            };
            self.pending = Some(Pending {
                at: at + 30_000,
                route,
                initial: raw.clone(),
                repeat,
            });
        }
        vec![Tx::new(raw, 0).delayed(COMMIT)]
    }
    fn on_timer(&mut self, now: u64, _: &mut SimRng) -> Vec<Tx> {
        if self.pending.as_ref().is_some_and(|p| now >= p.at) {
            let p = self.pending.take().unwrap();
            assert!(matches!(
                self.limits.grant(now, &p.route, 1),
                Grant::Send(1)
            ));
            return vec![Tx::new(p.repeat, 0)];
        }
        vec![]
    }
    fn next_deadline(&self) -> Option<u64> {
        self.pending.as_ref().map(|p| p.at)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum RouteSource {
    Cold,
    Supplied,
    SaveLast,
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
    run_policy(seed, hops, loss, source, deaf, Replies::Single)
}

fn run_policy(
    seed: u64,
    hops: u8,
    loss: u8,
    source: RouteSource,
    deaf: bool,
    policy: Replies,
) -> Outcome {
    let route = path(3, hops);
    let site = East {
        depot: Depot::new(east(), access(), 1),
        first: None,
        policy,
        limits: ReplyLimits::new(),
        pending: None,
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
        last_contact: None,
    };
    let mut result = Outcome::default();
    let mut jitter = SimRng::derive(seed, 0x3810);
    let mut reserved_ms = 0;
    let budget = ATTEMPTS as u64 * RadioParams::UK_NARROW.airtime_ms(RAW);
    let tries = match source {
        RouteSource::Cold => 1,
        RouteSource::SaveLast => ATTEMPTS - 1,
        RouteSource::Supplied | RouteSource::Warm => ATTEMPTS,
    };
    let mut start = 0;
    for i in 0..tries {
        let next = (i + 1) as u64 * PERIOD + jitter.below(10_001);
        assert!(sim.now() <= start);
        sim.run_until(start + COMMIT).unwrap();
        let cold = i == 0 && source != RouteSource::Warm;
        let wait = next / 1000 - start / 1000;
        let offer = sender.reserve(START + start / 1000, cold, wait).unwrap();
        start = next;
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
    for at in [40 * 60_000, END] {
        sim.run_until(at).unwrap();
        let now = Some(START + at / 1000);
        sender.model.tick(PRESS, now);
        let view = sender.model.view(PRESS, &east(), now).unwrap();
        if result.recorded.is_none() {
            assert_eq!(view, View::Held);
        } else {
            assert!(matches!(view, View::Protected(_)));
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
    assert!(result.traffic[2].0 <= 2 * result.traffic[0].0);
    let task = sender.model.task(PRESS).unwrap();
    assert_eq!(
        task.evidence_count(),
        usize::from(result.recorded.is_some())
    );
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
    use RouteSource::*;
    matrix(
        &[381000, 481000],
        &[
            (Cold, Replies::Single),
            (Supplied, Replies::Single),
            (Warm, Replies::Single),
        ],
        false,
    )
}

#[test]
fn reply_controls() {
    use Replies::*;
    let test = |policy| run_policy(581000, 2, 0, RouteSource::Supplied, false, policy);
    let single = test(Single);
    assert_eq!(test(Listen), single);
    for (policy, relays) in [(Identical, 4), (Second, 6)] {
        let out = test(policy);
        assert_eq!(out.recorded, single.recorded);
        assert_eq!(out.traffic.map(|t| t.0), [1, relays, 2]);
    }
    let blocked = run_policy(581000, 2, 0, RouteSource::Supplied, true, Listen);
    assert_eq!(blocked.traffic.map(|t| t.0), [7, 14, 14]);
    assert!(blocked.admission.is_some() && blocked.recorded.is_none());
}

#[test]
#[ignore = "reply comparison, run optimised with HANDOVER_RESULTS set to a new file"]
fn reply_matrix() -> io::Result<()> {
    use Replies::*;
    matrix(
        &[381000, 481000, 581000],
        &[Single, Identical, Second, Listen].map(|p| (RouteSource::Supplied, p)),
        true,
    )
}

#[test]
#[ignore = "reserve the final author attempt for a contact that never comes"]
fn reserve_matrix() -> io::Result<()> {
    use Replies::*;
    matrix(
        &[381000, 481000, 581000],
        &[Single, Identical, Second, Listen].map(|p| (RouteSource::SaveLast, p)),
        true,
    )
}

fn matrix(bases: &[u64], variants: &[(RouteSource, Replies)], replies: bool) -> io::Result<()> {
    let file = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    let mut output = BufWriter::new(file);
    writeln!(
        output,
        "seed,hops,loss,route,admission_ms,recorded_ms,sender_tx,sender_ms,relay_tx,relay_ms,site_tx,site_ms"
    )?;
    let value = |v: Option<u64>| v.map(|t| t.to_string()).unwrap_or_default();
    for &base in bases {
        for (hops, loss) in [(0, 0), (1, 0), (2, 0), (2, 10), (1, 20), (2, 20)] {
            for seed in base..=base + 2000 {
                for &(source, policy) in variants {
                    let result = run_policy(seed, hops, loss, source, false, policy);
                    let label = if replies {
                        format!("{policy:?}")
                    } else {
                        format!("{source:?}")
                    };
                    write!(
                        output,
                        "{seed},{hops},{loss},{label},{},{}",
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

#[path = "deadlines/discovery.rs"]
mod discovery;

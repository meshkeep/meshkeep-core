//! A single independently timed announcement. The sender can read only
//! endpoint bytes, its clock and its own reservations and evidence.
use super::super::returns::contact;
use super::*;

#[derive(Debug, Copy, Clone, PartialEq)]
enum Case {
    Cold,
    Supplied,
    Once,
    Reuse,
    Background,
}

#[derive(Default, Debug)]
struct Trial {
    scheduled: Option<u64>,
    heard: Option<u64>,
    result: Outcome,
}

fn trial(seed: u64, loss: u8, case: Case) -> Trial {
    let topology = path(3, 2);
    let site = East {
        depot: Depot::new(east(), access(), 1),
        first: None,
        policy: Replies::Single,
        limits: ReplyLimits::new(),
        pending: None,
    };
    let Line {
        mut sim,
        left,
        right,
        ..
    } = Line::configured(
        &topology,
        true,
        seed,
        LinkCfg::lossy(f64::from(loss) / 100.),
        site,
    );
    let mut row = Trial::default();
    if matches!(case, Case::Once | Case::Reuse | Case::Background) {
        let at = SimRng::derive(seed, 0x1581).below(600_000);
        row.scheduled = Some(at);
        let raw = contact::scheduled(START + at / 1000);
        sim.with_node::<East, _>(right, |_, _, _| ((), vec![Tx::new(raw, 0).delayed(at)]));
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
    let mut jitter = SimRng::derive(seed, 0x3810);
    let mut consumed = 0;
    let mut announcement = None;
    let mut charged = 0;
    // Keep the original opportunities relative to submission. A late
    // announcement may allow a retry beyond the initial six slots.
    let mut next = 0;
    for slot in 0..=14 {
        let start = if slot == 14 { 40 * 60_000 } else { next };
        next = (slot + 1) * PERIOD + jitter.below(10_001);
        sim.run_until(start).unwrap();
        let heard = &sim.node::<Endpoint>(left).heard;
        for rx in &heard[consumed..] {
            let recorded = rx.at + COMMIT;
            if recorded > start {
                break;
            }
            consumed += 1;
            let now = START + recorded / 1000;
            if contact::learn(&rx.raw, &key, now).is_some() {
                announcement = Some(rx.raw.clone());
                row.heard.get_or_insert(recorded);
            } else if let Some(answer) = sender.observe(&rx.raw, &key, now) {
                assert_eq!(answer.unwrap().0, Decision::Satisfied);
                row.result.recorded.get_or_insert(recorded);
            }
        }
        if slot == 14 || sender.offers.len() >= ATTEMPTS || row.result.recorded.is_some() {
            continue;
        }
        let now = START + start / 1000;
        let cold = slot == 0;
        let route = if cold {
            Path::empty(3)
        } else {
            match case {
                Case::Cold => continue,
                Case::Supplied | Case::Background => topology.clone(),
                Case::Once if sender.offers.len() > 1 => continue,
                Case::Once | Case::Reuse => {
                    let Some(path) = announcement
                        .as_deref()
                        .and_then(|raw| contact::learn(raw, &key, now))
                    else {
                        continue;
                    };
                    path
                }
            }
        };
        let offer = sender
            .reserve(now, cold, next / 1000 - start / 1000)
            .unwrap();
        let packet = make_offer(&offer, &route, cold);
        charged += RadioParams::UK_NARROW.airtime_ms(packet.len());
        assert!(charged <= ATTEMPTS as u64 * RadioParams::UK_NARROW.airtime_ms(RAW));
        sim.run_until(start + COMMIT).unwrap();
        sim.with_node::<Endpoint, _>(left, |node, _, _| ((), node.send(packet)));
    }
    assert!(sim.idle());
    assert_eq!(consumed, sim.node::<Endpoint>(left).heard.len());
    let result = &mut row.result;
    let site = sim.node::<East>(right);
    result.admission = site.first;
    assert_eq!(site.depot.count(), usize::from(site.first.is_some()));
    for id in 0..sim.node_count() {
        let stats = sim.stats(id);
        let index = if id == left {
            0
        } else if id == right {
            2
        } else {
            1
        };
        result.traffic[index].0 += stats.tx_packets;
        result.traffic[index].1 += stats.tx_airtime_ms;
    }
    let now = Some(START + 2400);
    sender.model.tick(PRESS, now);
    let view = sender.model.view(PRESS, &east(), now).unwrap();
    if let Some(at) = result.recorded {
        assert!(matches!(view, View::Protected(_)));
        assert!(result.admission.unwrap() < at);
    } else {
        assert_eq!(view, View::Held);
    }
    let task = sender.model.task(PRESS).unwrap();
    assert_eq!(task.original(), TEXT);
    assert_eq!(
        task.evidence_count(),
        usize::from(result.recorded.is_some())
    );
    assert_eq!(result.traffic[0], (task.spent() as u64, charged));
    row
}

#[test]
fn discovery_only_affects_attempts_after_the_first_flood() {
    for loss in [0, 10, 20, 100] {
        for seed in 481000..481004 {
            for (case, source) in [
                (Case::Cold, RouteSource::Cold),
                (Case::Supplied, RouteSource::Supplied),
            ] {
                assert_eq!(
                    trial(seed, loss, case).result,
                    run(seed, 2, loss, source, false)
                );
            }
        }
    }
    let once = trial(481000, 20, Case::Once);
    let reuse = trial(481000, 20, Case::Reuse);
    assert_eq!(once.heard, reuse.heard);
    assert!(once.heard.is_some());
    assert_eq!(once.result.traffic[0].0, 2);
    assert!(once.result.recorded.is_none());
    assert_eq!(reuse.result.traffic[0].0, 3);
    assert!(reuse.result.recorded.unwrap() > reuse.heard.unwrap());

    for case in [Case::Once, Case::Reuse, Case::Background] {
        let blocked = trial(481000, 100, case);
        assert_eq!(blocked.heard, None);
        assert_eq!(blocked.result.traffic[2], (1, 1329));
        assert_eq!(
            blocked.result.traffic[0].0,
            if case == Case::Background { 7 } else { 1 }
        );
    }
}

#[test]
#[ignore = "one scheduled announcement; set HANDOVER_RESULTS to a new file"]
fn discovery_matrix() -> io::Result<()> {
    let mut out = BufWriter::new(fs::File::create_new(
        std::env::var_os("HANDOVER_RESULTS").unwrap(),
    )?);
    writeln!(
        out,
        "seed,hops,loss,route,admission_ms,recorded_ms,sender_tx,sender_ms,relay_tx,relay_ms,site_tx,site_ms,scheduled_ms,heard_ms"
    )?;
    let value = |v: Option<u64>| v.map(|t| t.to_string()).unwrap_or_default();
    for base in [481000, 1581000] {
        for loss in [0, 10, 20] {
            for seed in base..=base + 2000 {
                for case in [
                    Case::Cold,
                    Case::Supplied,
                    Case::Once,
                    Case::Reuse,
                    Case::Background,
                ] {
                    let row = trial(seed, loss, case);
                    let r = row.result;
                    write!(
                        out,
                        "{seed},2,{loss},{case:?},{},{}",
                        value(r.admission),
                        value(r.recorded)
                    )?;
                    for (tx, ms) in r.traffic {
                        write!(out, ",{tx},{ms}")?;
                    }
                    writeln!(out, ",{},{}", value(row.scheduled), value(row.heard))?;
                }
            }
        }
    }
    out.flush()
}

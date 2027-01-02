//! One scheduled site announcement in an otherwise quiet network.
//! The path is mutable routing metadata. Only the site statement is signed.
use super::*;

const DOMAIN: &[u8] = b"handover-contact/v1";
const FRESH: u64 = 600;

fn statement(at: u64, generation: u64) -> Vec<u8> {
    let mut fields = header(12, 0);
    fields.extend(generation.to_le_bytes());
    fields.extend(at.to_le_bytes());
    signed(fields, DOMAIN, &[])
}

fn announce(width: u8, fields: &[u8]) -> Vec<u8> {
    packet(true, Path::empty(width), &group(fields))
        .encode()
        .unwrap()
        .to_vec()
}

fn candidate(raw: &[u8], pinned: &VerifyingKey, now: Option<u64>) -> Option<(Contact, Path)> {
    let (data, path) = extract_group(raw, 112)?;
    let fields = proof(&data, DOMAIN, &[], pinned)?;
    if !fields.starts_with(&header(12, 0)) {
        return None;
    }
    let generation = u64::from_le_bytes(fields[32..40].try_into().ok()?);
    let serial = u64::from_le_bytes(fields[40..].try_into().ok()?);
    if generation != east().generation || now?.checked_sub(serial)? >= FRESH {
        return None;
    }
    Some((
        Contact {
            site: east(),
            serial,
        },
        path,
    ))
}

pub(in super::super) fn scheduled(at: u64) -> Vec<u8> {
    announce(3, &statement(at, east().generation))
}

pub(in super::super) fn learn(raw: &[u8], pinned: &VerifyingKey, now: u64) -> Option<Path> {
    candidate(raw, pinned, Some(now)).map(|(_, path)| path)
}

fn reserve(journal: &mut Journal, raw: &[u8], pinned: &VerifyingKey, now: u64) -> Option<Vec<u8>> {
    let (contact, path) = candidate(raw, pinned, Some(now))?;
    let offer = on_contact(journal, now, &contact)?;
    Some(make_offer(&offer, &path, false))
}

#[test]
fn a_signed_contact_has_a_fixed_scope_generation_and_lifetime() {
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let other = SigningKey::from_bytes(&MEMBER).verifying_key();
    let fields = statement(START, east().generation);
    let raw = announce(3, &fields);
    assert_eq!(raw.len(), 137);
    assert!(candidate(&raw, &key, Some(START + FRESH - 1)).is_some());
    for now in [None, Some(START - 1), Some(START + FRESH)] {
        assert!(candidate(&raw, &key, now).is_none());
    }
    assert!(candidate(&raw, &other, Some(START)).is_none());
    for len in 0..raw.len() {
        assert!(candidate(&raw[..len], &key, Some(START)).is_none());
    }
    let stale = statement(START, east().generation - 1);
    let mut wrong_scope = fields[..48].to_vec();
    wrong_scope[10] ^= 1;
    let mut corrupt = fields;
    corrupt[40] ^= 1;
    for invalid in [stale, signed(wrong_scope, DOMAIN, &[]), corrupt] {
        assert!(candidate(&announce(3, &invalid), &key, Some(START + 5)).is_none());
    }
    let mut line = Line::new(&path(3, 2), false);
    assert!(line.send(true, &raw).is_empty());
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Return {
    Both,
    FromSiteOnly,
    LostAnswer,
    Interrupted,
}

fn exercise(width: u8, hops: u8, recovery: Return) {
    let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let path = path(width, hops);
    let mut line = Line::new(&path, true);
    let stations = Stations::new(&format!("contact-{width}-{hops}-{recovery:?}"), 1);
    let mut disk = stations.sender();
    // The first flood fails on the final link. The author starts
    // with a width only. No station gives it the topology.
    line.sim.link(line.last, line.right, LinkCfg::lossy(1.));
    let first = disk
        .update(Cut::None, |s| s.reserve(START, true, GAP))
        .unwrap()
        .unwrap();
    assert!(
        line.send(false, &make_offer(&first, &Path::empty(width), true))
            .is_empty()
    );
    line.sim.run_until(900_000).unwrap();
    if recovery != Return::FromSiteOnly {
        line.sim.link(line.last, line.right, LinkCfg::perfect());
    }
    let beacon = announce(width, &statement(START + 900, east().generation));
    let air = |line: &Line| {
        (0..line.sim.node_count())
            .map(|id| line.sim.stats(id).tx_airtime_ms)
            .sum::<u64>()
    };
    let before = air(&line);
    let heard = line.send(true, &beacon);
    let expected: u64 = (0..=hops)
        .map(|n| RadioParams::UK_NARROW.airtime_ms(137 + usize::from(n * width)))
        .sum();
    assert_eq!(air(&line) - before, expected);
    if recovery == Return::Both {
        println!("width {width} hops {hops} announcement air {expected} ms");
    }
    assert_eq!(heard.len(), 1);
    let raw = &heard[0];
    let at = START + 930;
    assert!(parse_offer(raw).is_none());
    assert!(verify_answer(raw, &first, &pinned).is_none());
    let (_, route) = candidate(raw, &pinned, Some(at)).unwrap();
    assert_eq!(route.bytes(), path.bytes());
    assert_eq!(route.hash_size(), width);
    drop(disk);
    let mut disk = stations.sender();
    let cut = if recovery == Return::Interrupted {
        Cut::AfterCommit
    } else {
        Cut::None
    };
    let result = disk.update(cut, |s| reserve(s, raw, &pinned, at));
    assert_eq!(disk.read().unwrap().answers.len(), 0);
    let sent = recovery != Return::Interrupted;
    let admitted = matches!(recovery, Return::Both | Return::LostAnswer);
    let confirmed = recovery == Return::Both;
    if sent {
        let retry = result.unwrap().unwrap();
        let received = line.send(false, &retry);
        assert_eq!(received.len(), usize::from(admitted));
        if admitted {
            let reply = deposit(&stations.depot(), &received[0], at + 30, Cut::None)
                .unwrap()
                .unwrap();
            if recovery == Return::LostAnswer {
                line.sim.link(line.right, line.last, LinkCfg::lossy(1.));
            }
            let delivered = line.send(true, &reply);
            assert_eq!(delivered.len(), usize::from(confirmed));
            if confirmed {
                let result = disk
                    .update(Cut::None, |s| s.observe(&delivered[0], &pinned, at + 60))
                    .unwrap();
                assert!(matches!(
                    result,
                    Some(Ok(Assessment(Decision::Satisfied, _)))
                ));
            }
        }
    } else {
        assert!(result.is_err());
    }
    drop(disk);
    let mut disk = stations.sender();
    line.sim.run_until(1_050_000).unwrap();
    // The announcement is still fresh, and the ordinary retry wait
    // has elapsed. Its serial must nevertheless remain spent.
    assert!(
        disk.update(Cut::None, |s| reserve(s, raw, &pinned, START + 1050))
            .unwrap()
            .is_none()
    );
    let state = disk.read().unwrap();
    let task = state.model.task(PRESS).unwrap();
    assert_eq!(task.original(), TEXT);
    assert_eq!(task.spent(), 2);
    assert_eq!(state.last_contact, Some(START + 900));
    assert_eq!(state.answers.len(), usize::from(confirmed));
    let view = state
        .model
        .view(PRESS, &east(), Some(START + 1050))
        .unwrap();
    if confirmed {
        assert!(matches!(view, View::Protected(_)));
    } else {
        assert_eq!(view, View::Unconfirmed);
    }
    assert_eq!(line.sim.stats(line.left).tx_packets, 1 + u64::from(sent));
    assert_eq!(
        line.sim.stats(line.right).tx_packets,
        1 + u64::from(admitted)
    );
    let depot = Store::<Depot>::open(&stations.depot())
        .unwrap()
        .read()
        .unwrap();
    assert_eq!(depot.count(), usize::from(admitted));
}

#[test]
fn only_an_answer_qualifies_after_a_passive_contact() {
    for width in 1..=3 {
        for hops in 0..=2 {
            for recovery in [
                Return::Both,
                Return::FromSiteOnly,
                Return::LostAnswer,
                Return::Interrupted,
            ] {
                exercise(width, hops, recovery);
            }
        }
    }
}

#[test]
fn mutable_path_cannot_renew_or_prove_a_contact() {
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let data = statement(START + 900, east().generation);
    let wire = |route: Path| {
        packet(true, route, &group(&data))
            .encode()
            .unwrap()
            .to_vec()
    };
    let first = wire(path(3, 1));
    let changed = wire(path(3, 2));
    let now = START + 930;
    assert!(candidate(&wire(path(3, 3)), &key, Some(now)).is_none());
    let (a, route_a) = candidate(&first, &key, Some(now)).unwrap();
    let (b, route_b) = candidate(&changed, &key, Some(now)).unwrap();
    assert_eq!(a.serial, b.serial);
    assert_ne!(route_a.bytes(), route_b.bytes());
    let stations = Stations::new("mutable-contact", 1);
    let mut disk = stations.sender();
    disk.update(Cut::None, |s| s.reserve(START, true, GAP))
        .unwrap()
        .unwrap();
    disk.update(Cut::None, |s| reserve(s, &first, &key, now))
        .unwrap()
        .unwrap();
    drop(disk);
    let mut disk = stations.sender();
    assert!(
        disk.update(Cut::None, |s| reserve(s, &changed, &key, now + GAP + 1))
            .unwrap()
            .is_none()
    );
    let journal = disk.read().unwrap();
    assert_eq!(journal.offers.len(), 2);
    assert!(journal.answers.is_empty());
    assert_eq!(journal.model.task(PRESS).unwrap().original(), TEXT);
}

#[test]
fn a_fresh_site_statement_cannot_reopen_the_search_or_restore_spent_attempts() {
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let expected = include_str!("../../../contact.hex").trim();
    for (policy, at, eligible) in [
        (Policy::SaveLast, 900, true),
        (Policy::All, 900, false),
        (Policy::SaveLast, 2700, false),
    ] {
        let mut run = Outage::new(FIRST, &format!("announce-{at}-{eligible}"))
            .isolate(policy, 5, at)
            .reopen();
        run.line
            .sim
            .link(run.line.right, run.line.left, LinkCfg::perfect());
        let beacon = announce(3, &statement(START + at, east().generation));
        if at == 900 {
            assert_eq!(hex(&beacon), expected);
        }
        let heard = run.line.send(true, &beacon);
        let retry = run
            .disk
            .update(Cut::None, |s| reserve(s, &heard[0], &key, START + at + 30))
            .unwrap();
        assert_eq!(retry.is_some(), eligible);
        if let Some(raw) = retry {
            assert!(run.line.send(false, &raw).is_empty());
        }
        run = run.reopen();
        let state = run.disk.read().unwrap();
        let task = state.model.task(PRESS).unwrap();
        let count = policy.ordinary() + usize::from(eligible);
        assert_eq!(task.original(), TEXT);
        assert_eq!(task.spent(), count);
        assert_eq!(run.line.sim.stats(run.line.left).tx_packets, count as u64);
        assert!(state.answers.is_empty());
        assert_eq!(
            state.model.view(PRESS, &east(), Some(START + at + GAP)),
            Some(View::Held)
        );
    }
}

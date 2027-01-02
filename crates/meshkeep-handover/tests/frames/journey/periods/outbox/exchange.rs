//! Full membership digest selected offline, checked at both endpoints.
//! One configured author and admission secret. No trial keys or devices.
use super::*;
use meshkeep_handover::store::witnessed::Witnessed;

const AUTH: &[u8] = b"handover-admit-signed-period/1\0";
const REPLY: &[u8] = b"handover-receipt-signed-period/1\0";

// A short routing selector is insufficient on its own. Keep the same
// header size but use a distinct profile number and authenticate the
// complete decision with the provisioned per-author admission secret.
fn prefix(kind: u8, tag: &[u8], pin: Checkpoint) -> Vec<u8> {
    let mut h = header(kind, 0);
    h[10..18].copy_from_slice(&pin.digest[..8]);
    h[18..30].copy_from_slice(tag);
    h[30..32].copy_from_slice(&2u16.to_le_bytes());
    h
}

fn admission(bytes: &[u8], pin: Checkpoint) -> Vec<u8> {
    [AUTH, &pin.digest, &pin.version.to_le_bytes(), bytes].concat()
}

fn octets<const N: usize>(data: &str) -> Option<[u8; N]> {
    if data.len() != 2 * N || !data.is_ascii() {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, i) in bytes.iter_mut().zip((0..(2 * N)).step_by(2)) {
        *byte = u8::from_str_radix(&data[i..i + 2], 16).ok()?;
    }
    Some(bytes)
}

fn encode(offer: &Offer, pin: Checkpoint, route: &Path, flood: bool) -> Option<Vec<u8>> {
    let b = &offer.binding;
    if b.policy != Some(pin.digest)
        || b.period != pin.version
        || b.service != "protected"
        || b.site != east().name
        || b.generation != east().generation
        || route.hops() > 2
        || offer.bytes.len() != OBJECT
        || reference(&offer.bytes) != b.object
    {
        return None;
    }
    let mut fields = prefix(if flood { 1 } else { 2 }, &octets::<12>(&b.request)?, pin);
    if !flood {
        fields.extend(path_field(&route.reversed()));
    }
    fields.extend(&offer.bytes);
    let tag = mac(&ADMISSION, &admission(&fields, pin));
    fields.extend(&tag[..16]);
    let raw = if flood {
        packet(true, Path::empty(route.hash_size()), &group(&fields))
            .encode()
            .ok()?
            .to_vec()
    } else {
        direct(route, &fields)
    };
    (raw.len() <= RAW).then_some(raw)
}

fn decode(raw: &[u8], pin: Checkpoint) -> Option<(Offer, Path)> {
    let (data, back) = match extract_group(raw, 141) {
        Some((data, route)) => (data, Some(route)),
        None => (directed(raw)?, None),
    };
    let (fields, tag) = data.split_at_checked(data.len().checked_sub(16)?)?;
    tag_ok(&ADMISSION, &admission(fields, pin), tag)?;
    let token = fields.get(18..30)?;
    if !fields.starts_with(&prefix(if back.is_some() { 1 } else { 2 }, token, pin)) {
        return None;
    }
    let (route, object) = match back {
        Some(route) => (route, &fields[32..]),
        None => split_path(&fields[32..])?,
    };
    // This fixture has only stream 7 registered to member 10.
    if object.len() != OBJECT || token[4..8] != 7u32.to_be_bytes() || object[..4] != token[4..8] {
        return None;
    }
    let deadline = u64::from(u32::from_le_bytes(token[..4].try_into().ok()?));
    let digest = reference(object);
    let binding = Binding {
        policy: Some(pin.digest),
        site: east().name,
        generation: east().generation,
        period: pin.version,
        service: "protected".into(),
        report: digest.clone(),
        object: digest,
        request: hex(token),
    };
    Some((
        Offer {
            binding,
            bytes: object.to_vec(),
            started: deadline.checked_sub(WINDOW)?,
            deadline,
        },
        route,
    ))
}

fn subject(pin: Checkpoint, digest: &[u8; 32]) -> Vec<u8> {
    [
        &pin.digest[..],
        &pin.version.to_le_bytes(),
        digest.as_slice(),
    ]
    .concat()
}

fn receive(
    site: &mut Witnessed<Depot>,
    raw: &[u8],
    now: u64,
    cuts: Cuts,
) -> io::Result<Option<Vec<u8>>> {
    let pin = site.checkpoint()?;
    let Some((offer, route)) = decode(raw, pin) else {
        return Ok(None);
    };
    let result = site.update(cuts, |depot| depot.admit(&member(10), &offer, Some(now)))?;
    let b = offer.binding;
    let digest = octets::<32>(&b.object).unwrap();
    let (code, remaining) = match result {
        Ok(answer) => (1u16, u32::try_from(answer.remaining).unwrap()),
        Err(Refusal::Full) => (2, 0),
        Err(_) => return Ok(None),
    };
    let mut fields = prefix(3, &octets::<12>(&b.request).unwrap(), pin);
    fields.extend(b.generation.to_le_bytes());
    fields.extend(&digest[..16]);
    fields.extend(remaining.to_le_bytes());
    fields.extend(code.to_le_bytes());
    fields.extend(path_field(&route.reversed()));
    Ok(Some(direct(
        &route,
        &signed(fields, REPLY, &subject(pin, &digest)),
    )))
}

fn verify_reply(
    raw: &[u8],
    b: &Binding,
    pin: Checkpoint,
    key: &VerifyingKey,
) -> Option<Result<Receipt, Refusal>> {
    if b.policy != Some(pin.digest)
        || b.period != pin.version
        || b.service != "protected"
        || b.site != east().name
        || b.generation != east().generation
    {
        return None;
    }
    let digest = octets::<32>(&b.object)?;
    let wire = directed(raw)?;
    let fields = proof(&wire, REPLY, &subject(pin, &digest), key)?;
    let mut expected = prefix(3, &octets::<12>(&b.request)?, pin);
    expected.extend(b.generation.to_le_bytes());
    expected.extend(&digest[..16]);
    if !fields.starts_with(&expected) {
        return None;
    }
    let seconds = u64::from(u32::from_le_bytes(fields.get(56..60)?.try_into().ok()?));
    let outcome = u16::from_le_bytes(fields.get(60..62)?.try_into().ok()?);
    let (_, rest) = split_path(&fields[62..])?;
    if !rest.is_empty() {
        return None;
    }
    match (outcome, seconds) {
        (1, 1..=TERM) => Some(Ok(Receipt {
            binding: b.clone(),
            remaining: seconds,
        })),
        (2, 0) => Some(Err(Refusal::Full)),
        _ => None,
    }
}

fn accept(box_: &mut Outbox, raw: &[u8], now: u64, key: &VerifyingKey) -> Option<Decision> {
    let wire = directed(raw)?;
    let token = hex(wire.get(18..30)?);
    let (command, binding) = box_.lookup(&token).unwrap()?;
    let pin = Checkpoint {
        version: binding.period,
        digest: binding.policy?,
    };
    match verify_reply(raw, &binding, pin, key)? {
        Ok(receipt) => Some(
            box_.observe(&command, &east(), Some(now), true, receipt, Cuts::default())
                .unwrap()
                .0,
        ),
        Err(reason) => {
            box_.refuse(&command, &binding, reason, Cuts::default())
                .unwrap();
            None
        }
    }
}

struct EastDisk(PathBuf, PathBuf);

impl EastDisk {
    fn new(pair: &Pair, slots: usize) -> Self {
        let base = &pair._root.0;
        let disk = Self(base.join("site"), base.join("site-pin"));
        fs::create_dir(&disk.0).unwrap();
        fs::create_dir(&disk.1).unwrap();
        Witnessed::create(
            &disk.0,
            &disk.1,
            [93; 32],
            grant().checkpoint,
            Depot::new(east(), initial(), slots),
        )
        .unwrap();
        disk
    }

    fn open(&self) -> Witnessed<Depot> {
        Witnessed::open(&self.0, &self.1).unwrap()
    }
}

fn first_packet(pair: &Pair, width: u8) -> Vec<u8> {
    pair.save(PRESS);
    assert_eq!(pair.seal(PRESS), Status::Ready);
    let offer = pair
        .open()
        .reserve(
            PRESS,
            &east(),
            Some(START),
            Via::ScopedFlood,
            90,
            Cuts::default(),
        )
        .unwrap()
        .unwrap();
    encode(&offer, grant().checkpoint, &Path::empty(width), true).unwrap()
}

#[test]
fn correlate_after_reopening_both_endpoints_without_retaining_the_offer_in_memory() {
    let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let other = SigningKey::from_bytes(&MEMBER).verifying_key();
    let pin = grant().checkpoint;
    for width in 1..=3 {
        for hops in 0..=2 {
            let topology = path(width, hops);
            let mut line = Line::new(&topology, true);
            let pair = Pair::new(&format!("wire-{width}-{hops}"), 7);
            let site = EastDisk::new(&pair, 1);
            let raw = first_packet(&pair, width);
            let heard = line.send(false, &raw);
            let cost = usize::from(width * hops);
            assert_eq!((raw.len(), heard[0].len()), (153, 153 + cost));
            assert!(parse_offer(&heard[0]).is_none());
            let reply = receive(&mut site.open(), &heard[0], START + 30, Cuts::default())
                .unwrap()
                .unwrap();
            let early = line.send(true, &reply);
            assert_eq!((reply.len(), early[0].len()), (129 + 2 * cost, 129 + cost));
            // Hold back the first receipt. After a restart the author has
            // a separately supplied route and spends another attempt.
            line.sim.run_until(90_000).unwrap();
            let retry = encode(&pair.reserve(PRESS, 90).unwrap(), pin, &topology, false).unwrap();
            let later = line.send(false, &retry);
            assert_eq!((retry.len(), later[0].len()), (144 + 2 * cost, 144 + cost));
            let again = receive(&mut site.open(), &later[0], START + 120, Cuts::default())
                .unwrap()
                .unwrap();
            let newest = line.send(true, &again);
            if width == 3 && hops == 2 {
                let frames = json!({
                    "cold": [hex(&raw), hex(&heard[0])],
                    "first": [hex(&reply), hex(&early[0])],
                    "direct": [hex(&retry), hex(&later[0])],
                    "second": [hex(&again), hex(&newest[0])],
                });
                let expected: Value =
                    serde_json::from_str(include_str!("../../../../witnessed.json")).unwrap();
                assert_eq!(frames, expected);
            }

            assert_eq!(
                accept(&mut pair.open(), &early[0], START + 150, &other),
                None
            );
            let mut changed = early[0].clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_eq!(
                accept(&mut pair.open(), &changed, START + 150, &pinned),
                None
            );
            assert_eq!(
                pair.open().view(PRESS, &east(), Some(START + 150)).unwrap(),
                Some(View::Unconfirmed)
            );
            assert_eq!(
                accept(&mut pair.open(), &early[0], START + 150, &pinned),
                Some(Decision::Satisfied)
            );
            let first = pair.open().view(PRESS, &east(), Some(START + 151)).unwrap();
            assert!(matches!(first, Some(View::Protected(_))));
            assert_eq!(
                accept(&mut pair.open(), &newest[0], START + 151, &pinned),
                Some(Decision::Satisfied)
            );
            let latest = pair.open().view(PRESS, &east(), Some(START + 151)).unwrap();
            assert_eq!(latest, first);
            assert!(pair.reserve(PRESS, 180).is_none());
            pair.original();
            let snap = site
                .open()
                .update(Cuts::default(), |d| d.snapshot(&member(11), pin))
                .unwrap()
                .unwrap();
            assert_eq!(snap.records.len(), 1);
            let content = Distribution {
                pin,
                secret: *grant().secret,
            }
            .grant(&initial(), &member(11))
            .unwrap();
            assert_eq!(
                content.open(&snap.records[0].bytes),
                Some(("7-1".into(), TEXT.into()))
            );
        }
    }
}

#[test]
fn a_short_selector_never_establishes_the_policy_or_a_site_commitment() {
    let pair = Pair::new("wire-scope", 7);
    let site = EastDisk::new(&pair, 1);
    let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let pin = grant().checkpoint;
    // Inject an inconsistent local pin. The eight selector bytes agree.
    let mut wrong = pin;
    wrong.digest[31] ^= 1;
    let raw = first_packet(&pair, 3);
    assert!(decode(&raw, wrong).is_none());
    for len in 0..raw.len() {
        assert!(decode(&raw[..len], pin).is_none());
    }
    let answer = receive(&mut site.open(), &raw, START + 1, Cuts::default())
        .unwrap()
        .unwrap();
    let wire = directed(&answer).unwrap();
    let id = hex(&wire[18..30]);
    let (_, mut b) = pair.open().lookup(&id).unwrap().unwrap();
    b.policy = Some(wrong.digest);
    assert!(verify_reply(&answer, &b, wrong, &pinned).is_none());
    b.policy = Some(pin.digest);
    b.object = reference(b"not this report");
    assert!(verify_reply(&answer, &b, pin, &pinned).is_none());
    assert!(pair.open().lookup("unknown").unwrap().is_none());
    for len in 0..answer.len() {
        assert_eq!(
            accept(&mut pair.open(), &answer[..len], START + 2, &pinned),
            None
        );
    }
    let update = file("takeover");
    assert_eq!(
        site.open()
            .update(Cuts::default(), |d| d.membership_mut().import(&update))
            .unwrap(),
        Import::Advanced
    );
    assert!(
        receive(&mut site.open(), &raw, START + 3, Cuts::default())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        pair.open().import(&update, Cuts::default()).unwrap(),
        Import::Advanced
    );
    assert!(pair.open().lookup(&id).unwrap().is_none());
    assert_eq!(accept(&mut pair.open(), &answer, START + 4, &pinned), None);
    assert_eq!(
        pair.open().view(PRESS, &east(), Some(START + 5)).unwrap(),
        Some(View::Review)
    );
    pair.original();
}

#[test]
fn only_a_successfully_returned_commit_can_produce_an_answer() {
    let pair = Pair::new("wire-commit", 7);
    let site = EastDisk::new(&pair, 1);
    let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let pin = grant().checkpoint;
    let raw = first_packet(&pair, 3);
    let cut = Cuts {
        station: Cut::AfterCommit,
        ..Cuts::default()
    };
    assert!(receive(&mut site.open(), &raw, START + 1, cut).is_err());
    assert_eq!(
        pair.open().view(PRESS, &east(), Some(START + 2)).unwrap(),
        Some(View::Unconfirmed)
    );
    let next = encode(
        &pair.reserve(PRESS, 90).unwrap(),
        pin,
        &Path::empty(3),
        false,
    )
    .unwrap();
    let reply = receive(&mut site.open(), &next, START + 91, Cuts::default())
        .unwrap()
        .unwrap();
    let wire = directed(&reply).unwrap();
    assert_eq!(
        u32::from_le_bytes(wire[56..60].try_into().unwrap()),
        (TERM - 90) as u32
    );
    assert_eq!(
        accept(&mut pair.open(), &reply, START + 92, &pinned),
        Some(Decision::Satisfied)
    );

    pair.save("full");
    pair.seal("full");
    let second = encode(
        &pair.reserve("full", 100).unwrap(),
        pin,
        &Path::empty(3),
        false,
    )
    .unwrap();
    let refusal = receive(&mut site.open(), &second, START + 101, Cuts::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        accept(&mut pair.open(), &refusal, START + 102, &pinned),
        None
    );
    assert_eq!(
        pair.open()
            .view("full", &east(), Some(START + 102))
            .unwrap(),
        Some(View::Refused(Refusal::Full))
    );
    assert_eq!(
        site.open().update(Cuts::default(), |d| d.count()).unwrap(),
        1
    );
    assert_eq!(
        Outbox::original(&pair.station, "full").unwrap().unwrap(),
        TEXT
    );
}

#[path = "exchange/recover.rs"]
mod recover;

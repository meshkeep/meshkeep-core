//! Join the isolated fit and file controls. Only simulated endpoint bytes
//! cross from one station to another. All roles are fixed test fixtures.
use super::*;
use aes::cipher::BlockDecrypt;
use ed25519_dalek::{Signature, VerifyingKey};
use meshkeep_handover::{
    Offer, Refusal, Site, TERM, WINDOW,
    depot::{Depot, Record, Snapshot},
    membership::{Membership, Period},
    reader::Reader,
    receipt::{Assessment, Binding, Decision, Receipt},
    reference,
    sender::{Sender, Via, View},
    store::{Cut, Store},
};
use std::{fs, io, path::PathBuf};

const START: u64 = 28800;
const PRESS: &str = "button-1";

fn east() -> Site {
    Site {
        name: "East".into(),
        generation: 4,
    }
}
fn access() -> Membership {
    Membership::new(Period {
        version: 8,
        admin: "Admin".into(),
        successor: "Spare".into(),
        members: ["Alice".into(), "Bob".into()].into(),
    })
}

fn tag_ok(key: &[u8], data: &[u8], tag: &[u8]) -> Option<()> {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).ok()?;
    h.update(data);
    h.verify_truncated_left(tag).ok()
}

fn body(data: &[u8], kind: u8) -> Option<&[u8]> {
    let (msg, tag) = data.split_at_checked(data.len().checked_sub(16)?)?;
    tag_ok(&ADMISSION, msg, tag)?;
    let fields = header(kind, 0);
    (msg.get(..18)? == &fields[..18] && msg.get(30..32)? == &fields[30..]).then_some(msg)
}

pub(super) fn extract_cold(raw: &[u8]) -> Option<(Vec<u8>, Path)> {
    let packet = RawPacket::decode(raw).ok()?;
    let payload = packet.payload.as_slice();
    let expected = Route::ScopedFlood {
        codes: [transport_code(&REGION, PT_GRP_DATA, payload), 0],
    };
    if packet.route != expected
        || packet.payload_type != PT_GRP_DATA
        || packet.path.hops() > 2
        || raw.len() > RAW
        || payload.len() != 147
        || payload[0] != Sha256::digest(CHANNEL)[0]
    {
        return None;
    }
    tag_ok(&CHANNEL, &payload[3..], &payload[1..3])?;
    let mut clear = payload[3..].to_vec();
    let cipher = Aes128::new((&CHANNEL).into());
    for block in clear.chunks_exact_mut(16) {
        cipher.decrypt_block(block.into());
    }
    if clear[..2] != ENVELOPE.to_le_bytes() || clear[2] != 141 {
        return None;
    }
    Some((body(&clear[3..], 1)?.to_vec(), packet.path.reversed()))
}

fn directed(raw: &[u8]) -> Option<Vec<u8>> {
    let p = RawPacket::decode(raw).ok()?;
    if raw.len() > RAW
        || p.payload_type != PT_RAW_CUSTOM
        || p.route != Route::Direct
        || p.path.hops() != 0
    {
        return None;
    }
    Some(p.payload.to_vec())
}

// For this experiment only, the request contains a common simulated expiry
// and a distinct per-command token. A live clock contract is still required.
fn request(offer: &Offer) -> [u8; 12] {
    let mut id = [0; 12];
    id[..4].copy_from_slice(&u32::try_from(offer.deadline).unwrap().to_le_bytes());
    id[4..].copy_from_slice(&Sha256::digest(offer.binding.request.as_bytes())[..8]);
    id
}

fn make_offer(offer: &Offer, path: &Path, cold: bool) -> Vec<u8> {
    let mut fields = header(if cold { 1 } else { 2 }, 0);
    fields[18..30].copy_from_slice(&request(offer));
    if !cold {
        fields.extend(path_field(&path.reversed()));
    }
    fields.extend_from_slice(&offer.bytes);
    let data = admitted(fields);
    let pkt = if cold {
        packet(true, Path::empty(path.hash_size()), &group(&data))
    } else {
        packet(false, path.clone(), &data)
    };
    let raw = pkt.encode().unwrap().to_vec();
    assert!(raw.len() + if cold { path.bytes().len() } else { 0 } <= RAW);
    raw
}

fn split_path(data: &[u8]) -> Option<(Path, &[u8])> {
    let (&descriptor, tail) = data.split_first()?;
    let count = descriptor & 63;
    if count > 2 {
        return None;
    }
    let (bytes, rest) = tail.split_at_checked(usize::from(count * ((descriptor >> 6) + 1)))?;
    Some((Path::from_wire(descriptor, bytes).ok()?, rest))
}

// The site learns a digest, scope and expiry. It has neither the sender
// journal nor the key that opens the report. Never use the test oracle to
// supply the report ID, text or sender clock.
pub(super) fn parse_offer(raw: &[u8]) -> Option<(Offer, Path, [u8; 12])> {
    let (fields, route) = if let Some(pair) = extract_cold(raw) {
        pair
    } else {
        let payload = directed(raw)?;
        let msg = body(&payload, 2)?;
        let (back, sealed) = split_path(&msg[32..])?;
        ([&msg[..32], sealed].concat(), back)
    };
    if fields.len() != 32 + OBJECT {
        return None;
    }
    let token: [u8; 12] = fields[18..30].try_into().ok()?;
    let deadline = u64::from(u32::from_le_bytes(token[..4].try_into().ok()?));
    let bytes = fields[32..].to_vec();
    let digest = reference(&bytes);
    let binding = Binding {
        policy: None,
        site: east().name,
        generation: east().generation,
        period: 8,
        service: "protected".into(),
        report: digest.clone(),
        object: digest,
        request: hex(&token),
    };
    Some((
        Offer {
            binding,
            bytes,
            started: deadline.checked_sub(WINDOW)?,
            deadline,
        },
        route,
        token,
    ))
}

fn direct(route: &Path, fields: &[u8]) -> Vec<u8> {
    let raw = packet(false, route.clone(), fields)
        .encode()
        .unwrap()
        .to_vec();
    assert!(raw.len() <= RAW);
    raw
}

fn deposit(dir: &std::path::Path, raw: &[u8], now: u64, cut: Cut) -> io::Result<Option<Vec<u8>>> {
    let Some((offer, route, token)) = parse_offer(raw) else {
        return Ok(None);
    };
    let mut disk = Store::<Depot>::open(dir)?;
    let outcome = disk.update(cut, |s| s.admit("Alice", &offer, Some(now)))?;
    Ok(answer(&offer, &route, token, outcome, false))
}

fn answer(
    offer: &Offer,
    route: &Path,
    token: [u8; 12],
    outcome: Result<Receipt, Refusal>,
    second: bool,
) -> Option<Vec<u8>> {
    let (code, seconds) = match outcome {
        Ok(r) => (
            if second { 3u16 } else { 1u16 },
            u32::try_from(r.remaining).unwrap(),
        ),
        Err(Refusal::Full) => (2, 0),
        Err(_) => return None,
    };
    let digest = Sha256::digest(&offer.bytes);
    let mut fields = header(3, 0);
    fields[18..30].copy_from_slice(&token);
    fields.extend_from_slice(&east().generation.to_le_bytes());
    fields.extend_from_slice(&digest[..16]);
    fields.extend_from_slice(&seconds.to_le_bytes());
    fields.extend_from_slice(&code.to_le_bytes());
    fields.extend(path_field(&route.reversed()));
    let reply = signed(fields, b"handover-receipt/v1", &digest);
    Some(direct(route, &reply))
}

fn proof<'a>(
    data: &'a [u8],
    domain: &[u8],
    subject: &[u8],
    pinned: &VerifyingKey,
) -> Option<&'a [u8]> {
    let (fields, sig) = data.split_at_checked(data.len().checked_sub(64)?)?;
    let signature = Signature::from_slice(sig).ok()?;
    pinned
        .verify_strict(&[domain, fields, subject].concat(), &signature)
        .ok()?;
    Some(fields)
}

fn verify_answer(
    raw: &[u8],
    sent: &Offer,
    pinned: &VerifyingKey,
) -> Option<Result<Receipt, Refusal>> {
    let wire = directed(raw)?;
    let digest = Sha256::digest(&sent.bytes);
    let fields = proof(&wire, b"handover-receipt/v1", &digest, pinned)?;
    let mut expected = header(3, 0);
    expected[18..30].copy_from_slice(&request(sent));
    expected.extend_from_slice(&sent.binding.generation.to_le_bytes());
    expected.extend_from_slice(&digest[..16]);
    if !fields.starts_with(&expected)
        || sent.binding.site != east().name
        || sent.binding.period != 8
        || sent.binding.service != "protected"
        || sent.binding.object != reference(&sent.bytes)
    {
        return None;
    }
    let seconds = u32::from_le_bytes(fields.get(56..60)?.try_into().ok()?) as u64;
    let outcome = u16::from_le_bytes(fields.get(60..62)?.try_into().ok()?);
    let (_, rest) = split_path(&fields[62..])?;
    if !rest.is_empty() {
        return None;
    }
    match (outcome, seconds) {
        (1 | 3, 1..=TERM) => Some(Ok(Receipt {
            binding: sent.binding.clone(),
            remaining: seconds,
        })),
        (2, 0) => Some(Err(Refusal::Full)),
        _ => None,
    }
}

fn member_open(bytes: &[u8]) -> Option<(String, String)> {
    if bytes.len() != OBJECT {
        return None;
    }
    let aad = [b"handover-object/v1".as_slice(), SCOPE].concat();
    let clear = ChaCha20Poly1305::new((&MEMBER).into())
        .decrypt(
            (&bytes[..12]).into(),
            Payload {
                msg: &bytes[12..],
                aad: &aad,
            },
        )
        .ok()?;
    if &clear[..6] != b"stream"
        || clear[28..32] != 8u32.to_le_bytes()
        || !(1..=32).contains(&clear[32])
        || !clear[6..12].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let stream = std::str::from_utf8(&clear[6..12])
        .ok()?
        .parse::<u64>()
        .ok()?;
    let seq = u64::from_le_bytes(clear[12..20].try_into().ok()?);
    let end = 33 + usize::from(clear[32]);
    if clear[end..].iter().any(|&b| b != 0) {
        return None;
    }
    let text = String::from_utf8(clear[33..end].to_vec()).ok()?;
    Some((format!("{stream}-{seq}"), text))
}

// The one-entry profile refuses ambiguity. No member plaintext or cached
// result is carried between the two simulated visits.
fn history(dir: &std::path::Path, raw: &[u8]) -> Option<Vec<u8>> {
    let payload = directed(raw)?;
    let kind = *payload.get(1)?;
    let request = body(&payload, kind)?;
    let (back, query) = split_path(&request[32..])?;
    let store = Store::<Depot>::open(dir).ok()?.read().ok()?;
    let page = store.snapshot("Bob", 8).ok()?;
    let [record] = page.records.as_slice() else {
        return None;
    };
    let digest = Sha256::digest(&record.bytes);
    let mut reply = header(
        match kind {
            5 => 6,
            7 => 8,
            _ => return None,
        },
        0,
    );
    reply[18..30].copy_from_slice(&request[18..30]);
    let data = match kind {
        5 => {
            if query
                != [
                    east().generation.to_le_bytes().as_slice(),
                    &0u32.to_le_bytes(),
                ]
                .concat()
            {
                return None;
            }
            reply.extend_from_slice(&page.site.generation.to_le_bytes());
            reply.extend_from_slice(&u32::try_from(record.position).ok()?.to_le_bytes());
            reply.extend_from_slice(&u32::try_from(page.through).ok()?.to_le_bytes());
            reply.push(1);
            reply.extend_from_slice(&digest[..16]);
            signed(reply, b"handover-page/v1", &[])
        }
        7 if query == &digest[..16] => {
            reply.extend_from_slice(&record.bytes);
            admitted(reply)
        }
        _ => return None,
    };
    Some(direct(&back, &data))
}

fn visit(depot: &std::path::Path, reader: &std::path::Path, pinned: &VerifyingKey) {
    let path = path(3, 2);
    let return_path = path_field(&path.reversed());
    let mut radio = Line::new(&path, true);
    let mut exchange = |request: Vec<u8>| {
        let inbound = radio.send(false, &direct(&path, &admitted(request)));
        assert_eq!(inbound.len(), 1);
        let answer = history(depot, &inbound[0]).unwrap();
        let outbound = radio.send(true, &answer);
        assert_eq!(outbound.len(), 1);
        directed(&outbound[0]).unwrap()
    };
    let mut list = header(5, 4);
    list.extend(&return_path);
    list.extend_from_slice(&east().generation.to_le_bytes());
    list.extend_from_slice(&0u32.to_le_bytes());
    let wire = exchange(list);
    let page = proof(&wire, b"handover-page/v1", &[], pinned).unwrap();
    assert_eq!(page.len(), 65);
    assert!(page.starts_with(&header(6, 4)));
    assert_eq!(page[32..40], east().generation.to_le_bytes());
    let position = u32::from_le_bytes(page[40..44].try_into().unwrap());
    let through = u32::from_le_bytes(page[44..48].try_into().unwrap());
    assert_eq!((position, through, page[48]), (1, 1, 1));
    let mut fetch = header(7, 5);
    fetch.extend(return_path);
    fetch.extend(&page[49..65]);
    let message = exchange(fetch);
    let data = body(&message, 8).unwrap();
    assert!(data.starts_with(&header(8, 5)));
    let bytes = &data[32..];
    assert_eq!(Sha256::digest(bytes)[..16], page[49..65]);
    let (report, _) = member_open(bytes).unwrap();
    let snapshot = Snapshot {
        policy: None,
        site: east(),
        period: 8,
        through: u64::from(through),
        expired_through: 0,
        records: vec![Record {
            report,
            bytes: bytes.to_vec(),
            position: u64::from(position),
        }],
    };
    assert!(
        Store::<Reader>::open(reader)
            .unwrap()
            .update(Cut::None, |s| s.read(&east(), 8, &snapshot, member_open))
            .unwrap()
    );
}

// Persist the correlation and the actual verified site bytes in the same
// replacement as the reference state. No live caller memory needed to match.
#[derive(serde::Serialize, serde::Deserialize)]
struct Journal {
    model: Sender,
    offers: Vec<Offer>,
    answers: Vec<Vec<u8>>,
    last_contact: Option<u64>,
}

impl Journal {
    fn reserve(&mut self, now: u64, cold: bool, wait: u64) -> Option<Offer> {
        let offer = self.model.reserve_via(
            PRESS,
            &east(),
            Some(now),
            if cold {
                Via::ScopedFlood
            } else {
                Via::Directed
            },
            wait,
        )?;
        self.offers.push(offer.clone());
        Some(offer)
    }

    fn observe(
        &mut self,
        raw: &[u8],
        key: &VerifyingKey,
        now: u64,
    ) -> Option<Result<Assessment, Refusal>> {
        let mut candidates = self
            .offers
            .iter()
            .filter_map(|sent| verify_answer(raw, sent, key).map(|answer| (sent, answer)));
        let (sent, answer) = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        let result = match answer {
            Ok(receipt) => {
                let result = self.model.observe(PRESS, &east(), Some(now), true, receipt);
                if result.0 == Decision::Unmatched {
                    return None;
                }
                Ok(result)
            }
            Err(reason) => {
                self.model.refuse(PRESS, &sent.binding, reason);
                Err(reason)
            }
        };
        if !self.answers.iter().any(|b| b == raw) {
            self.answers.push(raw.to_vec());
        }
        Some(result)
    }
}

struct Stations(PathBuf);

impl Stations {
    fn new(label: &str, slots: usize) -> Self {
        let parent =
            std::env::temp_dir().join(format!("handover-visit-{}-{label}", std::process::id()));
        fs::create_dir(&parent).unwrap();
        for name in ["sender", "east", "reader"] {
            fs::create_dir(parent.join(name)).unwrap();
        }
        let mut sender = Sender::new("Alice".into(), 7, access());
        let sealed = object(TEXT).unwrap();
        assert_eq!(
            sender.submit(PRESS, TEXT, &sealed, east(), START).unwrap(),
            "7-1"
        );
        Store::create(
            &parent.join("sender"),
            Journal {
                model: sender,
                offers: Vec::new(),
                answers: Vec::new(),
                last_contact: None,
            },
        )
        .unwrap();
        Store::create(&parent.join("east"), Depot::new(east(), access(), slots)).unwrap();
        Store::create(&parent.join("reader"), Reader::default()).unwrap();
        Self(parent)
    }

    fn sender(&self) -> Store<Journal> {
        Store::open(&self.0.join("sender")).unwrap()
    }
    fn depot(&self) -> PathBuf {
        self.0.join("east")
    }
}

impl Drop for Stations {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cold_offer_lost_reply_direct_retry_and_late_read() {
    let stations = Stations::new("retry", 1);
    let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let path = path(3, 2);
    let mut line = Line::new(&path, true);
    let first = stations
        .sender()
        .update(Cut::None, |s| s.reserve(START, true, 60))
        .unwrap()
        .unwrap();
    let sent = make_offer(&first, &path, true);
    let input = line.send(false, &sent);
    assert_eq!(input.len(), 1);
    let reply = deposit(&stations.depot(), &input[0], START + 30, Cut::None)
        .unwrap()
        .unwrap();
    line.sim.link(line.right, line.last, LinkCfg::lossy(1.0));
    assert!(line.send(true, &reply).is_empty());
    let state = stations.sender().read().unwrap();
    assert_eq!(
        state.model.view(PRESS, &east(), Some(START + 60)),
        Some(View::Unconfirmed)
    );
    assert_eq!(state.model.task(PRESS).unwrap().evidence_count(), 0);

    // A separately provisioned route permits one directed retry. Silence
    // does not imply that a route exists or that a report has arrived.
    let second = stations
        .sender()
        .update(Cut::None, |s| s.reserve(START + 60, false, 60))
        .unwrap()
        .unwrap();
    let input = line.send(false, &make_offer(&second, &path, false));
    assert_eq!(input.len(), 1);
    let response = deposit(&stations.depot(), &input[0], START + 90, Cut::None)
        .unwrap()
        .unwrap();
    line.sim.link(line.right, line.last, LinkCfg::perfect());
    let received = line.send(true, &response);
    assert_eq!(received.len(), 1);
    let raw = &received[0];
    assert!(verify_answer(raw, &first, &pinned).is_none());
    let other = SigningKey::from_bytes(&MEMBER).verifying_key();
    assert!(verify_answer(raw, &second, &other).is_none());
    for len in 0..raw.len() {
        assert!(verify_answer(&raw[..len], &second, &pinned).is_none());
    }
    let receipt = verify_answer(raw, &second, &pinned).unwrap().unwrap();
    assert_eq!(receipt.remaining, TERM - 60);
    let when = Some(START + 120);
    drop(first);
    drop(second);
    assert!(
        stations
            .sender()
            .update(Cut::BeforeRename, |s| s.observe(raw, &pinned, START + 120))
            .is_err()
    );
    let prior = stations.sender().read().unwrap();
    assert!(prior.answers.is_empty());
    assert_eq!(
        prior.model.view(PRESS, &east(), when),
        Some(View::Unconfirmed)
    );
    let assessment = stations
        .sender()
        .update(Cut::None, |s| s.observe(raw, &pinned, START + 120))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(assessment.0, Decision::Satisfied);
    assert_eq!(assessment.1, Some(START + TERM - 120));
    let state = stations.sender().read().unwrap();
    assert_eq!(
        state.model.view(PRESS, &east(), when),
        Some(View::Protected(START + TERM - 120))
    );
    assert_eq!(state.model.task(PRESS).unwrap().original(), TEXT);
    assert_eq!(state.model.task(PRESS).unwrap().spent(), 2);
    assert_eq!(state.answers.len(), 1);
    assert!(
        verify_answer(&state.answers[0], &state.offers[1], &pinned)
            .unwrap()
            .is_ok()
    );
    let replay = stations
        .sender()
        .update(Cut::None, |s| s.observe(raw, &pinned, START + 600))
        .unwrap();
    assert_eq!(replay, Some(Ok(assessment)));
    assert_eq!(stations.sender().read().unwrap().answers.len(), 1);
    assert_eq!(
        Store::<Depot>::open(&stations.depot())
            .unwrap()
            .read()
            .unwrap()
            .count(),
        1
    );

    drop(line);
    drop(state);
    fs::rename(stations.0.join("sender"), stations.0.join("offline")).unwrap();
    // Advance the site's clock ten hours. Reopen before a new station visits.
    Store::<Depot>::open(&stations.depot())
        .unwrap()
        .update(Cut::None, |d| d.compact(Some(START + 36000)))
        .unwrap()
        .unwrap();
    let reader = stations.0.join("reader");
    visit(&stations.depot(), &reader, &pinned);
    let recovered = Store::<Reader>::open(&reader).unwrap().read().unwrap();
    assert_eq!(recovered.cursor(), 1);
    assert_eq!(recovered.history().len(), 1);
    assert_eq!(recovered.history()["7-1"], TEXT);
}

#[test]
fn signed_refusal_and_failed_write_are_different_observations() {
    let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    for (name, slots, cut) in [("full", 0, Cut::None), ("torn", 1, Cut::PartialWrite)] {
        let s = Stations::new(name, slots);
        let route = path(1, 1);
        let mut line = Line::new(&route, true);
        let first = s
            .sender()
            .update(Cut::None, |a| a.reserve(START, true, 60))
            .unwrap()
            .unwrap();
        let inbound = line.send(false, &make_offer(&first, &route, true));
        assert_eq!(inbound.len(), 1);
        let packet = &inbound[0];
        for end in 0..packet.len() {
            assert!(parse_offer(&packet[..end]).is_none());
        }
        let outcome = deposit(&s.depot(), packet, START + 30, cut);
        let expected = if slots == 0 {
            let replies = line.send(true, &outcome.unwrap().unwrap());
            let result = s
                .sender()
                .update(Cut::None, |a| a.observe(&replies[0], &pinned, START + 60))
                .unwrap();
            assert_eq!(result, Some(Err(Refusal::Full)));
            View::Refused(Refusal::Full)
        } else {
            assert!(outcome.is_err());
            View::Unconfirmed
        };
        let state = s.sender().read().unwrap();
        assert_eq!(
            state.model.view(PRESS, &east(), Some(START + 60)),
            Some(expected)
        );
        assert_eq!(state.model.task(PRESS).unwrap().original(), TEXT);
        assert_eq!(
            Store::<Depot>::open(&s.depot())
                .unwrap()
                .read()
                .unwrap()
                .count(),
            0
        );
    }
}

#[path = "journey/deadlines.rs"]
mod deadlines;

#[path = "journey/returns.rs"]
mod returns;

#[path = "journey/inventory.rs"]
mod inventory;

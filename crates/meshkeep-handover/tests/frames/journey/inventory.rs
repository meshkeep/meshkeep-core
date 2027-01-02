//! One digest per signed page. A reader needs the complete sealed object
//! before it can turn that digest into a checked position.
use super::*;
use meshkeep_handover::depot::Page;

const DOMAIN: &[u8] = b"handover-window/v1";
const LIST: u8 = 9;
const PAGE: u8 = 10;
const FETCH: u8 = 11;
const DATA: u8 = 12;

// Distinct public fixture inputs for each (author, sequence) pair.
// The host test never assigns a second text to the same pair.
fn report(stream: u32, seq: u64, text: &str) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&stream.to_le_bytes());
    nonce[4..].copy_from_slice(&seq.to_le_bytes());
    sealed_report(stream, seq, text, nonce).unwrap()
}

#[derive(Clone, Copy, Debug)]
struct Query {
    reader: u32,
    serial: u64,
    after: u32,
    boundary: Option<u32>,
}

impl Query {
    fn fields(self, kind: u8) -> Vec<u8> {
        let mut fields = header(kind, 0);
        fields[18..22].copy_from_slice(&self.reader.to_le_bytes());
        fields[22..30].copy_from_slice(&self.serial.to_le_bytes());
        fields
    }

    fn route(self, kind: u8, path: &Path) -> Vec<u8> {
        let mut fields = self.fields(kind);
        fields.extend(path_field(&path.reversed()));
        fields.extend(east().generation.to_le_bytes());
        fields
    }

    fn list(self, path: &Path) -> Vec<u8> {
        let mut fields = self.route(LIST, path);
        fields.extend(self.after.to_le_bytes());
        if let Some(last) = self.boundary {
            fields.extend(last.to_le_bytes());
        }
        direct(path, &admitted(fields))
    }

    fn verify(self, raw: &[u8], key: &VerifyingKey) -> Option<Window> {
        let input = directed(raw)?;
        let fields = proof(&input, DOMAIN, &[], key)?;
        if !fields.starts_with(&self.fields(PAGE))
            || fields.get(32..40)? != east().generation.to_le_bytes()
        {
            return None;
        }
        let after = number(fields.get(40..44)?)?;
        let through = number(fields.get(44..48)?)?;
        let expired = number(fields.get(48..52)?)?;
        if after != self.after
            || self.boundary.is_some_and(|v| v != through)
            || expired > through
            || after > through
        {
            return None;
        }
        let checked = after.max(expired);
        let digest = match fields.get(52..)? {
            [0] if checked == through => None,
            [1, tail @ ..] if checked < through => Some(tail.try_into().ok()?),
            _ => return None,
        };
        Some(Window {
            query: self,
            through,
            expired,
            digest,
        })
    }
}

fn number(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

struct Window {
    query: Query,
    through: u32,
    expired: u32,
    digest: Option<[u8; 32]>,
}

impl Window {
    fn position(&self) -> Option<u32> {
        self.query.after.max(self.expired).checked_add(1)
    }

    fn fetch(&self, path: &Path) -> Option<Vec<u8>> {
        let mut fields = self.query.route(FETCH, path);
        fields.extend(self.position()?.to_le_bytes());
        fields.extend(self.digest?);
        Some(direct(path, &admitted(fields)))
    }

    fn complete(&self, raw: Option<&[u8]>) -> Option<Page> {
        let mut records = vec![];
        match (self.digest, raw) {
            (Some(expected), Some(raw)) => {
                let packet = directed(raw)?;
                let data = body(&packet, DATA)?;
                let bytes = data.strip_prefix(self.query.fields(DATA).as_slice())?;
                if reference(bytes) != hex(&expected) {
                    return None;
                }
                let (report, _) = member_open(bytes)?;
                records.push(Record {
                    position: self.position()?.into(),
                    report,
                    bytes: bytes.to_vec(),
                });
            }
            (None, None) => {}
            _ => return None,
        }
        Some(Page {
            after: self.query.after.into(),
            inventory: Snapshot {
                policy: None,
                site: east(),
                period: 8,
                through: self.through.into(),
                expired_through: self.expired.into(),
                records,
            },
        })
    }
}

// The test provisions one reading role. Neither discovery nor the member
// decryption key is an input to the depot.
fn respond(site: &Depot, raw: &[u8]) -> Option<Vec<u8>> {
    let payload = directed(raw)?;
    let kind = *payload.get(1)?;
    let msg = body(&payload, kind)?;
    let (back, rest) = split_path(&msg[32..])?;
    if site.generation() != &east() {
        return None;
    }
    let query = rest.strip_prefix(&east().generation.to_le_bytes())?;
    let mut fields = header(
        match kind {
            LIST => PAGE,
            FETCH => DATA,
            _ => return None,
        },
        0,
    );
    fields[18..30].copy_from_slice(&msg[18..30]);
    let result = match kind {
        LIST => {
            let (first, end) = query.split_at_checked(4)?;
            let after = number(first)?;
            let bound = if end.is_empty() {
                None
            } else {
                Some(number(end)?.into())
            };
            let page = site.page("Bob", 8, after.into(), bound, 1).ok()?.inventory;
            fields.extend(page.site.generation.to_le_bytes());
            fields.extend(first);
            fields.extend(u32::try_from(page.through).ok()?.to_le_bytes());
            fields.extend(u32::try_from(page.expired_through).ok()?.to_le_bytes());
            match page.records.as_slice() {
                [] if page.through == page.expired_through.max(after.into()) => fields.push(0),
                [record] if record.position == page.expired_through.max(after.into()) + 1 => {
                    fields.push(1);
                    fields.extend(Sha256::digest(&record.bytes));
                }
                _ => return None,
            }
            signed(fields, DOMAIN, &[])
        }
        FETCH => {
            let (pos, digest) = query.split_at_checked(4)?;
            let position = u64::from(number(pos)?);
            let page = site
                .page("Bob", 8, position.checked_sub(1)?, Some(position), 1)
                .ok()?;
            let record = page.inventory.records.first()?;
            if record.position != position
                || record.bytes.len() != OBJECT
                || digest != &Sha256::digest(&record.bytes)[..]
            {
                return None;
            }
            fields.extend(&record.bytes);
            admitted(fields)
        }
        _ => return None,
    };
    Some(direct(&back, &result))
}

const GATE: &str = "Gate shut";
const BRIDGE: &str = "Bridge clear";
const WATER: &str = "Water at 51°N";

fn author(stream: u64) -> Sender {
    Sender::new("Alice".into(), stream, access())
}

fn write_report(
    stations: &Stations,
    line: &mut Line,
    path: &Path,
    sender: &mut Sender,
    seq: u64,
    stream: u32,
    text: &str,
) {
    let sealed = report(stream, seq, text);
    let id = format!("{stream}-{seq}");
    let start = START + line.sim.now() / 1000;
    assert_eq!(
        sender.submit(&id, text, &sealed, east(), start).unwrap(),
        id
    );
    let offer = sender.reserve(&id, &east(), Some(start)).unwrap();
    let incoming = line.send(false, &make_offer(&offer, path, false));
    let reply = deposit(&stations.depot(), &incoming[0], start + 30, Cut::None)
        .unwrap()
        .unwrap();
    let outgoing = line.send(true, &reply);
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let receipt = verify_answer(&outgoing[0], &offer, &key).unwrap().unwrap();
    assert_eq!(
        sender
            .observe(&id, &east(), Some(start + 60), true, receipt)
            .0,
        Decision::Satisfied
    );
}

fn exchange(stations: &Stations, line: &mut Line, request: &[u8]) -> Option<Vec<u8>> {
    let inbound = line.send(false, request);
    let site = Store::<Depot>::open(&stations.depot()).ok()?.read().ok()?;
    let response = respond(&site, inbound.first()?)?;
    line.send(true, &response).into_iter().next()
}

fn window(stations: &Stations, line: &mut Line, path: &Path, query: Query) -> Window {
    let raw = exchange(stations, line, &query.list(path)).unwrap();
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let stale = Query {
        serial: query.serial + 1,
        ..query
    };
    assert!(stale.verify(&raw, &key).is_none());
    query.verify(&raw, &key).unwrap()
}

fn read(stations: &Stations, page: &Page, cut: Cut) -> io::Result<bool> {
    Store::<Reader>::open(&stations.0.join("reader"))?
        .update(cut, |s| s.read_page(&east(), 8, page, member_open))
}

fn reopen(stations: &Stations) -> Reader {
    Store::<Reader>::open(&stations.0.join("reader"))
        .unwrap()
        .read()
        .unwrap()
}

#[test]
fn two_streams_and_a_later_write_over_two_repeaters() {
    let stations = Stations::new("two-streams", 3);
    let path = path(3, 2);
    let mut radio = Line::new(&path, true);
    let mut a = author(17);
    let mut b = author(18);
    write_report(&stations, &mut radio, &path, &mut a, 1, 17, GATE);
    write_report(&stations, &mut radio, &path, &mut b, 1, 18, BRIDGE);
    drop(b);
    let query = Query {
        reader: 1,
        serial: 1,
        after: 0,
        boundary: None,
    };
    let first = window(&stations, &mut radio, &path, query);
    assert_eq!(first.through, 2);
    let data = exchange(&stations, &mut radio, &first.fetch(&path).unwrap()).unwrap();
    let page = first.complete(Some(&data)).unwrap();
    assert!(read(&stations, &page, Cut::None).unwrap());
    assert_eq!(reopen(&stations).pending(), Some((2, 2)));
    write_report(&stations, &mut radio, &path, &mut a, 2, 17, WATER);
    drop(a);
    let second = window(
        &stations,
        &mut radio,
        &path,
        Query {
            serial: 2,
            after: 1,
            boundary: Some(2),
            ..query
        },
    );
    assert!(second.complete(Some(&data)).is_none());
    let data = exchange(&stations, &mut radio, &second.fetch(&path).unwrap()).unwrap();
    let page = second.complete(Some(&data)).unwrap();
    assert!(read(&stations, &page, Cut::PartialWrite).is_err());
    assert_eq!(reopen(&stations).cursor(), 1);
    assert!(read(&stations, &page, Cut::None).unwrap());
    assert_eq!(reopen(&stations).pending(), None);
    assert_eq!(reopen(&stations).history().len(), 2);
    let third = window(
        &stations,
        &mut radio,
        &path,
        Query {
            serial: 3,
            after: 2,
            ..query
        },
    );
    let data = exchange(&stations, &mut radio, &third.fetch(&path).unwrap()).unwrap();
    assert!(read(&stations, &third.complete(Some(&data)).unwrap(), Cut::None).unwrap());
    let history = reopen(&stations);
    assert_eq!(history.history()["17-1"], GATE);
    assert_eq!(history.history()["18-1"], BRIDGE);
    assert_eq!(history.history()["17-2"], WATER);
    assert_eq!(history.cursor(), 3);
    assert!(history.expired_unread().is_empty());
    let empty = window(
        &stations,
        &mut radio,
        &path,
        Query {
            serial: 4,
            after: 3,
            ..query
        },
    );
    assert!(empty.fetch(&path).is_none());
    assert!(read(&stations, &empty.complete(None).unwrap(), Cut::None).unwrap());
}

#[test]
fn expiration_after_list_needs_a_fresh_signed_inventory() {
    let stations = Stations::new("expired-during-fetch", 1);
    let path = path(3, 2);
    let mut line = Line::new(&path, true);
    write_report(&stations, &mut line, &path, &mut author(17), 1, 17, GATE);
    let q = Query {
        reader: 2,
        serial: 1,
        after: 0,
        boundary: None,
    };
    let first = window(&stations, &mut line, &path, q);
    line.sim.run_for(TERM * 1000).unwrap();
    Store::<Depot>::open(&stations.depot())
        .unwrap()
        .update(Cut::None, |d| d.compact(Some(START + TERM + 120)))
        .unwrap()
        .unwrap();
    assert!(exchange(&stations, &mut line, &first.fetch(&path).unwrap()).is_none());
    assert!(first.complete(None).is_none());
    assert_eq!(reopen(&stations).cursor(), 0);
    let next = window(&stations, &mut line, &path, Query { serial: 2, ..q });
    assert!(next.fetch(&path).is_none());
    assert!(read(&stations, &next.complete(None).unwrap(), Cut::None).unwrap());
    assert_eq!(reopen(&stations).expired_unread(), &[(1, 1)]);
    assert!(reopen(&stations).history().is_empty());
}

#[test]
fn signed_continuation_fixture() {
    let stations = Stations::new("read-vector", 2);
    let path = path(3, 2);
    let mut radio = Line::new(&path, true);
    let mut a = author(17);
    write_report(&stations, &mut radio, &path, &mut a, 1, 17, GATE);
    write_report(&stations, &mut radio, &path, &mut a, 2, 17, WATER);
    drop(a);
    let query = Query {
        reader: 3,
        serial: 21,
        after: 1,
        boundary: Some(2),
    };
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let site = Store::<Depot>::open(&stations.depot())
        .unwrap()
        .read()
        .unwrap();
    let list = query.list(&path);
    let page = respond(&site, &radio.send(false, &list)[0]).unwrap();
    let delivered = radio.send(true, &page);
    let raw = &delivered[0];
    let window = query.verify(raw, &key).unwrap();
    for i in 0..raw.len() {
        assert!(query.verify(&raw[..i], &key).is_none());
    }
    let mut forged = raw.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(query.verify(&forged, &key).is_none());
    assert!(
        Query {
            boundary: Some(3),
            ..query
        }
        .verify(raw, &key)
        .is_none()
    );
    let fetch = window.fetch(&path).unwrap();
    let data = respond(&site, &radio.send(false, &fetch)[0]).unwrap();
    let delivered = radio.send(true, &data);
    let record = window.complete(Some(&delivered[0])).unwrap();
    assert_eq!(record.inventory.records[0].report, "17-2");
    // A valid admission tag alone does not select the signed inventory object.
    let mut fields = query.fields(DATA);
    fields.extend(report(17, 1, GATE));
    let wrong = direct(&Path::empty(3), &admitted(fields));
    assert!(window.complete(Some(&wrong)).is_none());
    assert_eq!(
        [list.len(), page.len(), fetch.len(), data.len()],
        [79, 157, 107, 149]
    );
    let fixture =
        json!({"list":hex(&list),"page":hex(&page),"fetch":hex(&fetch),"data":hex(&data)});
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/continuation.json");
    let encoded = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    if std::env::var_os("WRITE_HANDOVER_CONTINUATION").is_some() {
        fs::write(&file, &encoded).unwrap();
    }
    assert_eq!(fs::read_to_string(file).unwrap(), encoded);
}

#[path = "inventory/sharing.rs"]
mod sharing;

//! First later-reader journey for the signed single-report profile.
//! Each step crosses the line as bytes and the sender directory is offline.
use super::*;
use meshkeep_handover::store::Governed;
use serde::{Deserialize, Serialize};

const LIST: u8 = 9;
const PAGE: u8 = 10;
const FETCH: u8 = 11;
const DATA: u8 = 8;
const READER_KEY: [u8; 32] = [25; 32];
const PAGE_DOMAIN: &[u8] = b"handover-signed-period-page/1\0";

#[derive(Serialize, Deserialize)]
struct Visitor {
    scope: Checkpoint,
    membership: Membership,
    reader: Reader,
    serial: u64,
    phase: Phase,
}

#[derive(Serialize, Deserialize)]
enum Phase {
    New,
    Listing,
    Fetching([u8; 32]),
    Complete,
}

impl Governed for Visitor {
    fn policy(&self) -> &Membership {
        &self.membership
    }
}

fn reader_tag(serial: u64) -> [u8; 12] {
    let mut tag = [0; 12];
    tag[..4].copy_from_slice(&11u32.to_be_bytes());
    tag[4..].copy_from_slice(&serial.to_be_bytes());
    tag
}

fn protect(mut data: Vec<u8>, pin: Checkpoint) -> Vec<u8> {
    let tag = mac(&READER_KEY, &admission(&data, pin));
    data.extend(&tag[..16]);
    data
}

fn checked(raw: &[u8], pin: Checkpoint) -> Option<Vec<u8>> {
    let wire = directed(raw)?;
    let (body, tag) = wire.split_at_checked(wire.len().checked_sub(16)?)?;
    tag_ok(&READER_KEY, &admission(body, pin), tag)?;
    Some(body.to_vec())
}

impl Visitor {
    fn request(&mut self, route: &Path, pin: Checkpoint) -> Option<Vec<u8>> {
        if self.scope != pin
            || self.membership.checkpoint() != Some(pin)
            || !self.membership.allows(&member(11), pin.version)
            || route.hops() > 2
        {
            return None;
        }
        let (kind, position) = match self.phase {
            Phase::New | Phase::Listing => (LIST, 0u32),
            Phase::Fetching(_) => (FETCH, 1),
            Phase::Complete => return None,
        };
        self.serial = self.serial.checked_add(1)?;
        let mut fields = prefix(kind, &reader_tag(self.serial), pin);
        fields.extend(path_field(&route.reversed()));
        fields.extend(east().generation.to_le_bytes());
        fields.extend(position.to_le_bytes());
        if let Phase::Fetching(digest) = self.phase {
            fields.extend(digest);
        } else {
            self.phase = Phase::Listing;
        }
        Some(direct(route, &protect(fields, pin)))
    }

    fn page(&mut self, raw: &[u8], key: &VerifyingKey) -> Option<()> {
        if !matches!(self.phase, Phase::Listing) {
            return None;
        }
        let pin = self.membership.checkpoint()?;
        if pin != self.scope {
            return None;
        }
        let payload = directed(raw)?;
        let fields = proof(&payload, PAGE_DOMAIN, &page_subject(pin), key)?;
        // Only the first position of an exactly one-report inventory.
        let expected = page_header(&reader_tag(self.serial), pin);
        let digest = fields.strip_prefix(expected.as_slice())?.try_into().ok()?;
        if !self.reader.begin(&east(), pin, 1) {
            return None;
        }
        self.phase = Phase::Fetching(digest);
        Some(())
    }

    fn apply(&mut self, raw: &[u8], distribution: &Distribution) -> Option<()> {
        let Phase::Fetching(digest) = self.phase else {
            return None;
        };
        let pin = self.membership.checkpoint()?;
        if pin != self.scope {
            return None;
        }
        let content = distribution.grant(&self.membership, &member(11))?;
        let msg = checked(raw, pin)?;
        let fields = prefix(DATA, &reader_tag(self.serial), pin);
        let sealed = msg.strip_prefix(fields.as_slice())?;
        if sealed.len() != OBJECT || Sha256::digest(sealed)[..] != digest {
            return None;
        }
        let (report, _) = content.open(sealed)?;
        let snapshot = Snapshot {
            policy: Some(pin.digest),
            site: east(),
            period: pin.version,
            through: 1,
            expired_through: 0,
            records: vec![Record {
                position: 1,
                report,
                bytes: sealed.to_vec(),
            }],
        };
        if !self
            .reader
            .read(&east(), pin.version, &snapshot, |b| content.open(b))
        {
            return None;
        }
        self.phase = Phase::Complete;
        Some(())
    }
}

fn page_subject(pin: Checkpoint) -> Vec<u8> {
    [&pin.digest[..], &pin.version.to_le_bytes()].concat()
}

fn page_header(tag: &[u8], pin: Checkpoint) -> Vec<u8> {
    let mut fields = prefix(PAGE, tag, pin);
    fields.extend(east().generation.to_le_bytes());
    fields.extend(0u32.to_le_bytes());
    fields.extend(1u32.to_le_bytes());
    fields.extend(0u32.to_le_bytes());
    fields.push(1);
    fields
}

fn respond(site: &Depot, raw: &[u8]) -> Option<Vec<u8>> {
    let pin = site.membership().checkpoint()?;
    if site.generation() != &east() {
        return None;
    }
    let msg = checked(raw, pin)?;
    let kind = *msg.get(1)?;
    let tag = msg.get(18..30)?;
    if tag[..4] != 11u32.to_be_bytes() || !msg.starts_with(&prefix(kind, tag, pin)) {
        return None;
    }
    let (back, tail) = split_path(&msg[32..])?;
    let query = tail.strip_prefix(&east().generation.to_le_bytes())?;
    let inventory = site.snapshot(&member(11), pin).ok()?;
    let [record] = inventory.records.as_slice() else {
        return None;
    };
    if inventory.through != 1
        || inventory.expired_through != 0
        || record.position != 1
        || record.bytes.len() != OBJECT
    {
        return None;
    }
    let digest = Sha256::digest(&record.bytes);
    let reply = match kind {
        LIST if query == 0u32.to_le_bytes() => {
            let mut fields = page_header(tag, pin);
            fields.extend(digest);
            signed(fields, PAGE_DOMAIN, &page_subject(pin))
        }
        FETCH if query.strip_prefix(&1u32.to_le_bytes())? == &digest[..] => {
            let mut fields = prefix(DATA, tag, pin);
            fields.extend(&record.bytes);
            protect(fields, pin)
        }
        _ => return None,
    };
    Some(direct(&back, &reply))
}

struct Visit {
    root: Pair,
    site: EastDisk,
    station: PathBuf,
    witness: PathBuf,
    line: Line,
    route: Path,
}

impl Visit {
    fn start(label: &str, width: u8, hops: u8) -> Self {
        let root = Pair::new(label, 7);
        let site = EastDisk::new(&root, 1);
        let route = path(width, hops);
        let mut line = Line::new(&route, true);
        let offer = first_packet(&root, width);
        let heard = line.send(false, &offer);
        let answer = receive(&mut site.open(), &heard[0], START + 30, Cuts::default())
            .unwrap()
            .unwrap();
        let replies = line.send(true, &answer);
        let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
        assert_eq!(
            accept(&mut root.open(), &replies[0], START + 60, &key),
            Some(Decision::Satisfied)
        );
        // No author file, radio, in-memory relay state or copies passed
        // to the fresh visitor. Keep the renamed original for inspection.
        fs::rename(&root.station, root._root.0.join("departed")).unwrap();
        fs::rename(&root.witness, root._root.0.join("departed-pin")).unwrap();
        let station = root._root.0.join("later");
        let witness = root._root.0.join("later-pin");
        fs::create_dir(&station).unwrap();
        fs::create_dir(&witness).unwrap();
        let pin = grant().checkpoint;
        let visitor = Visitor {
            scope: pin,
            membership: initial(),
            reader: Reader::for_checkpoint(pin),
            serial: 0,
            phase: Phase::New,
        };
        Witnessed::create(&station, &witness, [91; 32], pin, visitor).unwrap();
        let line = Line::new(&route, true);
        Self {
            root,
            site,
            station,
            witness,
            line,
            route,
        }
    }

    fn open(&self) -> Witnessed<Visitor> {
        Witnessed::open(&self.station, &self.witness).unwrap()
    }

    fn query(&mut self) -> Vec<u8> {
        let request = self
            .open()
            .update(Cuts::default(), |v| {
                v.request(&self.route, grant().checkpoint)
            })
            .unwrap()
            .unwrap();
        let heard = self.line.send(false, &request);
        let reply = self
            .site
            .open()
            .inspect(|site| respond(site, &heard[0]))
            .unwrap()
            .unwrap();
        let received = self.line.send(true, &reply).pop().unwrap();
        let h = self.route.bytes().len();
        if h == 6 {
            let expected: Value =
                serde_json::from_str(include_str!("../../../../../later-reader.json")).unwrap();
            let tag = &request[2 + h + 18..2 + h + 30];
            let stage = match request[3 + h] {
                LIST if tag == reader_tag(1) => Some("list"),
                FETCH if tag == reader_tag(2) => Some("fetch"),
                _ => None,
            };
            if let Some(name) = stage {
                assert_eq!(
                    expected[name],
                    json!([hex(&request), hex(&heard[0]), hex(&reply), hex(&received)])
                );
            }
        }
        let (req, resp) = match request[3 + h] {
            LIST => (63, 151),
            FETCH => (95, 143),
            _ => panic!("unexpected query"),
        };
        assert_eq!((request.len(), heard[0].len()), (req + 2 * h, req + h));
        assert_eq!((reply.len(), received.len()), (resp + h, resp));
        received
    }

    fn list(&mut self) {
        let page = self.query();
        let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
        self.open()
            .update(Cuts::default(), |v| v.page(&page, &key))
            .unwrap()
            .unwrap();
        self.open()
            .inspect(|v| {
                assert_eq!(v.reader.cursor(), 0);
                assert_eq!(v.reader.missing(), vec![(1, 1)]);
                assert!(v.reader.history().is_empty());
            })
            .unwrap();
    }

    fn check(&self) {
        self.open()
            .inspect(|v| {
                assert_eq!(v.reader.cursor(), 1);
                assert!(v.reader.missing().is_empty());
                assert_eq!(v.reader.history().len(), 1);
                assert_eq!(v.reader.history()["7-1"], TEXT);
            })
            .unwrap();
        assert_eq!(
            Outbox::original(&self.root._root.0.join("departed"), PRESS)
                .unwrap()
                .unwrap(),
            TEXT
        );
    }
}

fn keys() -> Distribution {
    Distribution {
        pin: grant().checkpoint,
        secret: *grant().secret,
    }
}

#[test]
fn the_later_reader_has_no_author_or_previous_radio_state() {
    for width in 1..=3 {
        for hops in 0..=2 {
            let mut visit = Visit::start(&format!("later-{width}-{hops}"), width, hops);
            visit.list();
            let data = visit.query();
            visit
                .open()
                .update(Cuts::default(), |v| v.apply(&data, &keys()))
                .unwrap()
                .unwrap();
            visit.check();
            assert!(
                visit
                    .open()
                    .update(Cuts::default(), |v| v.apply(&data, &keys()))
                    .unwrap()
                    .is_none()
            );
            visit.check();
        }
    }
}

#[test]
fn lost_and_invalid_fetches_leave_the_gap_until_verified_bytes_commit() {
    let mut visit = Visit::start("later-gap", 3, 2);
    let old = visit.query();
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let wrong = SigningKey::from_bytes(&MEMBER).verifying_key();
    assert!(
        visit
            .open()
            .update(Cuts::default(), |v| v.page(&old, &wrong))
            .unwrap()
            .is_none()
    );
    let page = visit.query();
    visit
        .open()
        .update(Cuts::default(), |v| {
            assert!(v.page(&old, &key).is_none());
            assert_eq!(v.reader.cursor(), 0);
            assert!(v.reader.missing().is_empty());
            v.page(&page, &key).unwrap();
        })
        .unwrap();
    let first = visit.query();
    let next = visit.query();
    let mut changed = checked(&next, grant().checkpoint).unwrap();
    changed[33] ^= 1;
    let rebound = direct(&Path::empty(3), &protect(changed, grant().checkpoint));
    let incorrect = Distribution {
        pin: grant().checkpoint,
        secret: [113; 32],
    };
    visit
        .open()
        .update(Cuts::default(), |v| {
            assert!(v.apply(&first, &keys()).is_none());
            assert!(v.apply(&rebound, &keys()).is_none());
            assert!(v.apply(&next, &incorrect).is_none());
            assert_eq!(v.reader.missing(), vec![(1, 1)]);
            assert_eq!(v.reader.cursor(), 0);
        })
        .unwrap();
    // After a successful commit the caller can still lose the result.
    let cuts = Cuts {
        station: Cut::AfterCommit,
        ..Cuts::default()
    };
    assert!(
        visit
            .open()
            .update(cuts, |v| v.apply(&next, &keys()).unwrap())
            .is_err()
    );
    visit.check();
    assert!(
        visit
            .open()
            .update(Cuts::default(), |v| v
                .request(&visit.route, grant().checkpoint))
            .unwrap()
            .is_none()
    );
}

#[test]
fn membership_change_before_fetch_keeps_the_old_boundary_separate() {
    let mut visit = Visit::start("later-changed", 2, 2);
    visit.list();
    let delayed = visit.query();
    let request = visit
        .open()
        .update(Cuts::default(), |v| {
            v.request(&visit.route, grant().checkpoint)
        })
        .unwrap()
        .unwrap();
    let heard = visit.line.send(false, &request);
    // Member 11 remains eligible, but the old decision no longer applies.
    let update = file("takeover");
    let mut site = visit.site.open();
    assert_eq!(
        site.update(Cuts::default(), |d| d.membership_mut().import(&update))
            .unwrap(),
        Import::Advanced
    );
    assert!(site.inspect(|d| respond(d, &heard[0])).unwrap().is_none());
    visit
        .open()
        .update(Cuts::default(), |v| {
            assert_eq!(v.membership.import(&update), Import::Advanced);
            let current = v.membership.checkpoint().unwrap();
            assert!(v.membership.allows(&member(11), current.version));
            assert!(v.apply(&delayed, &keys()).is_none());
            assert!(v.request(&visit.route, current).is_none());
            assert!(v.request(&visit.route, grant().checkpoint).is_none());
        })
        .unwrap();
    visit
        .open()
        .inspect(|v| {
            assert_eq!(v.reader.cursor(), 0);
            assert_eq!(v.reader.missing(), vec![(1, 1)]);
            assert!(v.reader.history().is_empty());
        })
        .unwrap();
}

#[test]
fn interrupted_fetch_reservation_cannot_send_or_reuse_its_serial() {
    let mut visit = Visit::start("later-send-cut", 3, 1);
    visit.list();
    let cuts = Cuts {
        station: Cut::AfterCommit,
        ..Cuts::default()
    };
    assert!(
        visit
            .open()
            .update(cuts, |v| v
                .request(&visit.route, grant().checkpoint)
                .unwrap())
            .is_err()
    );
    assert_eq!(visit.line.sim.stats(visit.line.left).tx_packets, 1);
    let next = visit.query();
    assert_eq!(visit.line.sim.stats(visit.line.left).tx_packets, 2);
    visit
        .open()
        .update(Cuts::default(), |v| {
            assert_eq!(v.serial, 3);
            v.apply(&next, &keys()).unwrap();
        })
        .unwrap();
    visit.check();
}

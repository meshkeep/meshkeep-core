//! Favourable schedule, shared last hop, no active authors. All traffic
//! comes from the model radios. No reader receives another's local state.
use super::*;
use meshkeep_core::depot::limits::{Grant, ReplyLimits};
use meshkeep_sim::{Rx, SimNode, SimRng, Tx};
use std::{collections::BTreeMap, io::Write};

const N: usize = 16;
const MAX_WRITERS: usize = 12;
const SLOT: u64 = 30_000;

struct SiteRadio {
    site: Depot,
    limits: ReplyLimits,
}

impl SimNode for SiteRadio {
    fn on_receive(&mut self, now: u64, rx: &Rx<'_>, _: &mut SimRng) -> Vec<Tx> {
        let Some(raw) = respond(&self.site, rx.raw) else {
            return vec![];
        };
        let reply = RawPacket::decode(&raw).unwrap();
        assert!(matches!(
            self.limits.grant(now, &reply.path, 1),
            Grant::Send(1)
        ));
        vec![Tx::new(raw, 0).delayed(100)]
    }
    fn on_timer(&mut self, _: u64, _: &mut SimRng) -> Vec<Tx> {
        vec![]
    }
    fn next_deadline(&self) -> Option<u64> {
        None
    }
}

fn message(index: usize) -> String {
    format!("Older report {index}")
}

fn populated() -> Depot {
    populated_with_room(2)
}

fn populated_with_room(additional: usize) -> Depot {
    let mut site = Depot::new(east(), access(), N + additional);
    for i in 0..N {
        let stream = 100 + i as u32;
        let mut sender = author(stream.into());
        let text = message(i);
        let sealed = report(stream, 1, &text);
        sender.submit(PRESS, &text, &sealed, east(), START).unwrap();
        let offer = sender.reserve(PRESS, &east(), Some(START)).unwrap();
        let wire = make_offer(&offer, &path(3, 0), false);
        let (opaque, _, _) = parse_offer(&wire).unwrap();
        site.admit("Alice", &opaque, Some(START)).unwrap();
    }
    site
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Policy {
    Individual,
    Shared,
    Cached,
}

#[derive(Default)]
struct Visitor {
    // A second view consumes the same authenticated inputs. It never
    // participates in scheduling or sends requests.
    visible: Reader,
    visible_first: Option<u64>,
    pages: BTreeMap<u32, Window>,
    objects: BTreeMap<[u8; 32], (Query, Vec<u8>)>,
    reader: Reader,
    boundary: Option<u32>,
    window: Option<Window>,
    first: Option<u64>,
    finished: Option<u64>,
}

impl Visitor {
    fn query(&self, reader: u32, serial: u64) -> Query {
        Query {
            reader,
            serial,
            after: self.reader.cursor().try_into().unwrap(),
            boundary: self.boundary,
        }
    }

    fn request(&self, route: &Path, query: Query) -> Vec<u8> {
        if let Some(window) = &self.window {
            // A fresh wire request even after losing a fetch response.
            Window { query, ..*window }.fetch(route).unwrap()
        } else {
            query.list(route)
        }
    }

    fn hear(
        &mut self,
        at: u64,
        raw: &[u8],
        own: Option<Query>,
        policy: Policy,
        key: &VerifyingKey,
    ) {
        if self.finished.is_some() {
            return;
        }
        let Some(payload) = directed(raw) else {
            return;
        };
        if payload.len() < 32 {
            return;
        }
        let reader = number(&payload[18..22]).unwrap();
        let serial = u64::from_le_bytes(payload[22..30].try_into().unwrap());
        let matches = own.is_some_and(|q| q.reader == reader && q.serial == serial);
        // A passive copy cannot establish a reader's own initial boundary.
        if !matches && (policy == Policy::Individual || self.boundary.is_none()) {
            return;
        }
        let mut query = self.query(reader, serial);
        let cached = policy == Policy::Cached;
        match payload[1] {
            PAGE => {
                let Some(pos) = payload.get(40..44).and_then(number) else {
                    return;
                };
                if pos < query.after || (pos != query.after && (!cached || self.boundary.is_none()))
                {
                    return;
                }
                query.after = pos;
                let Some(w) = query.verify(raw, key) else {
                    return;
                };
                // This experiment has one static inventory. A change in
                // expiry or generation would require a new observation.
                if w.expired != 0 || w.through > (N + MAX_WRITERS) as u32 {
                    return;
                }
                self.boundary = Some(w.through);
                if self.reader.cursor() == u64::from(pos) {
                    self.window.get_or_insert(w);
                } else if self.pages.len() < N {
                    self.pages.entry(pos).or_insert(w);
                }
            }
            DATA => {
                let Some(message) = body(&payload, DATA) else {
                    return;
                };
                let object = &message[32..];
                if object.len() != OBJECT || member_open(object).is_none() {
                    return;
                }
                let digest: [u8; 32] = Sha256::digest(object).into();
                if !cached && self.window.as_ref().and_then(|w| w.digest) != Some(digest) {
                    return;
                }
                if self.objects.len() < N {
                    self.objects
                        .entry(digest)
                        .or_insert_with(|| (query, raw.to_vec()));
                }
            }
            _ => return,
        }
        if cached {
            self.show_available(at);
        }
        self.advance(at);
        if cached {
            assert_eq!(self.visible.cursor(), self.reader.cursor());
        }
    }

    fn show_available(&mut self, at: u64) {
        let Some(boundary) = self.boundary else {
            return;
        };
        if self.visible.pending().is_none() && self.visible.cursor() < u64::from(boundary) {
            assert!(self.visible.begin(&east(), 8, boundary.into()));
        }
        for w in self.window.iter().chain(self.pages.values()) {
            let Some(digest) = w.digest else {
                continue;
            };
            let pos = u64::from(w.position().unwrap());
            if !self
                .visible
                .missing()
                .iter()
                .any(|&(a, b)| a <= pos && pos <= b)
            {
                continue;
            }
            let Some((token, raw)) = self.objects.get(&digest) else {
                continue;
            };
            let query = Query {
                reader: token.reader,
                serial: token.serial,
                ..w.query
            };
            let Some(page) = (Window { query, ..*w }).complete(Some(raw)) else {
                continue;
            };
            if page.after == self.visible.cursor() {
                assert!(self.visible.read_page(&east(), 8, &page, member_open));
            } else {
                assert!(self.visible.read_later(&east(), 8, &page, member_open));
            }
            self.visible_first.get_or_insert(at);
        }
    }

    fn advance(&mut self, at: u64) {
        // Only a contiguous prefix with a verified page and the exact
        // object may enter history. Never credit an object in the cache.
        while let Some(w) = &self.window {
            let page = if let Some(digest) = w.digest {
                let Some((token, raw)) = self.objects.remove(&digest) else {
                    return;
                };
                let query = Query {
                    reader: token.reader,
                    serial: token.serial,
                    ..w.query
                };
                Window { query, ..*w }.complete(Some(&raw))
            } else {
                w.complete(None)
            };
            let Some(page) = page else {
                return;
            };
            if !self.reader.read_page(&east(), 8, &page, member_open) {
                return;
            }
            if !page.inventory.records.is_empty() {
                self.first.get_or_insert(at);
            }
            self.window = None;
            if self.reader.pending().is_none() {
                self.finished = Some(at);
                return;
            }
            self.window = self.pages.remove(&(self.reader.cursor() as u32));
        }
    }
}

#[derive(Default, Debug)]
struct Group {
    visible: usize,
    visible_useful: usize,
    visible_worst: usize,
    visible_wait: u64,
    anchored: usize,
    useful: usize,
    complete: usize,
    copies: usize,
    worst: usize,
    first_capped_ms: u64,
    all_at: Option<u64>,
    sent: [u64; 3],
    airtime: [u64; 3],
}

fn trial(seed: u64, loss: u8, policy: Policy) -> Group {
    let route = path(3, 2);
    let link = LinkCfg::lossy(f64::from(loss) / 100.);
    let site = SiteRadio {
        site: populated(),
        limits: ReplyLimits::new(),
    };
    let Line {
        mut sim,
        left,
        right,
        ..
    } = Line::configured(&route, true, seed, link, site);
    let first = (0..sim.node_count())
        .find(|&id| sim.node_name(id) == "repeater")
        .unwrap();
    let mut clients = vec![left];
    for _ in 1..N {
        let id = sim.add_node("reader", Endpoint::new());
        sim.link_both(id, first, link);
        clients.push(id);
    }
    let mut readers: [Visitor; N] = std::array::from_fn(|_| Visitor::default());
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let mut turn = 0;
    for slot in 0..120 {
        if slot % 5 == 4 {
            sim.run_for(SLOT).unwrap();
            continue;
        }
        let index = turn % N;
        turn += 1;
        let query = readers[index].query(index as u32, slot + 1);
        let before: Vec<_> = clients
            .iter()
            .map(|&id| sim.node::<Endpoint>(id).heard.len())
            .collect();
        if readers[index].finished.is_none() {
            let packet = readers[index].request(&route, query);
            sim.with_node::<Endpoint, _>(clients[index], |node, _, _| ((), node.send(packet)));
        }
        sim.run_for(SLOT).unwrap();
        assert!(sim.idle());
        for (i, &client) in clients.iter().enumerate() {
            for rx in &sim.node::<Endpoint>(client).heard[before[i]..] {
                assert!(rx.at + 100 <= sim.now());
                readers[i].hear(
                    rx.at + 100,
                    &rx.raw,
                    (i == index).then_some(query),
                    policy,
                    &key,
                );
            }
        }
    }
    let mut outcome = Group {
        worst: N,
        visible_worst: N,
        ..Group::default()
    };
    for visitor in readers {
        let count = visitor.reader.history().len();
        for i in 0..count {
            assert_eq!(
                visitor.reader.history()[&format!("{}-1", 100 + i)],
                message(i)
            );
        }
        assert_eq!(visitor.reader.cursor(), count as u64);
        assert_eq!(visitor.finished.is_some(), count == N);
        if policy == Policy::Cached {
            let visible = visitor.visible.history().len();
            assert!(visible >= count && visible <= N);
            assert_eq!(visible == N, count == N);
            let gaps = visitor.visible.missing();
            if visitor.boundary.is_some() {
                assert_eq!(
                    gaps.iter().map(|(a, b)| b - a + 1).sum::<u64>() as usize,
                    N - visible
                );
                for i in 0..N {
                    let missing = gaps.iter().any(|&(a, b)| (a..=b).contains(&(1 + i as u64)));
                    let id = format!("{}-1", 100 + i);
                    assert_eq!(
                        visitor.visible.history().get(&id),
                        (!missing).then(|| message(i)).as_ref()
                    );
                }
            }
            outcome.visible += visible;
            outcome.visible_useful += usize::from(visible > 0);
            outcome.visible_worst = outcome.visible_worst.min(visible);
            outcome.visible_wait += visitor.visible_first.unwrap_or(120 * SLOT);
        }
        outcome.anchored += usize::from(visitor.boundary.is_some());
        outcome.useful += usize::from(visitor.first.is_some());
        outcome.complete += usize::from(count == N);
        outcome.copies += count;
        outcome.worst = outcome.worst.min(count);
        outcome.first_capped_ms += visitor.first.unwrap_or(120 * SLOT);
        outcome.all_at = outcome.all_at.max(visitor.finished);
    }
    if outcome.complete != N {
        outcome.all_at = None;
    }
    for id in 0..sim.node_count() {
        let role = if id == right {
            2
        } else if clients.contains(&id) {
            0
        } else {
            1
        };
        let stats = sim.stats(id);
        outcome.sent[role] += stats.tx_packets;
        outcome.airtime[role] += stats.tx_airtime_ms;
    }
    assert!(outcome.sent[0] <= 96 && outcome.sent[2] <= outcome.sent[0]);
    assert!(outcome.sent[1] <= 2 * (outcome.sent[0] + outcome.sent[2]));
    outcome
}

#[test]
fn scheduled_clean_control() {
    let alone = trial(681000, 0, Policy::Individual);
    assert_eq!((alone.copies, alone.worst, alone.complete), (48, 3, 0));
    assert_eq!(alone.sent, [96, 384, 96]);
    let shared = trial(681000, 0, Policy::Shared);
    assert_eq!(
        (shared.copies, shared.worst, shared.complete),
        (256, 16, 16)
    );
    assert_eq!(shared.sent, [47, 188, 47]);
    assert!(shared.all_at.is_some());
}

#[test]
#[ignore = "optimised group evidence, set HANDOVER_RESULTS to a new file"]
fn shared_matrix() -> io::Result<()> {
    let mut output = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    writeln!(
        output,
        "seed,loss,policy,anchored,useful,complete,copies,worst,first_capped_ms,all_at,reader_tx,relay_tx,site_tx,reader_ms,relay_ms,site_ms"
    )?;
    for seed in (681000..681050).chain(781000..781050) {
        for loss in [0, 10, 20] {
            for policy in [Policy::Individual, Policy::Shared, Policy::Cached] {
                let g = trial(seed, loss, policy);
                let all = g.all_at.map(|n| n.to_string()).unwrap_or_default();
                write!(
                    output,
                    "{seed},{loss},{policy:?},{},{},{},{},{},{},{all}",
                    g.anchored, g.useful, g.complete, g.copies, g.worst, g.first_capped_ms
                )?;
                for n in g.sent.into_iter().chain(g.airtime) {
                    write!(output, ",{n}")?;
                }
                writeln!(output)?;
            }
        }
    }
    Ok(())
}

#[test]
fn no_passive_start_or_advancing_over_a_gap() {
    let site = populated();
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let route = path(3, 0);
    let mut v = Visitor::default();
    let first = v.query(1, 11);
    let page = respond(&site, &first.list(&route)).unwrap();
    let a = first.verify(&page, &key).unwrap();
    let one = respond(&site, &a.fetch(&route).unwrap()).unwrap();
    v.hear(100, &page, None, Policy::Cached, &key);
    v.hear(200, &one, None, Policy::Cached, &key);
    assert!(v.boundary.is_none() && v.objects.is_empty());
    v.hear(300, &page, Some(first), Policy::Cached, &key);
    assert_eq!(v.boundary, Some(16));
    let second = Query {
        reader: 2,
        serial: 12,
        after: 1,
        boundary: Some(16),
    };
    let stale = Query {
        boundary: Some(15),
        ..second
    };
    let wrong = respond(&site, &stale.list(&route)).unwrap();
    v.hear(400, &wrong, None, Policy::Cached, &key);
    assert!(v.pages.is_empty());
    let next = respond(&site, &second.list(&route)).unwrap();
    let b = second.verify(&next, &key).unwrap();
    let two = respond(&site, &b.fetch(&route).unwrap()).unwrap();
    v.hear(500, &two, None, Policy::Cached, &key);
    v.hear(600, &next, None, Policy::Cached, &key);
    assert_eq!(v.reader.cursor(), 0);
    assert_eq!(v.visible.cursor(), 0);
    assert_eq!(v.visible.history()["101-1"], message(1));
    assert_eq!(v.visible.missing(), [(1, 1), (3, 16)]);
    assert!(v.reader.history().is_empty());
    assert_eq!((v.pages.len(), v.objects.len()), (1, 1));
    v.hear(700, &one, None, Policy::Cached, &key);
    assert_eq!(v.reader.cursor(), 2);
    assert_eq!(v.reader.history()["101-1"], message(1));
    assert_eq!(v.first, Some(700));
}

#[test]
#[ignore = "replay scheduled cache input with the alternative view"]
fn visibility_matrix() -> io::Result<()> {
    let mut output = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    writeln!(
        output,
        "seed,loss,contiguous,visible,used_prefix,used_visible,worst_prefix,worst_visible,prefix_wait_ms,visible_wait_ms,complete"
    )?;
    for seed in (681000..681050).chain(781000..781050) {
        for loss in [0, 10, 20] {
            let g = trial(seed, loss, Policy::Cached);
            writeln!(
                output,
                "{seed},{loss},{},{},{},{},{},{},{},{},{}",
                g.copies,
                g.visible,
                g.useful,
                g.visible_useful,
                g.worst,
                g.visible_worst,
                g.first_capped_ms,
                g.visible_wait,
                g.complete
            )?;
        }
    }
    Ok(())
}

#[path = "sharing/mixed.rs"]
mod mixed;

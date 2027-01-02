//! Hidden authors join a group of readers. Only the depot sees
//! its write log and only the recipient can stop its own sender task.
use super::super::super::deadlines::Pending;
use super::*;
use meshkeep_handover::ATTEMPTS;

const SUBMIT: u64 = 120_000;
const END: u64 = 3_600_000;
const NEW: [&str; MAX_WRITERS] = [
    "East gate open",
    "West gate open",
    "North gate open",
    "South gate open",
    "Track clear",
    "Path clear",
    "Bridge checked",
    "Gate checked",
    "Entrance staffed",
    "Exit staffed",
    "East team home",
    "West team home",
];

fn submitted(index: usize) -> u64 {
    SUBMIT + (index / 2) as u64 * 300_000
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Replies {
    Single,
    Second,
    Listen,
    Limited,
}

#[derive(Debug, Default, Clone, Copy)]
struct Repeats {
    sent: u64,
    skipped: u64,
    denied: u64,
}

struct MixedSite {
    counts: Repeats,
    store: Depot,
    limits: ReplyLimits,
    policy: Replies,
    repeats: Vec<Pending>,
    reader_replies: u64,
    author_replies: u64,
    withheld: u64,
    author_withheld: u64,
}

impl MixedSite {
    // The experiment lasts one hour. Keep both shares within the original
    // rolling path and site ceilings. Drop over-limit responses.
    fn grant(&mut self, at: u64, route: &Path, author: bool) -> bool {
        let (used, limit) = if author {
            (&mut self.author_replies, 24)
        } else {
            (&mut self.reader_replies, 96)
        };
        if *used >= limit || !matches!(self.limits.grant(at, route, 1), Grant::Send(1)) {
            self.withheld += 1;
            self.author_withheld += u64::from(author);
            return false;
        }
        *used += 1;
        true
    }
}

impl SimNode for MixedSite {
    fn on_receive(&mut self, now: u64, rx: &Rx<'_>, _: &mut SimRng) -> Vec<Tx> {
        if self.policy == Replies::Listen {
            let before = self.repeats.len();
            self.repeats.retain(|p| !p.forwarded(rx.raw));
            self.counts.skipped += (before - self.repeats.len()) as u64;
        }
        // Run limits on the monotonic reception clock. Both paths charge
        // the same processing delay before handing bytes to the radio.
        if let Some((offer, route, token)) = parse_offer(rx.raw) {
            let result = self
                .store
                .admit("Alice", &offer, Some(START + (now + 100) / 1000));
            assert!(result.is_ok());
            if !self.grant(now, &route, true) {
                return vec![];
            }
            let raw = answer(&offer, &route, token, result.clone(), false).unwrap();
            if self.policy != Replies::Single {
                let repeat = answer(&offer, &route, token, result, true).unwrap();
                self.repeats.push(Pending {
                    at: now + 30_100,
                    route,
                    initial: raw.clone(),
                    repeat,
                });
            }
            return vec![Tx::new(raw, 0).delayed(100)];
        }
        if let Some(raw) = respond(&self.store, rx.raw) {
            let reply = RawPacket::decode(&raw).unwrap();
            if self.grant(now, &reply.path, false) {
                return vec![Tx::new(raw, 0).delayed(100)];
            }
        }
        vec![]
    }

    fn on_timer(&mut self, now: u64, _: &mut SimRng) -> Vec<Tx> {
        let mut out = vec![];
        while self.repeats.first().is_some_and(|p| p.at <= now) {
            let next = self.repeats.remove(0);
            // Count actual transmissions. A denied repeat spends no slot.
            if self.policy == Replies::Limited && self.counts.sent >= 6 {
                self.counts.skipped += 1;
            } else if self.grant(now, &next.route, true) {
                self.counts.sent += 1;
                out.push(Tx::new(next.repeat, 0));
            } else {
                self.counts.denied += 1;
            }
        }
        out
    }

    fn next_deadline(&self) -> Option<u64> {
        self.repeats.first().map(|p| p.at)
    }
}

struct Writer {
    at: u64,
    journal: Journal,
    confirmed: Option<u64>,
}

impl Writer {
    fn new(index: usize) -> Self {
        let stream = 200 + index as u32;
        let mut model = author(stream.into());
        let bytes = report(stream, 1, NEW[index]);
        model
            .submit(
                PRESS,
                NEW[index],
                &bytes,
                east(),
                START + submitted(index) / 1000,
            )
            .unwrap();
        Self {
            at: submitted(index),
            journal: Journal {
                model,
                offers: vec![],
                answers: vec![],
                last_contact: None,
            },
            confirmed: None,
        }
    }

    fn hear(&mut self, at: u64, raw: &[u8], key: &VerifyingKey) {
        if self.confirmed.is_some() || self.journal.offers.is_empty() {
            return;
        }
        // Skip reader packets and receipts for other objects before the
        // journal's full signature and immutable request checks.
        let Some(msg) = directed(raw) else {
            return;
        };
        if msg.get(1) != Some(&3)
            || msg.get(40..56) != Some(&Sha256::digest(&self.journal.offers[0].bytes)[..16])
        {
            return;
        }
        if let Some(out) = self.journal.observe(raw, key, START + at / 1000) {
            assert_eq!(out.unwrap().0, Decision::Satisfied);
            self.confirmed = Some(at - self.at);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Load {
    Readers,
    Authors,
    Both,
    Solo,
    Pair,
    SixPairs,
}

impl Load {
    fn active(self) -> usize {
        match self {
            Self::Readers => 0,
            Self::Solo => 1,
            Self::SixPairs => MAX_WRITERS,
            Self::Authors | Self::Both | Self::Pair => 2,
        }
    }

    fn stations(self) -> usize {
        match self {
            Self::Solo | Self::Pair | Self::SixPairs => MAX_WRITERS,
            _ => 2,
        }
    }
}

enum Event {
    Read(usize),
    Write(usize),
    End,
}

#[derive(Debug, Copy, Clone, PartialEq)]
enum Timing {
    Original,
    ShiftReaders,
    WiderRetries,
    FixedPhase,
    Redraw,
}

fn schedule(seed: u64, load: Load, spread: bool, timing: Timing) -> Vec<(u64, Event)> {
    let mut actions = vec![];
    if load != Load::Authors && matches!(timing, Timing::FixedPhase | Timing::Redraw) {
        // One opportunity per ten minutes. Match the original schedule's
        // mean and last start without assigning different slots to peers.
        for reader in 0..N {
            let mut rng = SimRng::derive(seed, 0x8500 + reader as u64);
            let mut phase = rng.below(540_001);
            for round in 0..6 {
                if round > 0 && timing == Timing::Redraw {
                    phase = rng.below(540_001);
                }
                actions.push((round * 600_000 + phase, Event::Read(reader)));
            }
        }
    } else if load != Load::Authors {
        let phase = if timing == Timing::ShiftReaders {
            15_000
        } else {
            0
        };
        let mut turn = 0;
        for slot in 0..120 {
            if slot % 5 != 4 {
                actions.push((slot * SLOT + phase, Event::Read(turn % N)));
                turn += 1;
            }
        }
    }
    if load != Load::Readers {
        for index in 0..load.active() {
            let mut rng = SimRng::derive(seed, 0x8400 + index as u64);
            let first = rng.below(30_001);
            for i in 0..ATTEMPTS {
                let delay = if i > 0 {
                    i as u64 * 90_000
                        + rng.below(if timing == Timing::WiderRetries {
                            30_001
                        } else {
                            10_001
                        })
                } else if spread {
                    first
                } else {
                    0
                };
                actions.push((submitted(index) + delay, Event::Write(index)));
            }
        }
    }
    actions.push((END, Event::End));
    actions.sort_by_key(|a| a.0);
    actions
}

#[derive(Debug, Default)]
struct ResultRow {
    repeats: Repeats,
    collided: u64,
    admitted: usize,
    confirmed: [Option<u64>; MAX_WRITERS],
    stored: [bool; MAX_WRITERS],
    per_report: [usize; MAX_WRITERS],
    author_withheld: u64,
    old: usize,
    both: usize,
    worst: usize,
    visible: usize,
    reads: usize,
    first_wait: u64,
    packets: [u64; 4],
    air: [u64; 4],
    replies: [u64; 3],
}

fn simulate(seed: u64, loss: u8, load: Load, spread: bool, policy: Replies) -> ResultRow {
    timed(seed, loss, load, spread, policy, Timing::Original)
}

fn timed(
    seed: u64,
    loss: u8,
    load: Load,
    spread: bool,
    policy: Replies,
    timing: Timing,
) -> ResultRow {
    run_order(seed, loss, load, spread, policy, timing, Order::Oldest)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Order {
    Oldest,
    Recent,
    Alternate,
    FirstRead,
}

fn request_in_order(
    reader: &Visitor,
    route: &Path,
    mut query: Query,
    order: Order,
    recent_turn: &mut bool,
) -> (Query, Vec<u8>) {
    if let Some(last) = query.boundary {
        let recent = match order {
            Order::Oldest => false,
            Order::Recent => true,
            Order::FirstRead => reader.visible_first.is_some(),
            Order::Alternate => {
                let turn = *recent_turn;
                *recent_turn = !turn;
                turn
            }
        };
        if recent {
            let gaps = reader.visible.missing();
            for position in (1..=last).rev().take(2) {
                if gaps
                    .iter()
                    .any(|&(a, b)| (a..=b).contains(&u64::from(position)))
                {
                    let after = position - 1;
                    if after == query.after {
                        break;
                    }
                    query.after = after;
                    let raw = if let Some(w) = reader.pages.get(&after) {
                        Window { query, ..*w }.fetch(route).unwrap()
                    } else {
                        query.list(route)
                    };
                    return (query, raw);
                }
            }
        }
    }
    (query, reader.request(route, query))
}

fn run_order(
    seed: u64,
    loss: u8,
    load: Load,
    spread: bool,
    policy: Replies,
    timing: Timing,
    order: Order,
) -> ResultRow {
    let mut recent_turn = [true; N];
    let route = path(3, 2);
    let link = LinkCfg::lossy(f64::from(loss) / 100.);
    let radio = MixedSite {
        counts: Repeats::default(),
        store: populated_with_room(load.stations()),
        limits: ReplyLimits::new(),
        policy,
        repeats: vec![],
        reader_replies: 0,
        author_replies: 0,
        withheld: 0,
        author_withheld: 0,
    };
    let Line {
        mut sim,
        left,
        right,
        ..
    } = Line::configured(&route, true, seed, link, radio);
    let first = (0..sim.node_count())
        .find(|&id| sim.node_name(id) == "repeater")
        .unwrap();
    let mut stations = vec![left];
    for index in 1..N + load.stations() {
        let id = sim.add_node(if index < N { "reader" } else { "author" }, Endpoint::new());
        sim.link_both(id, first, link);
        stations.push(id);
    }
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let mut readers: [Visitor; N] = std::array::from_fn(|_| Visitor::default());
    let mut writers: Vec<_> = (0..load.active()).map(Writer::new).collect();
    let mut refreshed = [false; N];
    let mut own = [None; N];
    let mut consumed = [0; N + MAX_WRITERS];
    for (at, action) in schedule(seed, load, spread, timing) {
        sim.run_until(at).unwrap();
        for (i, &station) in stations.iter().enumerate() {
            let heard = &sim.node::<Endpoint>(station).heard;
            for rx in &heard[consumed[i]..] {
                let recorded = rx.at + 100;
                if recorded > at {
                    break;
                }
                consumed[i] += 1;
                if (N..N + writers.len()).contains(&i) {
                    writers[i - N].hear(recorded, &rx.raw, &key);
                } else if i < N && load != Load::Authors {
                    readers[i].hear(recorded, &rx.raw, own[i], Policy::Cached, &key);
                }
            }
        }
        match action {
            Event::Read(i) => {
                let reader = &mut readers[i];
                if reader.finished.is_some() {
                    if refreshed[i] {
                        continue;
                    }
                    refreshed[i] = true;
                    reader.finished = None;
                    reader.boundary = None;
                    reader.pages.clear();
                    reader.objects.clear();
                }
                let q = reader.query(i as u32, at / SLOT + 1);
                let (q, packet) = request_in_order(reader, &route, q, order, &mut recent_turn[i]);
                own[i] = Some(q);
                sim.with_node::<Endpoint, _>(stations[i], |node, _, _| ((), node.send(packet)));
            }
            Event::Write(i) => {
                let writer = &mut writers[i];
                if writer.confirmed.is_some() {
                    continue;
                }
                let cold = writer.journal.offers.is_empty();
                let offer = writer.journal.reserve(START + at / 1000, cold, 0).unwrap();
                let raw = make_offer(&offer, &route, cold);
                sim.with_node::<Endpoint, _>(stations[N + i], |_, _, _| {
                    ((), vec![Tx::new(raw, 0).delayed(100)])
                });
            }
            Event::End => {}
        }
    }
    assert!(sim.idle());
    let site = sim.node::<MixedSite>(right);
    assert!(site.repeats.is_empty());
    let counts = site.counts;
    let ordinary = site.author_replies - counts.sent;
    let scheduled = if policy == Replies::Single {
        0
    } else {
        ordinary
    };
    assert_eq!(scheduled, counts.sent + counts.skipped + counts.denied);
    assert!(counts.denied <= site.author_withheld);
    let mut row = ResultRow {
        repeats: counts,
        collided: sim.stats(first).rx_collisions,
        admitted: site.store.count() - N,
        author_withheld: site.author_withheld,
        worst: if load == Load::Authors { 0 } else { N },
        replies: [site.reader_replies, site.author_replies, site.withheld],
        ..ResultRow::default()
    };
    let inventory = site.store.snapshot("Alice", 8).unwrap();
    for (i, writer) in writers.iter().enumerate() {
        row.confirmed[i] = writer.confirmed;
        let digest = &writer.journal.offers.first().unwrap().binding.object;
        row.stored[i] = inventory
            .records
            .iter()
            .any(|record| &record.report == digest);
        assert!(writer.confirmed.is_none() || row.stored[i]);
        let task = writer.journal.model.task(PRESS).unwrap();
        assert_eq!(task.original(), NEW[i]);
        assert_eq!(task.spent() as u64, sim.stats(stations[N + i]).tx_packets);
    }
    assert_eq!(row.stored.iter().filter(|&&s| s).count(), row.admitted);
    if load != Load::Authors {
        for v in readers {
            let h = v.visible.history();
            let old = (0..N)
                .filter(|&i| h.get(&format!("{}-1", 100 + i)) == Some(&message(i)))
                .count();
            let mut new = 0;
            for (i, expected) in NEW.iter().take(writers.len()).enumerate() {
                if let Some(text) = h.get(&format!("{}-1", 200 + i)) {
                    assert_eq!(text, expected);
                    assert!(row.stored[i]);
                    new += 1;
                    row.per_report[i] += 1;
                }
            }
            assert_eq!(old + new, h.len());
            row.old += usize::from(old == N);
            row.both += usize::from(new > 0 && new == writers.len());
            row.worst = row.worst.min(old);
            row.visible += old;
            row.reads += new;
            row.first_wait += v.visible_first.unwrap_or(END);
        }
    }
    for id in 0..sim.node_count() {
        let role = if id == right {
            3
        } else if stations[..N].contains(&id) {
            0
        } else if stations[N..].contains(&id) {
            1
        } else {
            2
        };
        row.packets[role] += sim.stats(id).tx_packets;
        row.air[role] += sim.stats(id).tx_airtime_ms;
    }
    assert_eq!(row.packets[3], site.reader_replies + site.author_replies);
    assert!(row.packets[0] <= 96 && row.packets[1] <= (writers.len() * ATTEMPTS) as u64);
    row
}

#[test]
fn both_hidden_senders_keep_their_own_evidence() {
    let alone = simulate(881000, 0, Load::Authors, false, Replies::Single);
    assert!(alone.packets[1] >= 4);
    assert_eq!(alone.packets[0], 0);
    let busy = simulate(881000, 0, Load::Both, true, Replies::Listen);
    assert!(busy.packets[0] > 0 && busy.packets[1] >= 2);
    let quiet = simulate(881000, 0, Load::Readers, false, Replies::Single);
    assert_eq!((quiet.admitted, quiet.old, quiet.both), (0, N, 0));
}

#[test]
#[ignore = "paired two-author comparison; set HANDOVER_RESULTS to a new file"]
fn mixed_matrix() -> io::Result<()> {
    let mut output = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    writeln!(
        output,
        "seed,loss,load,spread,policy,admitted,a_ms,b_ms,old,both,worst,visible,new,first_wait_ms,reader_tx,author_tx,relay_tx,site_tx,reader_ms,author_ms,relay_ms,site_ms,reader_replies,author_replies,withheld"
    )?;
    for seed in 881000..881050 {
        for loss in [0, 10, 20] {
            for load in [Load::Readers, Load::Authors, Load::Both] {
                for spread in [false, true] {
                    for policy in [Replies::Single, Replies::Second, Replies::Listen] {
                        if load == Load::Readers && (spread || policy != Replies::Single) {
                            continue;
                        }
                        let g = simulate(seed, loss, load, spread, policy);
                        let [a, b, ..] = g
                            .confirmed
                            .map(|t| t.map(|n| n.to_string()).unwrap_or_default());
                        write!(
                            output,
                            "{seed},{loss},{load:?},{spread},{policy:?},{},{a},{b},{},{},{},{},{},{}",
                            g.admitted, g.old, g.both, g.worst, g.visible, g.reads, g.first_wait
                        )?;
                        for value in g.packets.into_iter().chain(g.air).chain(g.replies) {
                            write!(output, ",{value}")?;
                        }
                        writeln!(output)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "clean timing diagnostics; set HANDOVER_RESULTS to a new file"]
fn timing_matrix() -> io::Result<()> {
    let mut output = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    writeln!(
        output,
        "seed,load,spread,timing,admitted,a_ms,b_ms,old,both,worst,visible,new,first_wait_ms,air_ms,withheld"
    )?;
    for seed in (881000..881050).chain(981000..981050) {
        for load in [Load::Authors, Load::Both] {
            for spread in [false, true] {
                for timing in [Timing::Original, Timing::ShiftReaders, Timing::WiderRetries] {
                    let g = timed(seed, 0, load, spread, Replies::Single, timing);
                    let [a, b, ..] = g
                        .confirmed
                        .map(|t| t.map(|n| n.to_string()).unwrap_or_default());
                    writeln!(
                        output,
                        "{seed},{load:?},{spread},{timing:?},{},{a},{b},{},{},{},{},{},{},{},{}",
                        g.admitted,
                        g.old,
                        g.both,
                        g.worst,
                        g.visible,
                        g.reads,
                        g.first_wait,
                        g.air.iter().sum::<u64>(),
                        g.replies[2]
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn later_requests_stay_inside_the_readers_own_snapshot() {
    let site = populated();
    let key = SigningKey::from_bytes(&SITE_SEED).verifying_key();
    let mut v = Visitor::default();
    let direct = path(3, 0);
    let mut turn = true;
    let q = v.query(1, 1);
    let (_, list) = request_in_order(&v, &direct, q, Order::Recent, &mut turn);
    let anchor = respond(&site, &list).unwrap();
    v.hear(100, &anchor, Some(q), Policy::Cached, &key);
    assert_eq!(v.boundary, Some(16));
    let (prior, _) = request_in_order(&v, &direct, v.query(1, 2), Order::FirstRead, &mut turn);
    assert_eq!(prior.after, 0);
    let (q, request) = request_in_order(&v, &direct, v.query(1, 2), Order::Alternate, &mut turn);
    assert_eq!((q.after, q.boundary), (15, Some(16)));
    let later = respond(&site, &request).unwrap();
    v.hear(200, &later, Some(q), Policy::Cached, &key);
    let (q, _) = request_in_order(&v, &direct, v.query(1, 3), Order::Alternate, &mut turn);
    assert_eq!(q.after, 0);
    let (q, request) = request_in_order(&v, &direct, v.query(1, 4), Order::Alternate, &mut turn);
    assert_eq!(q.after, 15);
    let data = respond(&site, &request).unwrap();
    v.hear(400, &data, Some(q), Policy::Cached, &key);
    assert_eq!(v.visible.cursor(), 0);
    assert_eq!(v.visible.missing(), [(1, 15)]);
    assert_eq!(v.visible.history()["115-1"], message(15));
    let (q, _) = request_in_order(&v, &direct, v.query(1, 5), Order::Recent, &mut turn);
    assert_eq!((q.after, q.boundary), (14, Some(16)));
    let (next, _) = request_in_order(&v, &direct, v.query(1, 6), Order::FirstRead, &mut turn);
    assert_eq!(next.after, 14);
}

#[test]
#[ignore = "reader order comparison; set HANDOVER_RESULTS to a new file"]
fn order_matrix() -> io::Result<()> {
    compare_orders(
        [881000, 1081000],
        &[Order::Oldest, Order::Recent, Order::Alternate],
    )
}

#[test]
#[ignore = "first useful item comparison; set HANDOVER_RESULTS to a new file"]
fn first_read_matrix() -> io::Result<()> {
    compare_orders(
        [1081000, 1181000],
        &[
            Order::Oldest,
            Order::Recent,
            Order::Alternate,
            Order::FirstRead,
        ],
    )
}

fn compare_orders(batches: [u64; 2], orders: &[Order]) -> io::Result<()> {
    let mut output = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    writeln!(
        output,
        "seed,loss,policy,order,admitted,a_ms,b_ms,old,both,worst,visible,new,first_wait_ms,air_ms,withheld"
    )?;
    for seed in batches.into_iter().flat_map(|start| start..start + 50) {
        for loss in [0, 10, 20] {
            for policy in [Replies::Single, Replies::Second] {
                for &order in orders {
                    let g = run_order(
                        seed,
                        loss,
                        Load::Both,
                        true,
                        policy,
                        Timing::Original,
                        order,
                    );
                    let [a, b, ..] = g
                        .confirmed
                        .map(|t| t.map(|n| n.to_string()).unwrap_or_default());
                    writeln!(
                        output,
                        "{seed},{loss},{policy:?},{order:?},{},{a},{b},{},{},{},{},{},{},{},{}",
                        g.admitted,
                        g.old,
                        g.both,
                        g.worst,
                        g.visible,
                        g.reads,
                        g.first_wait,
                        g.air.iter().sum::<u64>(),
                        g.replies[2]
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn independent_readers_preserve_opportunities_and_author_schedule() {
    let mut authors = Vec::new();
    let mut first_round = [0; N];
    for timing in [Timing::Original, Timing::FixedPhase, Timing::Redraw] {
        let mut writers = Vec::new();
        let mut reads: [Vec<u64>; N] = std::array::from_fn(|_| vec![]);
        for (at, action) in schedule(1281000, Load::Both, true, timing) {
            match action {
                Event::Write(i) => writers.push((i, at)),
                Event::Read(i) => reads[i].push(at),
                Event::End => assert_eq!(at, END),
            }
        }
        if timing == Timing::Original {
            authors = writers;
        } else {
            assert_eq!(writers, authors);
        }
        for (reader, times) in reads.iter().enumerate() {
            assert_eq!(times.len(), 6);
            for (round, &at) in times.iter().enumerate() {
                assert_eq!(at / 600_000, round as u64);
                assert!(at % 600_000 <= 540_000);
            }
            assert!(times.windows(2).all(|pair| pair[0] / SLOT < pair[1] / SLOT));
            if timing == Timing::FixedPhase {
                first_round[reader] = times[0];
                assert!(times.iter().all(|t| t % 600_000 == times[0]));
            } else if timing == Timing::Redraw {
                assert_eq!(times[0], first_round[reader]);
                assert!(times.iter().any(|t| t % 600_000 != times[0]));
            }
        }
    }
}

#[test]
#[ignore = "paired independent reader schedules; set HANDOVER_RESULTS to a new file"]
fn independent_matrix() -> io::Result<()> {
    let mut output = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    writeln!(
        output,
        "seed,loss,policy,order,timing,admitted,a_ms,b_ms,old,both,worst,visible,new,first_wait_ms,air_ms,withheld,collided,reader_tx,author_tx,reader_replies,author_replies"
    )?;
    for seed in (1181000..1181050).chain(1281000..1281050) {
        for loss in [0, 10, 20] {
            for policy in [Replies::Single, Replies::Second] {
                for order in [Order::Oldest, Order::FirstRead] {
                    for timing in [Timing::Original, Timing::FixedPhase, Timing::Redraw] {
                        let g = run_order(seed, loss, Load::Both, true, policy, timing, order);
                        let [a, b, ..] = g
                            .confirmed
                            .map(|t| t.map(|n| n.to_string()).unwrap_or_default());
                        writeln!(
                            output,
                            "{seed},{loss},{policy:?},{order:?},{timing:?},{},{a},{b},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                            g.admitted,
                            g.old,
                            g.both,
                            g.worst,
                            g.visible,
                            g.reads,
                            g.first_wait,
                            g.air.iter().sum::<u64>(),
                            g.replies[2],
                            g.collided,
                            g.packets[0],
                            g.packets[1],
                            g.replies[0],
                            g.replies[1]
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn subsequent_pairs_have_their_own_start_and_seven_opportunities() {
    let mut opportunities = [0; MAX_WRITERS];
    for (at, event) in schedule(1381000, Load::SixPairs, true, Timing::Redraw) {
        if let Event::Write(i) = event {
            let elapsed = at - submitted(i);
            assert_eq!(elapsed / 90_000, opportunities[i]);
            opportunities[i] += 1;
        }
    }
    assert_eq!(opportunities, [ATTEMPTS as u64; MAX_WRITERS]);
    assert_eq!(submitted(11), 27 * 60_000);
    assert!(submitted(11) + 30 * 60_000 < END);
    let g = run_order(
        1381000,
        0,
        Load::SixPairs,
        true,
        Replies::Second,
        Timing::Redraw,
        Order::FirstRead,
    );
    assert!(g.packets[1] >= 12);
    assert_eq!(g.per_report.iter().sum::<usize>(), g.reads);
}

#[test]
#[ignore = "repeated submissions; set HANDOVER_RESULTS to a new file"]
fn waves_matrix() -> io::Result<()> {
    write_waves(
        [1281000, 1381000],
        &[Replies::Single, Replies::Second],
        &[Load::Both, Load::Solo, Load::Pair, Load::SixPairs],
        false,
    )
}

#[test]
fn limited_repeats_leave_room_for_ordinary_answers() {
    let g = run_order(
        1381000,
        0,
        Load::SixPairs,
        true,
        Replies::Limited,
        Timing::Redraw,
        Order::FirstRead,
    );
    assert_eq!(g.repeats.sent, 6);
    assert!(g.repeats.skipped > 0);
    assert_eq!(g.repeats.denied, 0);
    assert_eq!(g.replies[1], 2 * g.repeats.sent + g.repeats.skipped);
    assert!(g.replies[1] <= 24 && g.replies[0] <= 96);
}

#[test]
#[ignore = "repeat budgets; set HANDOVER_RESULTS to a new file"]
fn allowance_matrix() -> io::Result<()> {
    write_waves(
        [1381000, 1481000],
        &[
            Replies::Single,
            Replies::Second,
            Replies::Listen,
            Replies::Limited,
        ],
        &[Load::SixPairs],
        true,
    )
}

fn write_waves(
    bases: [u64; 2],
    policies: &[Replies],
    loads: &[Load],
    detail: bool,
) -> io::Result<()> {
    let mut out = fs::File::create_new(std::env::var_os("HANDOVER_RESULTS").unwrap())?;
    write!(
        out,
        "seed,loss,policy,load,admitted,old,all_new,worst,visible,new,first_wait_ms,air_ms,withheld,collided,reader_tx,author_tx,reader_replies,author_replies,author_withheld"
    )?;
    for i in 1..=MAX_WRITERS {
        write!(out, ",stored_{i},confirmed_{i}_ms,seen_{i}")?;
    }
    if detail {
        write!(
            out,
            ",repeat_sent,repeat_skipped,repeat_denied,ordinary_denied"
        )?;
    }
    writeln!(out)?;
    for seed in bases.into_iter().flat_map(|base| base..base + 50) {
        for loss in [0, 10, 20] {
            for &policy in policies {
                for &load in loads {
                    let g = run_order(
                        seed,
                        loss,
                        load,
                        true,
                        policy,
                        Timing::Redraw,
                        Order::FirstRead,
                    );
                    write!(
                        out,
                        "{seed},{loss},{policy:?},{load:?},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                        g.admitted,
                        g.old,
                        g.both,
                        g.worst,
                        g.visible,
                        g.reads,
                        g.first_wait,
                        g.air.iter().sum::<u64>(),
                        g.replies[2],
                        g.collided,
                        g.packets[0],
                        g.packets[1],
                        g.replies[0],
                        g.replies[1],
                        g.author_withheld
                    )?;
                    for i in 0..MAX_WRITERS {
                        if i < load.active() {
                            write!(
                                out,
                                ",{},{},{}",
                                u8::from(g.stored[i]),
                                g.confirmed[i].map(|n| n.to_string()).unwrap_or_default(),
                                g.per_report[i]
                            )?;
                        } else {
                            write!(out, ",,,")?;
                        }
                    }
                    if detail {
                        write!(
                            out,
                            ",{},{},{},{}",
                            g.repeats.sent,
                            g.repeats.skipped,
                            g.repeats.denied,
                            g.author_withheld - g.repeats.denied
                        )?;
                    }
                    writeln!(out)?;
                }
            }
        }
    }
    Ok(())
}

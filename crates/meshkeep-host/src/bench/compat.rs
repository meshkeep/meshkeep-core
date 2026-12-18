//! Compatibility run: stock MeshCore next to a Meshkeep depot build (spec issue #68, ADR 0007).
//!
//! The bench has three nodes: a stock companion (`companion`, upstream a2921870), a stock repeater
//! (`repeater`) and the depot build under test (`depot`), a repeater build that answers its CLI and
//! is not a companion. The companion is the observer: its rx log (`PUSH_CODE_LOG_RX_DATA`) records
//! every raw packet it hears, and the run compares what the depot puts on air with what the stock
//! repeater puts on air for the same action. The repeater and the depot are driven over their CLI
//! (`advert`, `advert.zerohop`) and read (`neighbors`, `stats-packets`); both are reached on a
//! serial path or a `host:port` line bridge, so they can be on another host than the companion.
//!
//! Steps, each with its own verdict line in `notes.txt`:
//!
//! 1. The stock repeater's flood advert is the baseline. The depot's flood advert must have the
//!    same fields (header, path, key, timestamp, signature, flags, location block, name) bar the
//!    expected differences: key, timestamp, signature and name. The stock repeater must relay it
//!    (the original plus one path hash, payload untouched) and the companion must accept it.
//! 2. The same for zero-hop adverts, and each repeater must list the other as a neighbour.
//! 3. The companion floods an advert and a channel message. The stock repeater relays both; if the
//!    depot has repeat on it relays them too, and its relay must equal the stock relay but for the
//!    last path hash. The depot's packet counter must grow. A depot with repeat off
//!    cannot relay, so its relay checks are recorded as not run (bench images repeat).
//! 4. A direct trace through the stock repeater comes back with its hash and an SNR; through the
//!    depot too, if its repeat is on.
//! 5. The companion puts a sealed Meshkeep record on air, flood, with the stock repeater's hash as
//!    its path. The depot admits it and announces it along the reversed path and zero-hop. An
//!    announcement is a `RAW_CUSTOM` link packet (marker 0x6B, version 1, link kind 1): the companion
//!    must hear them, from the invite's depot ID when it names one, and one sent along the stock
//!    repeater's hash must be heard again with the hop used up.
//!
//! What is not checked: advert signatures (the host has no Ed25519; the companion accepting the
//! depot's advert is the evidence), and the radio settings of a node beyond `get radio` and
//! `get tx`, which report stored settings.

use meshkeep_companion::Event;
use meshkeep_companion::codes::push;
use meshkeep_core::channel;
use meshkeep_core::{
    ChannelSecret, MemberKeys, PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route, record,
};

use super::cli::CliReport;
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;
use crate::depot_cmd::hex;

pub const NAME: &str = "compat";
pub const COMPANION: &str = "companion";
pub const REPEATER: &str = "repeater";
pub const DEPOT: &str = "depot";

/// Channel the companion's ordinary text goes on. Fixed so repeated runs reuse one slot.
pub const CHANNEL_NAME: &str = "mk-compat";
pub const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x63, 0x6f, 0x6d, 0x70, 0x61, 0x74, 0x2d, 0x71, 0xb8, 0x03, 0xd5, 0x4e, 0x9a,
];

/// How long to listen after an action: a flood advert is about 1.2 s on air, plus the sender's
/// delay (1.5 s for a CLI advert) and a repeater's random relay delay.
pub const WAIT_MS: u64 = 20_000;
/// How long to listen for announcements: `HOLD` 20 s, then two announcements `ANN_GAP` 60 s apart,
/// with room for the repeater's forward.
pub const ANNOUNCE_WAIT_MS: u64 = 180_000;

const PT_ADVERT: u8 = 4;
const PT_GRP_TXT: u8 = 5;
/// Offset of the app data (flags) in an advert payload: key 32, timestamp 4, signature 64.
const ADVERT_APP: usize = 100;

// ---------------------------------------------------------------------------
// Packets heard

/// One packet in the companion's rx log.
#[derive(Clone, Debug)]
pub struct Heard {
    pub t_ms: u64,
    pub raw: Vec<u8>,
    pub pkt: Option<RawPacket>,
}

impl Heard {
    pub fn new(t_ms: u64, raw: Vec<u8>) -> Self {
        let pkt = RawPacket::decode(&raw).ok();
        Heard { t_ms, raw, pkt }
    }

    pub fn describe(&self) -> String {
        match &self.pkt {
            None => format!("unparsed {} bytes", self.raw.len()),
            Some(p) => format!(
                "type {} {} path [{}] payload {} bytes",
                p.payload_type,
                match p.route {
                    Route::Flood => "flood",
                    Route::ScopedFlood { .. } => "scoped flood",
                    Route::Direct => "direct",
                },
                hex(p.path.bytes()),
                p.payload.len()
            ),
        }
    }
}

/// Adverts of `key` in `heard`: the originals (no path) and the relays.
pub fn adverts_of<'a>(heard: &'a [Heard], key: &[u8; 32]) -> Vec<&'a RawPacket> {
    heard
        .iter()
        .filter_map(|h| h.pkt.as_ref())
        .filter(|p| {
            p.payload_type == PT_ADVERT && p.payload.len() >= 32 && p.payload[..32] == key[..]
        })
        .collect()
}

/// The origin of an advert: no path hops. `flood` picks the route.
pub fn origin_advert<'a>(heard: &'a [Heard], key: &[u8; 32], flood: bool) -> Option<&'a RawPacket> {
    adverts_of(heard, key)
        .into_iter()
        .find(|p| p.path.hops() == 0 && (p.route == Route::Direct) != flood)
}

/// The relay of a packet by the node with `key`: one more hop, ending in its hash.
pub fn relays_by<'a>(heard: &'a [Heard], ptype: u8, key: &[u8; 32]) -> Vec<&'a RawPacket> {
    heard
        .iter()
        .filter_map(|h| h.pkt.as_ref())
        .filter(|p| {
            p.payload_type == ptype
                && p.path.hops() > 0
                && p.path
                    .bytes()
                    .ends_with(&key[..usize::from(p.path.hash_size())])
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Field-by-field comparisons

/// The app data of an advert split into the part that must match between nodes (flags, location,
/// feature words) and the name.
fn advert_app(p: &RawPacket) -> Option<(&[u8], &[u8])> {
    let app = p.payload.get(ADVERT_APP..)?;
    let flags = *app.first()?;
    let mut i = 1;
    if flags & 0x10 != 0 {
        i += 8;
    }
    if flags & 0x20 != 0 {
        i += 2;
    }
    if flags & 0x40 != 0 {
        i += 2;
    }
    if i > app.len() {
        return None;
    }
    Some((&app[..i], &app[i..]))
}

/// What differs between a stock repeater's advert and ours, beyond the key, timestamp, signature
/// and name, which differ by nature. Empty when they match.
pub fn compare_adverts(stock: &RawPacket, ours: &RawPacket) -> Vec<String> {
    let mut d = Vec::new();
    if stock.route != ours.route {
        d.push(format!("route {:?} vs {:?}", stock.route, ours.route));
    }
    if stock.payload_type != ours.payload_type {
        d.push("payload type".into());
    }
    if stock.path.hops() != ours.path.hops() || stock.path.hash_size() != ours.path.hash_size() {
        d.push(format!(
            "path {} hops of {} bytes vs {} of {}",
            stock.path.hops(),
            stock.path.hash_size(),
            ours.path.hops(),
            ours.path.hash_size()
        ));
    }
    match (advert_app(stock), advert_app(ours)) {
        (Some((sf, sn)), Some((of, on))) => {
            if sf != of {
                d.push(format!("flags and location {} vs {}", hex(sf), hex(of)));
            }
            if sn.is_empty() != on.is_empty() {
                d.push("name present in one only".into());
            }
        }
        _ => d.push("advert too short to parse".into()),
    }
    d
}

/// What differs between a packet and its relay by a stock repeater: the relay is the same packet
/// with one hash added to the path. Empty when it is.
pub fn compare_relays(orig: &RawPacket, relay: &RawPacket) -> Vec<String> {
    let mut d = Vec::new();
    if orig.route != relay.route {
        d.push(format!("route {:?} vs {:?}", orig.route, relay.route));
    }
    if orig.payload_type != relay.payload_type {
        d.push("payload type".into());
    }
    if orig.payload != relay.payload {
        d.push("payload changed".into());
    }
    if orig.path.hash_size() != relay.path.hash_size() {
        d.push("path hash size changed".into());
    }
    if relay.path.hops() != orig.path.hops() + 1 {
        d.push(format!(
            "path {} hops, want {}",
            relay.path.hops(),
            orig.path.hops() + 1
        ));
    } else if !relay.path.bytes().starts_with(orig.path.bytes()) {
        d.push("path before the new hash changed".into());
    }
    d
}

/// What differs between two relays of the same packet, one by a stock repeater and one by ours,
/// beyond the last path hash. Empty when they match.
pub fn compare_relay_pair(stock: &RawPacket, ours: &RawPacket) -> Vec<String> {
    let mut d = Vec::new();
    if stock.route != ours.route {
        d.push("route".into());
    }
    if stock.payload_type != ours.payload_type {
        d.push("payload type".into());
    }
    if stock.payload != ours.payload {
        d.push("payload".into());
    }
    let (a, b) = (stock.path.bytes(), ours.path.bytes());
    let hs = usize::from(stock.path.hash_size());
    if stock.path.hash_size() != ours.path.hash_size() || a.len() != b.len() || a.len() < hs {
        d.push("path length".into());
    } else if a[..a.len() - hs] != b[..b.len() - hs] {
        d.push("path before the last hash".into());
    }
    d
}

/// The `recv` counter of a `stats-packets` reply.
pub fn stats_recv(reply: &str) -> Option<u32> {
    let rest = reply.split("\"recv\":").nth(1)?;
    let n: String = rest.chars().take_while(char::is_ascii_digit).collect();
    n.parse().ok()
}

/// Whether a `neighbors` reply lists the node with `key` (its first 4 bytes in hex).
pub fn lists_neighbour(reply: &str, key: &[u8; 32]) -> bool {
    let want = hex(&key[..4]).to_uppercase();
    reply.lines().any(|l| {
        l.trim_start_matches("-> ")
            .to_uppercase()
            .starts_with(&want)
    })
}

/// The fields of an announcement the run reads (wire format section 5, common layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Announce {
    pub depot: [u8; 4],
    pub epoch: u16,
    pub counter: u32,
}

/// An announcement is a `RAW_CUSTOM` packet: marker 0x6B, version 1 and link kind 1 in the next
/// byte, depot ID, store epoch, send counter. The MAC is not checked here.
pub fn parse_announce(p: &RawPacket) -> Option<Announce> {
    let b = &p.payload;
    if p.payload_type != PT_RAW_CUSTOM || b.len() < 12 || b[0] != 0x6b || b[1] != 0x11 {
        return None;
    }
    Some(Announce {
        depot: b[2..6].try_into().ok()?,
        epoch: u16::from_le_bytes([b[6], b[7]]),
        counter: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
    })
}

/// Every announcement in `heard`, with when it was heard.
pub fn announcements(heard: &[Heard]) -> Vec<(&Heard, Announce)> {
    heard
        .iter()
        .filter_map(|h| Some((h, parse_announce(h.pkt.as_ref()?)?)))
        .collect()
}

/// An announcement heard going along `hash` (the stock repeater's) and heard again, same payload,
/// with that hop used up, after it in the log: it went through the repeater. Returns both times.
pub fn forwarded_via(anns: &[(&Heard, Announce)], hash: &[u8]) -> Option<(u64, u64)> {
    for (i, (h, _)) in anns.iter().enumerate() {
        let p = h.pkt.as_ref()?;
        if p.route != Route::Direct || p.path.bytes() != hash {
            continue;
        }
        for (g, _) in &anns[i + 1..] {
            let q = g.pkt.as_ref()?;
            if q.path.hops() == 0 && q.payload == p.payload {
                return Some((h.t_ms, g.t_ms));
            }
        }
    }
    None
}

/// A `PUSH_CODE_TRACE_DATA` body: `[0, path_len, flags, tag, auth, hashes..., snrs..., final snr]`.
#[derive(Debug, PartialEq, Eq)]
pub struct Trace {
    pub tag: u32,
    pub hashes: Vec<u8>,
    pub snrs: usize,
}

pub fn parse_trace(body: &[u8]) -> Option<Trace> {
    let n = usize::from(*body.get(1)?);
    let flags = *body.get(2)?;
    let hash_size = 1usize << (flags & 3);
    let tag = u32::from_le_bytes(body.get(3..7)?.try_into().ok()?);
    let hashes = body.get(11..11 + n)?.to_vec();
    let rest = body.len().checked_sub(11 + n)?;
    // One SNR per hop, then the final one.
    let hops = n / hash_size;
    (rest == hops + 1).then_some(Trace {
        tag,
        hashes,
        snrs: hops,
    })
}

// ---------------------------------------------------------------------------
// The scenario

/// One step's result.
enum Step {
    Pass(String),
    Fail(String),
    /// Could not run on this build; recorded, not a failure.
    Skip(String),
}

pub struct Compat {
    run: u32,
    invite_keys: MemberKeys,
    /// Depot IDs the invite names; empty accepts an announcement from any depot.
    depots: Vec<[u8; 4]>,
}

impl Compat {
    /// `run` makes this run's text and tags differ from earlier runs'; `invite_secret` is the
    /// depot's channel, from the invite it was provisioned with.
    pub fn new(run: u32, invite_secret: ChannelSecret) -> Self {
        Compat {
            run,
            invite_keys: MemberKeys::derive(&invite_secret),
            depots: Vec::new(),
        }
    }

    /// Only announcements from these depot IDs count.
    pub fn with_depots(mut self, depots: Vec<[u8; 4]>) -> Self {
        self.depots = depots;
        self
    }

    /// The record the companion puts on air to make the depot announce.
    fn trigger(&self, hop: &[u8]) -> Vec<u8> {
        let hdr = record::RecordHeader {
            version: 1,
            kind: 1,
            attempt: 0,
            sender_prefix: *b"MKCP",
            sender_epoch: (self.run & 0xffff) as u16,
            sequence: 0,
            timestamp: self.run,
        };
        let mut text = heapless::String::new();
        let _ = text.push_str(&format!("compat run {}", self.run));
        let rec = record::build(&self.invite_keys, &hdr, &record::Content::Text(text))
            .expect("record fits")
            .to_vec();
        RawPacket {
            route: Route::Flood,
            payload_type: PT_GRP_DATA,
            path: Path::from_wire(hop.len() as u8, hop).expect("path"),
            payload: channel::seal(&self.invite_keys, &rec).expect("record fits"),
        }
        .encode()
        .expect("packet encodes")
        .to_vec()
    }
}

struct Ctx {
    co: usize,
    co_key: [u8; 32],
    rep_key: [u8; 32],
    dep_key: [u8; 32],
    dep_repeats: bool,
    slot: u8,
    rx: Vec<Heard>,
    pushes: Vec<(u8, Vec<u8>)>,
}

/// Listens on the companion for `ms`, keeping every rx log entry and push.
async fn listen<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    ctx: &mut Ctx,
    ms: u64,
) -> Result<(), BenchError> {
    let clock = nodes.clock.clone();
    let (mut rx, mut pushes) = (std::mem::take(&mut ctx.rx), std::mem::take(&mut ctx.pushes));
    let r = nodes
        .wait_event(ctx.co, ms, |e| {
            match e {
                Event::RxLog { raw, .. } => rx.push(Heard::new(clock.now_ms(), raw.clone())),
                Event::Other(c, b) => pushes.push((*c, b.clone())),
                _ => {}
            }
            false
        })
        .await;
    ctx.rx = rx;
    ctx.pushes = pushes;
    r?;
    Ok(())
}

fn note_heard<K: Connector, C: HostClock>(nodes: &Nodes<K, C>, from: &[Heard]) {
    for h in from {
        nodes.note(format!(
            "companion heard at {} ms: {}: {}",
            h.t_ms,
            h.describe(),
            hex(&h.raw)
        ));
    }
}

/// `path_hash` of a key at the width the packet uses.
fn hash1(key: &[u8; 32]) -> [u8; 1] {
    [key[0]]
}

impl Compat {
    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, BenchError> {
        let co = nodes.role(COMPANION)?;
        let rep = nodes.role(REPEATER)?;
        let dep = nodes.role(DEPOT)?;
        let rep_report: CliReport = nodes.nodes[rep]
            .cli_report
            .clone()
            .expect("read at connect");
        let dep_report: CliReport = nodes.nodes[dep]
            .cli_report
            .clone()
            .expect("read at connect");
        let co_key = nodes.nodes[co]
            .report
            .as_ref()
            .expect("read at connect")
            .me
            .public_key;
        if !rep_report.repeat {
            return Ok(Verdict::Inconclusive(
                "the stock repeater has repeat off: set repeat on".into(),
            ));
        }
        let keys = [co_key, rep_report.public_key, dep_report.public_key];
        if keys[0][0] == keys[1][0] || keys[0][0] == keys[2][0] || keys[1][0] == keys[2][0] {
            return Ok(Verdict::Inconclusive(
                "two nodes share the first key byte, so their path hashes cannot be told apart"
                    .into(),
            ));
        }
        nodes.note(format!("run {}", self.run));
        nodes.note(format!(
            "depot: {}, repeat {}; stock repeater: {}",
            dep_report.ver,
            if dep_report.repeat { "on" } else { "off" },
            rep_report.ver
        ));
        let Some(slot) = super::b4::load_channel(nodes, co, CHANNEL_NAME, CHANNEL_SECRET).await?
        else {
            return Ok(Verdict::Inconclusive(
                "companion has no empty channel slot".into(),
            ));
        };
        let mut ctx = Ctx {
            co,
            co_key,
            rep_key: rep_report.public_key,
            dep_key: dep_report.public_key,
            dep_repeats: dep_report.repeat,
            slot,
            rx: Vec::new(),
            pushes: Vec::new(),
        };
        let mut failed = Vec::new();
        let mut skipped = Vec::new();
        let mut result = |nodes: &Nodes<K, C>, part: &str, r: Step| match r {
            Step::Pass(s) => nodes.note(format!("{part}: pass, {s}")),
            Step::Fail(s) => {
                nodes.note(format!("{part}: FAIL, {s}"));
                failed.push(format!("{part}: {s}"));
            }
            Step::Skip(s) => {
                nodes.note(format!("{part}: not run, {s}"));
                skipped.push(part.to_string());
            }
        };

        // 1. Flood adverts: stock baseline, then ours.
        let mark = ctx.rx.len();
        nodes.cli_transmit(rep, "advert").await?;
        listen(nodes, &mut ctx, WAIT_MS).await?;
        note_heard(nodes, &ctx.rx[mark..]);
        let stock_flood = origin_advert(&ctx.rx[mark..], &ctx.rep_key, true).cloned();
        result(
            nodes,
            "stock repeater flood advert heard",
            match &stock_flood {
                Some(_) => Step::Pass("baseline".into()),
                None => Step::Fail("the companion heard no advert from the stock repeater".into()),
            },
        );

        let mark = ctx.rx.len();
        let pmark = ctx.pushes.len();
        nodes.cli_transmit(dep, "advert").await?;
        listen(nodes, &mut ctx, WAIT_MS).await?;
        note_heard(nodes, &ctx.rx[mark..]);
        let ours = origin_advert(&ctx.rx[mark..], &ctx.dep_key, true).cloned();
        result(
            nodes,
            "depot flood advert heard",
            match &ours {
                Some(_) => Step::Pass("flood, no path".into()),
                None => Step::Fail("the companion heard no flood advert from the depot".into()),
            },
        );
        if let (Some(s), Some(o)) = (&stock_flood, &ours) {
            let d = compare_adverts(s, o);
            result(
                nodes,
                "depot flood advert matches stock",
                if d.is_empty() {
                    Step::Pass("header, path, flags, location and name form equal".into())
                } else {
                    Step::Fail(d.join(", "))
                },
            );
        }
        if let Some(o) = &ours {
            let relays = relays_by(&ctx.rx[mark..], PT_ADVERT, &ctx.rep_key);
            let relay = relays.into_iter().find(|p| {
                p.payload[..32] == ctx.dep_key[..] && p.path.bytes() == hash1(&ctx.rep_key)
            });
            result(
                nodes,
                "stock repeater relays the depot advert",
                match relay {
                    None => Step::Fail("no relay with the stock repeater's hash".into()),
                    Some(r) => {
                        let d = compare_relays(o, r);
                        if d.is_empty() {
                            Step::Pass("same packet, one hash added".into())
                        } else {
                            Step::Fail(d.join(", "))
                        }
                    }
                },
            );
        }
        let accepted = ctx.pushes[pmark..].iter().any(|(c, b)| {
            (*c == push::ADVERT || *c == push::NEW_ADVERT)
                && b.len() >= 32
                && b[..32] == ctx.dep_key[..]
        });
        result(
            nodes,
            "companion accepts the depot advert",
            if accepted {
                Step::Pass("advert push naming the depot's key".into())
            } else {
                Step::Fail(
                    "no advert push for the depot's key (signature or format rejected?)".into(),
                )
            },
        );

        // 2. Zero-hop adverts and neighbours.
        let mark = ctx.rx.len();
        nodes.cli_transmit(rep, "advert.zerohop").await?;
        listen(nodes, &mut ctx, WAIT_MS).await?;
        nodes.cli_transmit(dep, "advert.zerohop").await?;
        listen(nodes, &mut ctx, WAIT_MS).await?;
        note_heard(nodes, &ctx.rx[mark..]);
        let stock_zero = origin_advert(&ctx.rx[mark..], &ctx.rep_key, false).cloned();
        let our_zero = origin_advert(&ctx.rx[mark..], &ctx.dep_key, false).cloned();
        result(
            nodes,
            "zero-hop adverts match stock",
            match (&stock_zero, &our_zero) {
                (Some(s), Some(o)) => {
                    let d = compare_adverts(s, o);
                    if d.is_empty() {
                        Step::Pass("equal".into())
                    } else {
                        Step::Fail(d.join(", "))
                    }
                }
                (None, _) => Step::Fail("no zero-hop advert from the stock repeater".into()),
                (_, None) => Step::Fail("no zero-hop advert from the depot".into()),
            },
        );
        let on_dep = nodes.cli(dep, "neighbors").await?;
        let on_rep = nodes.cli(rep, "neighbors").await?;
        result(
            nodes,
            "repeaters list each other as neighbours",
            match (
                lists_neighbour(&on_dep, &ctx.rep_key),
                lists_neighbour(&on_rep, &ctx.dep_key),
            ) {
                (true, true) => Step::Pass("both".into()),
                (a, b) => Step::Fail(format!(
                    "depot lists stock repeater: {a}; stock repeater lists depot: {b}"
                )),
            },
        );

        // 3. Companion traffic through both repeaters.
        let dep_before = stats_recv(&nodes.cli(dep, "stats-packets").await?);
        let rep_before = stats_recv(&nodes.cli(rep, "stats-packets").await?);
        let mark = ctx.rx.len();
        nodes
            .comp(co)?
            .send_self_advert(true)
            .await
            .map_err(nodes.radio_err(co))?;
        nodes.note("companion: flood advert");
        listen(nodes, &mut ctx, WAIT_MS).await?;
        let text = format!("mk-compat run {}", self.run);
        nodes
            .comp(co)?
            .send_channel_text(ctx.slot, self.run, &text)
            .await
            .map_err(nodes.radio_err(co))?;
        nodes.note(format!("companion: channel text {text:?}"));
        listen(nodes, &mut ctx, WAIT_MS).await?;
        note_heard(nodes, &ctx.rx[mark..]);
        let heard = &ctx.rx[mark..];
        for (what, ptype) in [("flood advert", PT_ADVERT), ("channel text", PT_GRP_TXT)] {
            let by_rep = relays_by(heard, ptype, &ctx.rep_key)
                .into_iter()
                .find(|p| p.path.hops() == 1 && relay_of_companion(p, ptype, &ctx.co_key))
                .cloned();
            result(
                nodes,
                &format!("stock repeater relays the companion {what}"),
                match &by_rep {
                    Some(r) if r.path.bytes() == hash1(&ctx.rep_key) => {
                        Step::Pass("one hop, its own hash".into())
                    }
                    Some(_) => Step::Fail("relay path is not its hash".into()),
                    None => Step::Fail("no relay heard".into()),
                },
            );
            let part = format!("depot relay of the {what} equals stock");
            if !ctx.dep_repeats {
                result(nodes, &part, Step::Skip("depot has repeat off".into()));
                continue;
            }
            let by_dep = relays_by(heard, ptype, &ctx.dep_key)
                .into_iter()
                .find(|p| p.path.hops() == 1 && relay_of_companion(p, ptype, &ctx.co_key))
                .cloned();
            result(
                nodes,
                &part,
                match (&by_rep, &by_dep) {
                    (Some(s), Some(o)) => {
                        let mut d = compare_relay_pair(s, o);
                        if o.path.bytes() != hash1(&ctx.dep_key) {
                            d.push("relay path is not the depot's hash".into());
                        }
                        if d.is_empty() {
                            Step::Pass("equal but for the last path hash".into())
                        } else {
                            Step::Fail(d.join(", "))
                        }
                    }
                    (_, None) => Step::Fail("depot has repeat on but no relay was heard".into()),
                    (None, _) => Step::Fail("no stock relay to compare with".into()),
                },
            );
        }
        let dep_after = stats_recv(&nodes.cli(dep, "stats-packets").await?);
        let rep_after = stats_recv(&nodes.cli(rep, "stats-packets").await?);
        result(
            nodes,
            "both repeaters count the companion's packets",
            match (dep_before, dep_after, rep_before, rep_after) {
                (Some(a), Some(b), Some(c), Some(d)) if b > a && d > c => Step::Pass(format!(
                    "depot recv {a} -> {b}, stock repeater recv {c} -> {d}"
                )),
                (Some(a), Some(b), Some(c), Some(d)) => Step::Fail(format!(
                    "depot recv {a} -> {b}, stock repeater recv {c} -> {d}"
                )),
                _ => Step::Fail("stats-packets reply not understood".into()),
            },
        );

        // 4. Trace.
        for (who, key, repeats) in [
            ("stock repeater", ctx.rep_key, true),
            ("depot", ctx.dep_key, ctx.dep_repeats),
        ] {
            let part = format!("trace through the {who}");
            if !repeats {
                result(nodes, &part, Step::Skip("depot has repeat off".into()));
                continue;
            }
            let tag = self.run.wrapping_add(u32::from(key[0]));
            let pmark = ctx.pushes.len();
            nodes
                .comp(co)?
                .send_trace(tag, 0x6b6d, 0, &hash1(&key))
                .await
                .map_err(nodes.radio_err(co))?;
            nodes.note(format!("companion: trace tag {tag:08x} via {:02x}", key[0]));
            listen(nodes, &mut ctx, WAIT_MS).await?;
            let got = ctx.pushes[pmark..]
                .iter()
                .filter(|(c, _)| *c == push::TRACE_DATA)
                .filter_map(|(_, b)| parse_trace(b))
                .find(|t| t.tag == tag);
            result(
                nodes,
                &part,
                match got {
                    Some(t) if t.hashes == hash1(&key) && t.snrs == 1 => {
                        Step::Pass("its hash and an SNR came back".into())
                    }
                    Some(t) => Step::Fail(format!("trace came back as {t:?}")),
                    None => Step::Fail("no trace data came back".into()),
                },
            );
        }

        // 5. Meshkeep announcements through the stock repeater.
        let trigger = self.trigger(&hash1(&ctx.rep_key));
        let mark = ctx.rx.len();
        nodes.send_raw(co, &trigger).await?;
        listen(nodes, &mut ctx, ANNOUNCE_WAIT_MS).await?;
        note_heard(nodes, &ctx.rx[mark..]);
        let all = announcements(&ctx.rx[mark..]);
        let ours: Vec<(&Heard, Announce)> = all
            .iter()
            .filter(|(_, a)| self.depots.is_empty() || self.depots.contains(&a.depot))
            .cloned()
            .collect();
        result(
            nodes,
            "depot announces",
            if ours.is_empty() && all.is_empty() {
                Step::Fail(
                    "no announcement heard (depot provisioned with this invite, depot on?)".into(),
                )
            } else if ours.is_empty() {
                Step::Fail(format!(
                    "announcements from depot {} only, the invite names {}",
                    hex(&all[0].1.depot),
                    self.depots
                        .iter()
                        .map(|d| hex(d))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            } else {
                let from = hex(&ours[0].1.depot);
                Step::Pass(format!(
                    "{} announcement packets from depot {from}{}",
                    ours.len(),
                    if self.depots.is_empty() {
                        " (the invite names no depot)"
                    } else {
                        ""
                    }
                ))
            },
        );
        result(
            nodes,
            "stock repeater forwards a depot announcement",
            match forwarded_via(&ours, &hash1(&ctx.rep_key)) {
                Some((sent, fwd)) => Step::Pass(format!(
                    "sent along the stock repeater's hash at {sent} ms, forwarded at {fwd} ms"
                )),
                None => Step::Fail(
                    "no announcement was heard both along the stock repeater's hash and after it"
                        .into(),
                ),
            },
        );

        if !skipped.is_empty() {
            nodes.note(format!("not run: {}", skipped.join("; ")));
        }
        Ok(if failed.is_empty() {
            Verdict::Pass
        } else {
            Verdict::Fail(failed.join("; "))
        })
    }
}

/// Whether `p`, a relay, carries what the companion sent: a flood of `ptype` that, for an advert,
/// is the companion's own.
fn relay_of_companion(p: &RawPacket, ptype: u8, co_key: &[u8; 32]) -> bool {
    p.route == Route::Flood
        && p.payload_type == ptype
        && (ptype != PT_ADVERT || p.payload[..32] == co_key[..])
}

impl Scenario for Compat {
    fn name(&self) -> &'static str {
        NAME
    }

    fn roles(&self) -> &'static [&'static str] {
        &[COMPANION, REPEATER, DEPOT]
    }

    fn channel_roles(&self) -> &'static [&'static str] {
        &[COMPANION]
    }

    fn cli_roles(&self) -> &'static [&'static str] {
        &[REPEATER, DEPOT]
    }

    fn plan(&self) -> Vec<Planned> {
        let cmd = |role, what: &str| Planned {
            role,
            what: what.into(),
            raw: Vec::new(),
        };
        vec![
            cmd(REPEATER, "CLI advert (flood), the baseline"),
            cmd(DEPOT, "CLI advert (flood)"),
            cmd(REPEATER, "CLI advert.zerohop"),
            cmd(DEPOT, "CLI advert.zerohop"),
            cmd(COMPANION, "CMD_SEND_SELF_ADVERT (flood)"),
            cmd(COMPANION, "CMD_SEND_CHANNEL_TXT_MSG on the bench channel mk-compat"),
            cmd(COMPANION, "CMD_SEND_TRACE_PATH via the stock repeater"),
            cmd(COMPANION, "CMD_SEND_TRACE_PATH via the depot (only if its repeat is on)"),
            Planned {
                role: COMPANION,
                what: "flood GRP_DATA record on the invite's channel, path set to the stock repeater's hash (shown with hash 00)".into(),
                raw: self.trigger(&[0]),
            },
        ]
    }

    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        _clock: &C,
    ) -> Verdict {
        match self.steps(nodes).await {
            Ok(v) => v,
            Err(e) => Verdict::Inconclusive(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advert(route: Route, path: &[u8], flags: u8, name: &str, key: u8) -> RawPacket {
        let mut p = vec![key; 32];
        p.extend_from_slice(&[1, 2, 3, 4]);
        p.extend_from_slice(&[key ^ 0x55; 64]);
        p.push(flags);
        p.extend_from_slice(name.as_bytes());
        RawPacket {
            route,
            payload_type: PT_ADVERT,
            path: Path::from_wire(path.len() as u8, path).unwrap(),
            payload: heapless::Vec::from_slice(&p).unwrap(),
        }
    }

    #[test]
    fn adverts_may_differ_in_key_timestamp_signature_and_name() {
        let a = advert(Route::Flood, &[], 0x82, "stock", 1);
        let mut b = advert(Route::Flood, &[], 0x82, "a longer depot name", 2);
        b.payload[32] = 99;
        assert!(compare_adverts(&a, &b).is_empty());
    }

    #[test]
    fn adverts_differ_in_route_flags_path_and_location() {
        let a = advert(Route::Flood, &[], 0x82, "x", 1);
        assert!(!compare_adverts(&a, &advert(Route::Direct, &[], 0x82, "x", 2)).is_empty());
        assert!(!compare_adverts(&a, &advert(Route::Flood, &[], 0x81, "x", 2)).is_empty());
        assert!(!compare_adverts(&a, &advert(Route::Flood, &[7], 0x82, "x", 2)).is_empty());
        // Location flag set on one side only: flags differ and the block is read.
        let mut loc = vec![0u8; 8];
        loc.extend_from_slice(b"x");
        let mut c = advert(Route::Flood, &[], 0x92, "", 2);
        c.payload.extend_from_slice(&loc).unwrap();
        let d = compare_adverts(&a, &c);
        assert!(d.iter().any(|s| s.contains("flags")), "{d:?}");
        // Name missing on one side.
        let n = advert(Route::Flood, &[], 0x02, "", 2);
        assert!(!compare_adverts(&a, &n).is_empty());
    }

    #[test]
    fn a_relay_is_the_packet_with_one_hash_added() {
        let o = advert(Route::Flood, &[], 0x82, "x", 1);
        let ok = advert(Route::Flood, &[9], 0x82, "x", 1);
        assert!(compare_relays(&o, &ok).is_empty());
        let mut changed = ok.clone();
        changed.payload[40] ^= 1;
        assert!(!compare_relays(&o, &changed).is_empty());
        let twice = advert(Route::Flood, &[9, 9], 0x82, "x", 1);
        assert!(!compare_relays(&o, &twice).is_empty());
        let moved = advert(Route::Flood, &[8], 0x82, "x", 1);
        let relayed_again = advert(Route::Flood, &[8, 9], 0x82, "x", 1);
        assert!(
            !compare_relays(&advert(Route::Flood, &[7], 0x82, "x", 1), &relayed_again).is_empty()
        );
        assert!(
            compare_relays(&advert(Route::Flood, &[8], 0x82, "x", 1), &relayed_again).is_empty()
        );
        let _ = moved;
    }

    #[test]
    fn two_relays_differ_only_in_the_last_hash() {
        let s = advert(Route::Flood, &[4, 9], 0x82, "x", 1);
        let o = advert(Route::Flood, &[4, 5], 0x82, "x", 1);
        assert!(compare_relay_pair(&s, &o).is_empty());
        let o2 = advert(Route::Flood, &[3, 5], 0x82, "x", 1);
        assert!(!compare_relay_pair(&s, &o2).is_empty());
        let o3 = advert(Route::Flood, &[5], 0x82, "x", 1);
        assert!(!compare_relay_pair(&s, &o3).is_empty());
    }

    #[test]
    fn stats_neighbours_and_trace_parse() {
        assert_eq!(stats_recv("{\"recv\":42,\"sent\":3}"), Some(42));
        assert_eq!(stats_recv("nothing"), None);
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&[0xab, 0xcd, 0x01, 0x02]);
        assert!(lists_neighbour("-> ABCD0102:5:20\n11223344:9:8", &k));
        assert!(lists_neighbour("11223344:9:8\nabcd0102:5:20", &k));
        assert!(!lists_neighbour("-none-", &k));
        // path_len 1, flags 0, tag 7, auth 0, hash 0x42, one SNR, final SNR.
        let body = [0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0x42, 0x28, 0x28];
        assert_eq!(
            parse_trace(&body),
            Some(Trace {
                tag: 7,
                hashes: vec![0x42],
                snrs: 1
            })
        );
        assert_eq!(parse_trace(&body[..13]), None);
    }
}

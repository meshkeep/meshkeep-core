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
use meshkeep_companion::codes::{push, resp};
use meshkeep_core::api::{Command, FORMAT_2};
use meshkeep_core::channel;
use meshkeep_core::record::{Content, Opened};
use meshkeep_core::{
    ChannelSecret, MemberKeys, PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route, record,
};

use super::cli::CliReport;
use super::rig::{LinkSession, MKCOMPANION as MK_ROLE};
use super::{
    BenchError, CMD_ADD_UPDATE_CONTACT, CMD_GET_CONTACTS, CMD_RESET_PATH, CMD_SEND_TXT_MSG,
    CMD_SET_ADVERT_NAME, Connector, Nodes, Planned, Scenario, Verdict,
};
use crate::clock::HostClock;
use crate::depot_cmd::hex;

pub const NAME: &str = "compat";
pub const COMPANION: &str = "companion";
pub const REPEATER: &str = "repeater";
pub const DEPOT: &str = "depot";
pub const MKCOMPANION: &str = "mkcompanion";
/// How long the companion-under-test checks listen for ordinary traffic.
pub const COMPANION_WAIT_MS: u64 = 10_000;
const RESP_END_OF_CONTACTS: u8 = 4;
/// Short listen after contact sync for any late Meshkeep frame.
const MK_STOCK_TAIL_MS: u64 = 2_000;
const PT_TXT_MSG: u8 = 2;
const PT_TRACE: u8 = 9;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnderTest {
    Depot,
    Companion,
}

pub struct Compat {
    run: u32,
    invite_keys: MemberKeys,
    /// Depot IDs the invite names; empty accepts an announcement from any depot.
    depots: Vec<[u8; 4]>,
    /// The invite text, needed to join our companion in the companion layout.
    invite_text: String,
    under_test: UnderTest,
}

impl Compat {
    /// `run` makes this run's text and tags differ from earlier runs'; `invite_secret` is the
    /// depot's channel, from the invite it was provisioned with.
    pub fn new(run: u32, invite_secret: ChannelSecret) -> Self {
        Compat {
            run,
            invite_keys: MemberKeys::derive(&invite_secret),
            depots: Vec::new(),
            invite_text: String::new(),
            under_test: UnderTest::Depot,
        }
    }

    /// Only announcements from these depot IDs count.
    pub fn with_depots(mut self, depots: Vec<[u8; 4]>) -> Self {
        self.depots = depots;
        self
    }

    /// Run the companion-under-test layout rather than the depot one.
    pub fn with_under_test_companion(mut self) -> Self {
        self.under_test = UnderTest::Companion;
        self
    }

    /// The invite text used to join our companion.
    pub fn with_invite_text(mut self, text: String) -> Self {
        self.invite_text = text;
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

// ---------------------------------------------------------------------------
// Companion under test

async fn stock_exchange_on<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    idx: usize,
    clock: &C,
    frame: &[u8],
    want: u8,
) -> Result<Vec<u8>, BenchError> {
    let name = nodes.nodes[idx].spec.name.clone();
    let mut s = LinkSession::new(nodes, idx, clock.clone())?;
    s.stock_exchange(frame, want)
        .await
        .map_err(|e| BenchError::Config(format!("{name}: {e}")))
}

async fn listen_on<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    idx: usize,
    clock: &C,
    ms: u64,
    heard: &mut Vec<Heard>,
) -> Result<Vec<(u8, Vec<u8>)>, BenchError> {
    let mut s = LinkSession::new(nodes, idx, clock.clone())?;
    s.listen(ms).await;
    let pushes = s.take_stock_pushes();
    heard.extend(s.take_heard());
    Ok(pushes)
}

fn contact_frame(pubkey: &[u8; 32], name: &str) -> Vec<u8> {
    let mut f = vec![CMD_ADD_UPDATE_CONTACT];
    f.extend_from_slice(pubkey);
    f.push(1); // chat
    f.push(0);
    f.push(0xff); // out_path unknown
    f.extend_from_slice(&[0u8; 64]);
    let mut n = name.as_bytes().to_vec();
    n.resize(32, 0);
    f.extend_from_slice(&n);
    f.extend_from_slice(&0u32.to_le_bytes());
    f
}

fn set_name_frame(name: &str) -> Vec<u8> {
    let mut f = vec![CMD_SET_ADVERT_NAME];
    f.extend_from_slice(name.as_bytes());
    f
}

fn send_channel_text_frame(slot: u8, ts: u32, text: &str) -> Vec<u8> {
    let mut f = vec![
        meshkeep_companion::codes::cmd::SEND_CHANNEL_TXT_MSG,
        0,
        slot,
    ];
    f.extend_from_slice(&ts.to_le_bytes());
    f.extend_from_slice(text.as_bytes());
    f
}

fn send_txt_frame(recipient: &[u8; 32], ts: u32, text: &str) -> Vec<u8> {
    let mut f = vec![CMD_SEND_TXT_MSG, 0, 0];
    f.extend_from_slice(&ts.to_le_bytes());
    f.extend_from_slice(&recipient[..6]);
    f.extend_from_slice(text.as_bytes());
    f
}

fn reset_path_frame(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut f = vec![CMD_RESET_PATH];
    f.extend_from_slice(pubkey);
    f
}

async fn reset_paths_on_both<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    mk: usize,
    obs: usize,
    clock: &C,
    mk_key: &[u8; 32],
    obs_key: &[u8; 32],
) -> Result<(), BenchError> {
    stock_exchange_on(nodes, obs, clock, &reset_path_frame(mk_key), resp::OK).await?;
    stock_exchange_on(nodes, mk, clock, &reset_path_frame(obs_key), resp::OK).await?;
    Ok(())
}

fn trace_frame(tag: u32, auth: u32, path: &[u8]) -> Vec<u8> {
    let mut f = vec![meshkeep_companion::codes::cmd::SEND_TRACE_PATH];
    f.extend_from_slice(&tag.to_le_bytes());
    f.extend_from_slice(&auth.to_le_bytes());
    f.push(0);
    f.extend_from_slice(path);
    f
}

/// What differs between two packets that must be equal byte for byte.
fn compare_exact(a: &RawPacket, b: &RawPacket) -> Vec<String> {
    let mut d = Vec::new();
    if a.route != b.route {
        d.push(format!("route {:?} vs {:?}", a.route, b.route));
    }
    if a.payload_type != b.payload_type {
        d.push(format!(
            "payload type {} vs {}",
            a.payload_type, b.payload_type
        ));
    }
    if a.path.hash_size() != b.path.hash_size() || a.path.hops() != b.path.hops() {
        d.push(format!(
            "path {} hops of {} vs {} of {}",
            a.path.hops(),
            a.path.hash_size(),
            b.path.hops(),
            b.path.hash_size()
        ));
    }
    if a.path.bytes() != b.path.bytes() {
        d.push(format!(
            "path bytes [{}] vs [{}]",
            hex(a.path.bytes()),
            hex(b.path.bytes())
        ));
    }
    if a.payload != b.payload {
        d.push(format!(
            "payload {} vs {} bytes differ",
            a.payload.len(),
            b.payload.len()
        ));
    }
    d
}

/// What differs between two direct messages: route, type, path and total
/// length must match, and the payload must match byte for byte once the two
/// leading hashes (destination and source) are swapped.
fn compare_direct_swapped(a: &RawPacket, b: &RawPacket) -> Vec<String> {
    let mut d = Vec::new();
    if a.route != b.route {
        d.push(format!("route {:?} vs {:?}", a.route, b.route));
    }
    if a.payload_type != b.payload_type {
        d.push(format!(
            "payload type {} vs {}",
            a.payload_type, b.payload_type
        ));
    }
    if a.path.hash_size() != b.path.hash_size()
        || a.path.hops() != b.path.hops()
        || a.path.bytes() != b.path.bytes()
    {
        d.push(format!(
            "path [{}] vs [{}]",
            hex(a.path.bytes()),
            hex(b.path.bytes())
        ));
    }
    if a.payload.len() != b.payload.len() {
        d.push(format!(
            "payload length {} vs {}",
            a.payload.len(),
            b.payload.len()
        ));
    } else if a.payload.len() < 2 {
        d.push("payload shorter than the two hashes".into());
    } else {
        let mut swapped = b.payload.clone();
        swapped.swap(0, 1);
        if a.payload != swapped {
            let at = a
                .payload
                .iter()
                .zip(swapped.iter())
                .position(|(x, y)| x != y);
            d.push(match at {
                Some(i) => format!("payload differs at byte {i} beyond the swapped hashes"),
                None => "payload differs".into(),
            });
        }
    }
    d
}

fn find_origin(heard: &[Heard], ptype: u8, flood: bool) -> Option<&RawPacket> {
    heard.iter().filter_map(|h| h.pkt.as_ref()).find(|p| {
        p.payload_type == ptype && p.path.hops() == 0 && (p.route == Route::Direct) != flood
    })
}

fn find_direct_origin(heard: &[Heard], ptype: u8) -> Result<Option<&RawPacket>, String> {
    let mut nonzero = None;
    for p in heard.iter().filter_map(|h| h.pkt.as_ref()) {
        if p.payload_type != ptype || p.route != Route::Direct {
            continue;
        }
        if p.path.hops() == 0 {
            return Ok(Some(p));
        }
        if nonzero.is_none() {
            nonzero = Some(p);
        }
    }
    match nonzero {
        Some(p) => Err(format!(
            "Direct packet has {} hop(s) and path [{}], want zero hops",
            p.path.hops(),
            hex(p.path.bytes())
        )),
        None => Ok(None),
    }
}

fn record_result<K: Connector, C: HostClock>(
    nodes: &Nodes<K, C>,
    failed: &mut Vec<String>,
    part: &str,
    r: Result<String, String>,
) {
    match r {
        Ok(s) => nodes.note(format!("{part}: pass, {s}")),
        Err(s) => {
            nodes.note(format!("{part}: FAIL, {s}"));
            failed.push(format!("{part}: {s}"));
        }
    }
}

impl Compat {
    async fn companion_steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        clock: &C,
    ) -> Result<Verdict, BenchError> {
        let mk = nodes.role(MK_ROLE)?;
        let obs = nodes.role(COMPANION)?;
        let rep = nodes.role(REPEATER)?;
        let rep_report: CliReport = nodes.nodes[rep]
            .cli_report
            .clone()
            .expect("read at connect");
        let mk_report = nodes.nodes[mk].report.clone().expect("read at connect");
        let obs_report = nodes.nodes[obs].report.clone().expect("read at connect");
        let mk_key = mk_report.me.public_key;
        let obs_key = obs_report.me.public_key;
        let rep_key = rep_report.public_key;
        if !rep_report.repeat {
            return Ok(Verdict::Inconclusive(
                "the stock repeater has repeat off: set repeat on".into(),
            ));
        }
        let keys = [mk_key, obs_key, rep_key];
        if keys[0][0] == keys[1][0] || keys[0][0] == keys[2][0] || keys[1][0] == keys[2][0] {
            return Ok(Verdict::Inconclusive(
                "two nodes share the first key byte, so their path hashes cannot be told apart"
                    .into(),
            ));
        }
        if self.invite_text.is_empty() {
            return Ok(Verdict::Inconclusive(
                "no invite text for the companion under test".into(),
            ));
        }
        nodes.note(format!("run {}", self.run));
        nodes.note(format!(
            "companion under test: {}, stock companion observer: {}, stock repeater: {}",
            mk_report.device.version, obs_report.device.version, rep_report.ver
        ));
        nodes.check_settings_now(mk).await?;
        nodes.check_settings_now(obs).await?;
        let mut failed: Vec<String> = Vec::new();

        // Load the ordinary bench channel on both companions and keep the slots.
        let Some(mk_slot) =
            super::b4::load_channel(nodes, mk, CHANNEL_NAME, CHANNEL_SECRET).await?
        else {
            return Ok(Verdict::Inconclusive(
                "companion under test has no empty channel slot".into(),
            ));
        };
        let Some(obs_slot) =
            super::b4::load_channel(nodes, obs, CHANNEL_NAME, CHANNEL_SECRET).await?
        else {
            return Ok(Verdict::Inconclusive(
                "stock companion observer has no empty channel slot".into(),
            ));
        };

        // A stock handshake and contact sync on our companion must see no
        // Meshkeep response or push code.
        let stock_frames = {
            let name = nodes.nodes[mk].spec.name.clone();
            let mut s = LinkSession::new(nodes, mk, clock.clone())?;
            let mut seen = Vec::new();
            match s
                .stock_exchange(
                    &[meshkeep_companion::codes::cmd::DEVICE_QUERY, 3],
                    resp::DEVICE_INFO,
                )
                .await
            {
                Ok(_) => seen.extend(s.last_frames()),
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!(
                        "{name}: stock device query: {e}"
                    )));
                }
            }
            let mut app = vec![
                meshkeep_companion::codes::cmd::APP_START,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            app.extend_from_slice(b"mkhost-bench");
            match s.stock_exchange(&app, resp::SELF_INFO).await {
                Ok(_) => seen.extend(s.last_frames()),
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!(
                        "{name}: stock app start: {e}"
                    )));
                }
            }
            match s
                .stock_until(&[CMD_GET_CONTACTS], RESP_END_OF_CONTACTS)
                .await
            {
                Ok(frames) => seen.extend(frames),
                Err(e) => return Ok(Verdict::Inconclusive(format!("{name}: contact sync: {e}"))),
            }
            match s.stock_listen(MK_STOCK_TAIL_MS).await {
                Ok(frames) => seen.extend(frames),
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!(
                        "{name}: after contact sync: {e}"
                    )));
                }
            }
            seen
        };
        let leaked: Vec<u8> = stock_frames
            .iter()
            .filter_map(|f| f.first().copied())
            .filter(|c| *c == 0x50 || *c == 0xD0)
            .collect();
        record_result(
            nodes,
            &mut failed,
            "stock handshake and contact sync see no Meshkeep frame",
            if leaked.is_empty() {
                Ok(format!(
                    "{} stock frames seen, all clear",
                    stock_frames.len()
                ))
            } else {
                Err(format!(
                    "Meshkeep code frame(s) seen: {}",
                    leaked
                        .iter()
                        .map(|c| format!("{c:02x}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            },
        );

        // Same advert name and each other as contacts, so the same action can
        // be byte-compared between the two boards.
        let same_name = "mkcompat";
        let orig_mk_name = mk_report.me.name.clone();
        let orig_obs_name = obs_report.me.name.clone();
        let outcome: Result<Verdict, BenchError> = async {
        stock_exchange_on(nodes, mk, clock, &set_name_frame(same_name), resp::OK).await?;
        stock_exchange_on(nodes, obs, clock, &set_name_frame(same_name), resp::OK).await?;
        stock_exchange_on(
            nodes,
            mk,
            clock,
            &contact_frame(&obs_key, "observer"),
            resp::OK,
        )
        .await?;
        stock_exchange_on(
            nodes,
            obs,
            clock,
            &contact_frame(&mk_key, "companion"),
            resp::OK,
        )
        .await?;
        nodes.note(format!(
            "set both companions' advert name to {same_name:?} for the byte comparison (was {orig_mk_name:?} and {orig_obs_name:?})"
        ));

        let mut mk_heard: Vec<Heard> = Vec::new();
        let mut obs_heard: Vec<Heard> = Vec::new();

        // 1. Flood adverts, both ways.
        let mk_mark = mk_heard.len();
        stock_exchange_on(nodes, obs, clock, &[7, 1], resp::OK).await?;
        let _ = listen_on(nodes, mk, clock, COMPANION_WAIT_MS, &mut mk_heard).await?;
        let obs_advert = origin_advert(&mk_heard[mk_mark..], &obs_key, true).cloned();
        let obs_mark = obs_heard.len();
        stock_exchange_on(nodes, mk, clock, &[7, 1], resp::OK).await?;
        let _ = listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?;
        let mk_advert = origin_advert(&obs_heard[obs_mark..], &mk_key, true).cloned();
        let advert_part = match (&obs_advert, &mk_advert) {
            (Some(a), Some(b)) => {
                let d = compare_adverts(a, b);
                if d.is_empty() {
                    Ok("stock and ours match but for key, timestamp, signature and name".into())
                } else {
                    Err(d.join(", "))
                }
            }
            (None, _) => {
                Err("companion under test heard no flood advert from the stock observer".into())
            }
            (_, None) => {
                Err("stock observer heard no flood advert from the companion under test".into())
            }
        };
        record_result(nodes, &mut failed, "flood adverts match stock, both ways", advert_part);

        // 2. Channel messages, both ways, byte-compared.
        let ts = self.run;
        let text = format!("mk-compat run {} ordinary", self.run);
        let mk_mark = mk_heard.len();
        stock_exchange_on(
            nodes,
            obs,
            clock,
            &send_channel_text_frame(obs_slot, ts, &text),
            resp::OK,
        )
        .await?;
        let _ = listen_on(nodes, mk, clock, COMPANION_WAIT_MS, &mut mk_heard).await?;
        let obs_chan = find_origin(&mk_heard[mk_mark..], 5, true).cloned();
        let obs_mark = obs_heard.len();
        stock_exchange_on(
            nodes,
            mk,
            clock,
            &send_channel_text_frame(mk_slot, ts, &text),
            resp::OK,
        )
        .await?;
        let _ = listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?;
        let mk_chan = find_origin(&obs_heard[obs_mark..], 5, true).cloned();
        let chan_part = match (&obs_chan, &mk_chan) {
            (Some(a), Some(b)) => {
                let d = compare_exact(a, b);
                if d.is_empty() {
                    Ok(format!(
                        "{} byte packet identical both ways",
                        a.payload.len() + 2
                    ))
                } else {
                    Err(d.join(", "))
                }
            }
            (None, _) => {
                Err("companion under test heard no channel message from the stock observer".into())
            }
            (_, None) => {
                Err("stock observer heard no channel message from the companion under test".into())
            }
        };
        record_result(nodes, &mut failed, "channel messages match stock, both ways", chan_part);

        // 3. Direct messages, both ways. Reset both contact paths before each
        // send so both messages go flood with an empty path and match stock.
        let dm_text = format!("mk-compat dm {}", self.run);
        reset_paths_on_both(nodes, mk, obs, clock, &mk_key, &obs_key).await?;
        let mk_mark = mk_heard.len();
        stock_exchange_on(
            nodes,
            obs,
            clock,
            &send_txt_frame(&mk_key, ts, &dm_text),
            resp::SENT,
        )
        .await?;
        let _ = listen_on(nodes, mk, clock, COMPANION_WAIT_MS, &mut mk_heard).await?;
        let obs_dm = find_origin(&mk_heard[mk_mark..], PT_TXT_MSG, true).cloned();
        reset_paths_on_both(nodes, mk, obs, clock, &mk_key, &obs_key).await?;
        let obs_mark = obs_heard.len();
        stock_exchange_on(
            nodes,
            mk,
            clock,
            &send_txt_frame(&obs_key, ts, &dm_text),
            resp::SENT,
        )
        .await?;
        let _ = listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?;
        let mk_dm = find_origin(&obs_heard[obs_mark..], PT_TXT_MSG, true).cloned();
        let dm_part = match (&obs_dm, &mk_dm) {
            (Some(a), Some(b)) => {
                let d = compare_direct_swapped(a, b);
                if d.is_empty() {
                    Ok(format!(
                        "flood, empty path, {} payload bytes identical apart from the swapped hashes",
                        a.payload.len()
                    ))
                } else {
                    Err(d.join(", "))
                }
            }
            (None, _) => Err(
                "companion under test heard no flood direct message from the stock observer".into(),
            ),
            (_, None) => Err(
                "stock observer heard no flood direct message from the companion under test".into(),
            ),
        };
        record_result(
            nodes,
            &mut failed,
            "direct messages match stock, both ways",
            dm_part,
        );

        // With the path learned by the flood exchange, send one message each
        // way and require Direct on both, byte-identical apart from the swapped
        // hashes.
        let ts_direct = ts.wrapping_add(1);
        let dm_direct_text = format!("mk-compat dm direct {}", self.run);
        let mk_mark = mk_heard.len();
        stock_exchange_on(
            nodes,
            obs,
            clock,
            &send_txt_frame(&mk_key, ts_direct, &dm_direct_text),
            resp::SENT,
        )
        .await?;
        let _ = listen_on(nodes, mk, clock, COMPANION_WAIT_MS, &mut mk_heard).await?;
        let obs_direct = find_direct_origin(&mk_heard[mk_mark..], PT_TXT_MSG);
        let obs_mark = obs_heard.len();
        stock_exchange_on(
            nodes,
            mk,
            clock,
            &send_txt_frame(&obs_key, ts_direct, &dm_direct_text),
            resp::SENT,
        )
        .await?;
        let _ = listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?;
        let mk_direct = find_direct_origin(&obs_heard[obs_mark..], PT_TXT_MSG);
        let direct_part = match (&obs_direct, &mk_direct) {
            (Err(e), _) => Err(format!(
                "companion under test heard a Direct packet with a non-zero hop count: {e}"
            )),
            (_, Err(e)) => Err(format!(
                "stock observer heard a Direct packet with a non-zero hop count: {e}"
            )),
            (Ok(Some(a)), Ok(Some(b))) => {
                let d = compare_direct_swapped(a, b);
                if d.is_empty() {
                    Ok(format!(
                        "route Direct, {} payload bytes identical apart from the swapped hashes",
                        a.payload.len()
                    ))
                } else {
                    Err(d.join(", "))
                }
            }
            (Ok(None), _) => Err(
                "companion under test heard no zero-hop Direct message from the stock observer"
                    .into(),
            ),
            (_, Ok(None)) => Err(
                "stock observer heard no zero-hop Direct message from the companion under test"
                    .into(),
            ),
        };
        record_result(
            nodes,
            &mut failed,
            "direct messages match stock along the learned path, both ways",
            direct_part,
        );

        // 4. Path discovery by trace through the stock repeater, both ways.
        let tag_a = self.run.wrapping_add(0x11);
        let tag_b = self.run.wrapping_add(0x22);
        let mk_mark = mk_heard.len();
        let rep_hash = [rep_key[0]];
        let mut pushes: Vec<(u8, Vec<u8>)> = Vec::new();
        stock_exchange_on(
            nodes,
            obs,
            clock,
            &trace_frame(tag_a, 0x6b6d, &rep_hash),
            resp::SENT,
        )
        .await?;
        pushes.extend(listen_on(nodes, mk, clock, COMPANION_WAIT_MS, &mut mk_heard).await?);
        let obs_trace = find_origin(&mk_heard[mk_mark..], PT_TRACE, false).cloned();
        pushes.extend(listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?);
        let obs_mark = obs_heard.len();
        stock_exchange_on(
            nodes,
            mk,
            clock,
            &trace_frame(tag_b, 0x6b6d, &rep_hash),
            resp::SENT,
        )
        .await?;
        pushes.extend(listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?);
        let mk_trace = find_origin(&obs_heard[obs_mark..], PT_TRACE, false).cloned();
        pushes.extend(listen_on(nodes, mk, clock, COMPANION_WAIT_MS, &mut mk_heard).await?);
        let mut trace_problem: Option<String> = None;
        match (&obs_trace, &mk_trace) {
            (Some(a), Some(b)) => {
                // The trace tags differ only so the two responses can be told apart;
                // rewrite them to the same tag before comparing the wire shape.
                let mut a2 = a.clone();
                let mut b2 = b.clone();
                if a2.payload.len() >= 4 && b2.payload.len() >= 4 {
                    a2.payload[0..4].fill(0);
                    b2.payload[0..4].fill(0);
                }
                let d = compare_exact(&a2, &b2);
                if !d.is_empty() {
                    trace_problem = Some(d.join(", "));
                }
            }
            (None, _) => {
                trace_problem =
                    Some("companion under test heard no trace from the stock observer".into())
            }
            (_, None) => {
                trace_problem =
                    Some("stock observer heard no trace from the companion under test".into())
            }
        }
        let got_trace = |pushes: &[(u8, Vec<u8>)], tag: u32| {
            pushes
                .iter()
                .filter(|(c, _)| *c == push::TRACE_DATA)
                .filter_map(|(_, b)| parse_trace(b))
                .find(|t| t.tag == tag)
        };
        if trace_problem.is_none() {
            let got_mk = got_trace(&pushes, tag_b);
            let got_obs = got_trace(&pushes, tag_a);
            match (got_obs, got_mk) {
                (Some(t), Some(u))
                    if t.hashes == rep_hash
                        && u.hashes == rep_hash
                        && t.snrs == 1
                        && u.snrs == 1 => {}
                (a, b) => {
                    trace_problem = Some(format!(
                        "trace responses not both one hop through the repeater: our {a:?}, stock {b:?}"
                    ));
                }
            }
        }
        record_result(nodes, &mut failed,

            "path discovery matches stock, both ways",
            match trace_problem {
                None => Ok(
                    "trace packets byte-identical and both responses returned the repeater hash"
                        .into(),
                ),
                Some(e) => Err(e),
            },
        );

        // 5. A Meshkeep flood from our companion passes the stock repeater.
        let mesh_text = format!("mk-compat meshkeep run {}", self.run);
        let mesh_ref = {
            let mut r = [0u8; 12];
            r[0..4].copy_from_slice(&self.run.to_le_bytes());
            r[11] = 0x5a;
            r
        };
        let mesh_channel = self.invite_keys.channel_hash;
        {
            let name = nodes.nodes[mk].spec.name.clone();
            let mut s = LinkSession::new(nodes, mk, clock.clone())?;
            if let Err(e) = s.hello().await {
                return Ok(Verdict::Inconclusive(format!("{name}: HELLO: {e}")));
            }
            if let Err(e) = s.set_clock(self.run).await {
                return Ok(Verdict::Inconclusive(format!("{name}: SET_CLOCK: {e}")));
            }
            if let Err(e) = s.configure_invite(self.invite_text.as_bytes()).await {
                return Ok(Verdict::Inconclusive(format!("{name}: join: {e}")));
            }
            let cmd = Command::Send {
                channel: Some(mesh_channel),
                reference: mesh_ref,
                text: &mesh_text,
            };
            let bytes = match cmd.encode(FORMAT_2) {
                Ok(b) => b,
                Err(e) => return Ok(Verdict::Inconclusive(format!("encode Send: {e:?}"))),
            };
            if let Err(e) = s.command(&bytes).await {
                return Ok(Verdict::Inconclusive(format!("{name}: Meshkeep Send: {e}")));
            }
        }
        let _ = listen_on(nodes, obs, clock, COMPANION_WAIT_MS, &mut obs_heard).await?;
        let flood = obs_heard.iter().filter_map(|h| h.pkt.as_ref()).find(|p| {
            p.payload_type == PT_GRP_DATA
                && p.path.hops() == 0
                && p.payload.first() == Some(&mesh_channel)
        });
        let mesh_part = match flood {
            None => Err("stock observer heard no Meshkeep flood from the companion".into()),
            Some(p) => {
                let text_ok = channel::open(&self.invite_keys, &p.payload)
                    .ok()
                    .and_then(|rec| record::open(&self.invite_keys, &rec).ok())
                    .is_some_and(|o| {
                        matches!(o, Opened::Known { content: Content::Text(t), .. } if t.as_str() == mesh_text)
                    });
                if !text_ok {
                    Err("Meshkeep flood did not decrypt to the sent text".into())
                } else {
                    let relay = relays_by(&obs_heard, PT_GRP_DATA, &rep_key)
                        .into_iter()
                        .find(|r| r.payload == p.payload);
                    match relay {
                        Some(r) => Ok(format!(
                            "meshkeep flood {} bytes relayed by stock repeater, path [{}]",
                            p.payload.len() + 2,
                            hex(r.path.bytes())
                        )),
                        None => Err("stock repeater did not relay the Meshkeep flood".into()),
                    }
                }
            }
        };
        record_result(nodes, &mut failed,

            "Meshkeep flood from our companion passes the stock repeater",
            mesh_part,
        );

            Ok(if failed.is_empty() {
                Verdict::Pass
            } else {
                Verdict::Fail(failed.join("; "))
            })
        }
        .await;
        // Restore the bench names on every exit path.
        let _ = stock_exchange_on(nodes, mk, clock, &set_name_frame(&orig_mk_name), resp::OK).await;
        let _ =
            stock_exchange_on(nodes, obs, clock, &set_name_frame(&orig_obs_name), resp::OK).await;
        outcome
    }
}

impl Scenario for Compat {
    fn name(&self) -> &'static str {
        NAME
    }

    fn roles(&self) -> &'static [&'static str] {
        match self.under_test {
            UnderTest::Depot => &[COMPANION, REPEATER, DEPOT],
            UnderTest::Companion => &[MKCOMPANION, COMPANION, REPEATER],
        }
    }

    fn channel_roles(&self) -> &'static [&'static str] {
        match self.under_test {
            UnderTest::Depot => &[COMPANION],
            UnderTest::Companion => &[MKCOMPANION, COMPANION],
        }
    }

    fn cli_roles(&self) -> &'static [&'static str] {
        match self.under_test {
            UnderTest::Depot => &[REPEATER, DEPOT],
            UnderTest::Companion => &[REPEATER],
        }
    }

    fn admin_roles(&self) -> &'static [&'static str] {
        match self.under_test {
            UnderTest::Depot => &[],
            UnderTest::Companion => &[MKCOMPANION, COMPANION],
        }
    }

    fn meshkeep_roles(&self) -> &'static [&'static str] {
        match self.under_test {
            UnderTest::Depot => &[],
            UnderTest::Companion => &[MKCOMPANION],
        }
    }

    fn plan(&self) -> Vec<Planned> {
        let cmd = |role, what: &str| Planned {
            role,
            what: what.into(),
            raw: Vec::new(),
        };
        if self.under_test == UnderTest::Companion {
            return vec![
                cmd(
                    MKCOMPANION,
                    "stock handshake, contact sync and ordinary channel traffic (no Meshkeep frame)",
                ),
                cmd(
                    COMPANION,
                    "stock observer sends ordinary advert, channel message, direct message and trace",
                ),
                cmd(
                    MKCOMPANION,
                    "companion sends the same advert, channel message, direct message and trace for byte comparison",
                ),
                cmd(
                    MKCOMPANION,
                    "Meshkeep join from the invite and a COMMAND Send flood",
                ),
                cmd(REPEATER, "stock repeater relays the Meshkeep flood"),
            ];
        }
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
        clock: &C,
    ) -> Verdict {
        let r = match self.under_test {
            UnderTest::Depot => self.steps(nodes).await,
            UnderTest::Companion => self.companion_steps(nodes, clock).await,
        };
        match r {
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
    fn direct_messages_must_match_after_swapping_hashes() {
        let packet = |route, dest, src, body: &[u8]| {
            let mut payload = vec![dest, src];
            payload.extend_from_slice(body);
            RawPacket {
                route,
                payload_type: PT_TXT_MSG,
                path: Path::empty(1),
                payload: heapless::Vec::from_slice(&payload).unwrap(),
            }
        };
        let a = packet(Route::Flood, 0x26, 0x98, &[1, 2, 3]);
        let b = packet(Route::Flood, 0x98, 0x26, &[1, 2, 3]);
        assert!(compare_direct_swapped(&a, &b).is_empty());
        let wrong_route = packet(Route::Direct, 0x98, 0x26, &[1, 2, 3]);
        assert!(!compare_direct_swapped(&a, &wrong_route).is_empty());
        let wrong_byte = packet(Route::Flood, 0x98, 0x26, &[1, 2, 4]);
        assert!(!compare_direct_swapped(&a, &wrong_byte).is_empty());
        let wrong_len = packet(Route::Flood, 0x98, 0x26, &[1, 2]);
        assert!(!compare_direct_swapped(&a, &wrong_len).is_empty());
    }

    #[test]
    fn direct_packet_with_a_non_zero_hop_count_is_reported_distinctly() {
        let payload = heapless::Vec::from_slice(&[0x26, 0x98, 1, 2]).unwrap();
        let one_hop = RawPacket {
            route: Route::Direct,
            payload_type: PT_TXT_MSG,
            path: Path::from_wire(1, &[0x21]).unwrap(),
            payload: payload.clone(),
        };
        let heard = vec![Heard::new(0, one_hop.encode().unwrap().to_vec())];
        let err = find_direct_origin(&heard, PT_TXT_MSG).unwrap_err();
        assert!(
            err.contains("Direct packet has 1 hop") && err.contains("want zero hops"),
            "{err}"
        );
        assert!(find_direct_origin(&[], PT_TXT_MSG).unwrap().is_none());
        let zero_hop = RawPacket {
            route: Route::Direct,
            payload_type: PT_TXT_MSG,
            path: Path::empty(1),
            payload,
        };
        let heard = vec![Heard::new(0, zero_hop.encode().unwrap().to_vec())];
        assert!(find_direct_origin(&heard, PT_TXT_MSG).unwrap().is_some());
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

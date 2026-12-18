//! What the single-companion scenarios (b1, b2, b3, b5, b7) share.
//!
//! The bench has one stock companion, one stock repeater and one Meshkeep depot build with repeat
//! on. The companion puts raw packets on air and logs every packet it hears (`PUSH_CODE_LOG_RX_DATA`),
//! so it is both sender and listener. The depot build is a repeater too, so it stands in for the
//! second repeater B; the stock repeater is A. Neither repeater is on a channel the scenarios use,
//! so a depot never admits or announces what they send: it acts as a plain repeater.
//!
//! Nothing here transmits except through [`Nodes::send_raw`], which re-reads the sender's radio
//! settings and refuses off the bench settings.

use meshkeep_companion::Event;
use meshkeep_core::record::{self, Content, RecordHeader};
use meshkeep_core::{ChannelSecret, MemberKeys, RawPacket};

use super::cli::CliReport;
use super::compat::Heard;
use super::{BenchError, Connector, Nodes, Verdict};
use crate::clock::HostClock;
use crate::depot_cmd::hex;

pub use super::compat::{COMPANION, DEPOT, REPEATER};

/// How long to listen after a flood: it is on air for up to 1.5 s, and a repeater relays after a
/// random delay.
pub const WAIT_MS: u64 = 20_000;

/// The nodes of a run and what the companion has heard.
pub struct Rig {
    pub co: usize,
    pub rep: usize,
    pub dep: usize,
    pub rep_key: [u8; 32],
    pub dep_key: [u8; 32],
    pub rx: Vec<Heard>,
}

/// The leading `hs` bytes of a key: a node's hash in a path of `hs`-byte hashes.
pub fn hash_of(key: &[u8; 32], hs: usize) -> &[u8] {
    &key[..hs]
}

impl Rig {
    /// Reads and notes every node, and refuses a bench the scenarios cannot tell apart: a repeater
    /// with repeat off, or two nodes whose `hs`-byte hashes are equal.
    pub async fn open<K: Connector, C: HostClock>(
        nodes: &mut Nodes<K, C>,
        run: u32,
        hs: usize,
    ) -> Result<Rig, BenchError> {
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
        let co_report = nodes.nodes[co].report.clone().expect("read at connect");
        let co_key = co_report.me.public_key;
        if !rep_report.repeat {
            return Err(BenchError::Config(
                "the stock repeater has repeat off: set repeat on".into(),
            ));
        }
        if !dep_report.repeat {
            return Err(BenchError::Config(
                "the depot has repeat off: it stands in for the second repeater, use a bench image with repeat on"
                    .into(),
            ));
        }
        let keys = [co_key, rep_report.public_key, dep_report.public_key];
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            if hash_of(&keys[a], hs) == hash_of(&keys[b], hs) {
                return Err(BenchError::Config(format!(
                    "two nodes share their first {hs} key byte(s), so their path hashes cannot be told apart"
                )));
            }
        }
        nodes.note(format!("run {run}"));
        nodes.note(format!(
            "companion: firmware {} ({}, v{}), key {}",
            co_report.device.version,
            co_report.device.build_date,
            co_report.device.firmware_ver,
            hex(&co_key[..4])
        ));
        nodes.note(format!(
            "stock repeater A: {}, key {}, repeat on",
            rep_report.ver,
            hex(&rep_report.public_key[..4])
        ));
        nodes.note(format!(
            "depot B (stands in for a second repeater): {}, key {}, repeat on",
            dep_report.ver,
            hex(&dep_report.public_key[..4])
        ));
        Ok(Rig {
            co,
            rep,
            dep,
            rep_key: rep_report.public_key,
            dep_key: dep_report.public_key,
            rx: Vec::new(),
        })
    }

    /// Listens on the companion for `ms`, keeping every rx log entry.
    pub async fn listen<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        ms: u64,
    ) -> Result<(), BenchError> {
        let clock = nodes.clock.clone();
        let mut rx = std::mem::take(&mut self.rx);
        let r = nodes
            .wait_event(self.co, ms, |e| {
                if let Event::RxLog { raw, .. } = e {
                    rx.push(Heard::new(clock.now_ms(), raw.clone()));
                }
                false
            })
            .await;
        self.rx = rx;
        r?;
        Ok(())
    }

    /// The companion puts `raw` on air and listens for `ms`. Returns what it heard meanwhile.
    pub async fn send<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        what: &str,
        raw: &[u8],
        ms: u64,
    ) -> Result<Vec<Heard>, BenchError> {
        let mark = self.rx.len();
        nodes.note(format!("companion: {what}"));
        nodes.send_raw(self.co, raw).await?;
        self.listen(nodes, ms).await?;
        let heard = self.rx[mark..].to_vec();
        for h in &heard {
            nodes.note(format!(
                "companion heard at {} ms: {}: {}",
                h.t_ms,
                h.describe(),
                hex(&h.raw)
            ));
        }
        if heard.is_empty() {
            nodes.note("companion heard nothing");
        }
        Ok(heard)
    }
}

/// Packets in `heard` that carry the same payload as `orig`, whatever their path.
pub fn copies<'a>(heard: &'a [Heard], orig: &RawPacket) -> Vec<&'a RawPacket> {
    heard
        .iter()
        .filter_map(|h| h.pkt.as_ref())
        .filter(|p| p.payload_type == orig.payload_type && p.payload == orig.payload)
        .collect()
}

/// The flood relay of `orig` by the node with `key`: the same packet with that node's `hs`-byte
/// hash added to the path.
pub fn relay_by<'a>(
    heard: &'a [Heard],
    orig: &RawPacket,
    key: &[u8; 32],
    hs: usize,
) -> Option<&'a RawPacket> {
    copies(heard, orig).into_iter().find(|p| {
        p.route == orig.route
            && usize::from(p.path.hash_size()) == hs
            && p.path.hops() == orig.path.hops() + 1
            && p.path.bytes().starts_with(orig.path.bytes())
            && p.path.bytes().ends_with(hash_of(key, hs))
    })
}

/// A relay's path as text, for evidence: `path_len` byte and the hashes.
pub fn path_text(p: &RawPacket) -> String {
    format!(
        "path_len 0x{:02x} [{}]",
        p.path.path_len_byte(),
        hex(p.path.bytes())
    )
}

/// A sealed Meshkeep text record: header with the run number, text padded with dots to at least
/// `len` bytes.
pub fn text_record(
    keys: &MemberKeys,
    tag: [u8; 4],
    run: u32,
    seq: u32,
    label: &str,
    len: usize,
) -> Vec<u8> {
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: tag,
        sender_epoch: (run & 0xffff) as u16,
        sequence: seq,
        timestamp: run,
    };
    let mut text = heapless::String::new();
    let _ = text.push_str(&format!("{label} run {run}"));
    // 16 header and 8 tag bytes around the text.
    while text.len() < len.saturating_sub(24) && text.push('.').is_ok() {}
    record::build(keys, &hdr, &Content::Text(text))
        .expect("bench record fits")
        .to_vec()
}

/// Member keys for a scenario's own channel. No depot holds it, so no depot stores or announces.
pub fn keys_for(secret: [u8; 16]) -> MemberKeys {
    MemberKeys::derive(&ChannelSecret(secret))
}

/// A number from a flat JSON reply (`stats-packets`, `stats-radio`).
pub fn json_u64(reply: &str, key: &str) -> Option<u64> {
    let rest = reply.split(&format!("\"{key}\":")).nth(1)?;
    let n: String = rest.chars().take_while(char::is_ascii_digit).collect();
    n.parse().ok()
}

/// The parts of a run: each passes or fails with a reason, and the verdict is the sum.
#[derive(Default)]
pub struct Parts {
    failed: Vec<String>,
}

impl Parts {
    pub fn check<K: Connector, C: HostClock>(
        &mut self,
        nodes: &Nodes<K, C>,
        part: &str,
        r: Result<String, String>,
    ) {
        match r {
            Ok(s) => nodes.note(format!("{part}: pass, {s}")),
            Err(s) => {
                nodes.note(format!("{part}: FAIL, {s}"));
                self.failed.push(format!("{part}: {s}"));
            }
        }
    }

    pub fn verdict(self) -> Verdict {
        if self.failed.is_empty() {
            Verdict::Pass
        } else {
            Verdict::Fail(self.failed.join("; "))
        }
    }
}

/// Depot ID and store epoch on the bench's own link packets. No depot has them.
pub const LINK_DEPOT: meshkeep_core::DepotId = meshkeep_core::DepotId([0xb5, 0xb5, 0xb5, 0xb5]);
pub const LINK_EPOCH: meshkeep_core::StoreEpoch = meshkeep_core::StoreEpoch(0xb5b5);

/// A sealed announcement payload (link kind 1, with MAC) that names `prefixes` packets and was
/// sent along `via`. `n` makes each one different.
pub fn announce_payload(
    keys: &MemberKeys,
    n: u32,
    via: &meshkeep_core::Path,
    prefixes: usize,
) -> Vec<u8> {
    use meshkeep_core::link::{Announce, LinkHeader, LinkKind, seal};
    let body = Announce {
        depot_time: n,
        oldest_age: 0,
        held: prefixes as u16,
        newest_index: n,
        fingerprint: n.rotate_left(7),
        via: via.clone(),
        prefixes: (0..prefixes)
            .map(|i| meshkeep_core::Prefix([n as u8, i as u8, 0xb5, 0x05]))
            .collect(),
    }
    .encode_body();
    let hdr = LinkHeader {
        kind: LinkKind::Announce,
        depot: LINK_DEPOT,
        epoch: LINK_EPOCH,
        n: (n + 1).to_le_bytes(),
    };
    seal(
        &keys.link(LINK_DEPOT),
        &hdr,
        0,
        &body,
        true,
        via.bytes().len(),
    )
    .expect("announcement seals")
    .to_vec()
}

/// A direct `RAW_CUSTOM` packet along `path` carrying `payload`.
pub fn direct_custom(path: meshkeep_core::Path, payload: &[u8]) -> RawPacket {
    RawPacket {
        route: meshkeep_core::Route::Direct,
        payload_type: meshkeep_core::PT_RAW_CUSTOM,
        path,
        payload: heapless::Vec::from_slice(payload).expect("payload fits"),
    }
}

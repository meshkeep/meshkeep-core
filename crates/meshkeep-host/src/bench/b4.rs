//! Bench test 4: stock companion delivery (spec `docs/open-questions.md`, Bench tests, item 4;
//! spec issue #32).
//!
//! Both nodes are stock companions (upstream a2921870 with the bench radio settings; on this bench
//! a Heltec V3 flashed with `Heltec_v3_companion_radio_usb` as sender and a Wio Tracker L1 as
//! receiver). A Meshkeep depot cannot be the sender: it answers stock commands as unsupported.
//! The sender puts sealed Meshkeep records on air with `CMD_SEND_RAW_PACKET`; the receiver has the
//! bench channel loaded, and only the receiver is sent `CMD_SET_CHANNEL`. Parts:
//!
//! 1. Live: a flood `GRP_DATA` (header 0x19) with a full-size record (149 raw bytes) while the
//!    receiver's app is connected. Expect a messages-waiting push, then channel data from
//!    `CMD_SYNC_NEXT_MESSAGE`.
//! 2. Zero-hop `GRP_DATA` (header 0x1A, `path_len` 0x00): channel data as in part 1.
//! 3. Zero-hop `RAW_CUSTOM` (header 0x3E): a raw data push with the same payload.
//! 4. Offline queue: the receiver's link is closed, a flood `GRP_DATA` is sent, the link is
//!    reopened and the record is fetched with `CMD_SYNC_NEXT_MESSAGE`. Over USB serial the
//!    firmware cannot tell the app has gone (`ArduinoSerialInterface.cpp:16` always says
//!    connected, at a2921870), so this shows the queue keeps the record across a closed link;
//!    over TCP the firmware also sees the disconnect (`SerialWifiInterface.cpp:170`).
//!
//! Channel data passes when `data_type` is Meshkeep's, `data_len` equals the record length, the
//! bytes equal the record sent and its inner tag verifies. Whether a stock repeater forwards the
//! zero-hop packets needs a repeater on the bench and is not part of this run.
//!
//! Packets carry a run number (the wall clock at start), so a re-run is not dropped by the
//! radios' duplicate tables.

use meshkeep_companion::Event;
use meshkeep_core::channel::{self, DATA_TYPE};
use meshkeep_core::record::{self, Content, Opened, RecordHeader};
use meshkeep_core::{
    ChannelSecret, MemberKeys, PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route,
};

use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;
use crate::depot_cmd::hex;

pub const NAME: &str = "b4";
pub const SENDER: &str = "sender";
pub const RECEIVER: &str = "receiver";

/// The bench channel loaded on the receiver. Fixed so repeated runs reuse one slot.
pub const CHANNEL_NAME: &str = "mk-bench";
pub const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x62, 0x65, 0x6e, 0x63, 0x68, 0x2d, 0x34, 0x9c, 0x1e, 0x52, 0xa7, 0x0b, 0xd3,
];

/// How long to wait for a packet to arrive: a 149-byte packet is 1.43 s on air, plus the
/// sender's transmit delay.
pub const WAIT_MS: u64 = 15_000;
/// How long the receiver stays disconnected after the queued packet is sent.
pub const OFFLINE_MS: u64 = 15_000;
/// Most queued messages read while looking for one.
const MAX_SYNC: usize = 64;
/// First 4 bytes of the record header's sender: "MKB4".
const SENDER_PREFIX: [u8; 4] = *b"MKB4";

/// The packets one run sends.
#[derive(Clone, Debug)]
struct Packets {
    live: (Vec<u8>, Vec<u8>),
    zero_hop: (Vec<u8>, Vec<u8>),
    custom: (Vec<u8>, Vec<u8>),
    queued: (Vec<u8>, Vec<u8>),
}

pub struct B4 {
    keys: MemberKeys,
    run: u32,
    packets: Packets,
}

/// A record of at least `len` bytes: header with the run number, text padded with dots.
pub(crate) fn build_record(
    keys: &MemberKeys,
    run: u32,
    seq: u32,
    label: &str,
    len: usize,
) -> Vec<u8> {
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: SENDER_PREFIX,
        sender_epoch: (run & 0xffff) as u16,
        sequence: seq,
        timestamp: run,
    };
    // 16 header and 8 tag bytes around the text.
    let mut text = heapless::String::new();
    let _ = text.push_str(&format!("bench 4 {label} run {run}"));
    while text.len() < len.saturating_sub(24) && text.push('.').is_ok() {}
    record::build(keys, &hdr, &Content::Text(text))
        .expect("bench record fits")
        .to_vec()
}

fn grp_data(keys: &MemberKeys, route: Route, record: &[u8]) -> Vec<u8> {
    RawPacket {
        route,
        payload_type: PT_GRP_DATA,
        path: Path::empty(1),
        payload: channel::seal(keys, record).expect("bench record fits"),
    }
    .encode()
    .expect("bench packet encodes")
    .to_vec()
}

impl B4 {
    /// `run` distinguishes this run's packets from earlier runs'.
    pub fn new(run: u32) -> Self {
        let keys = MemberKeys::derive(&ChannelSecret(CHANNEL_SECRET));
        let live = build_record(&keys, run, 0, "live", channel::MAX_RECORD);
        let zero = build_record(&keys, run, 1, "zero-hop", 0);
        let queued = build_record(&keys, run, 2, "queued", channel::MAX_RECORD);
        let mut custom = b"mk-b4 raw custom ".to_vec();
        custom.extend_from_slice(&run.to_le_bytes());
        let custom_raw = RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: Path::empty(1),
            payload: heapless::Vec::from_slice(&custom).expect("fits"),
        }
        .encode()
        .expect("encodes")
        .to_vec();
        let packets = Packets {
            live: (grp_data(&keys, Route::Flood, &live), live),
            zero_hop: (grp_data(&keys, Route::Direct, &zero), zero),
            custom: (custom_raw, custom),
            queued: (grp_data(&keys, Route::Flood, &queued), queued),
        };
        B4 { keys, run, packets }
    }

    /// Checks channel data against the record sent; `Err` says what differs.
    fn check(&self, got: Option<Event>, slot: u8, want: &[u8]) -> Result<String, String> {
        let Some(Event::ChannelData {
            channel_idx,
            path_len,
            data_type,
            data,
            ..
        }) = got
        else {
            return Err("no channel data".into());
        };
        if channel_idx != slot {
            return Err(format!("channel {channel_idx}, want {slot}"));
        }
        if data_type != DATA_TYPE {
            return Err(format!("data_type {data_type:04x}, want {DATA_TYPE:04x}"));
        }
        if data.len() != want.len() {
            return Err(format!("data_len {}, want {}", data.len(), want.len()));
        }
        if data != want {
            return Err("data differs from the record sent".into());
        }
        match record::open(&self.keys, &data) {
            Ok(Opened::Known { .. }) => {}
            Ok(Opened::Unreadable { .. }) => return Err("record unreadable".into()),
            Err(e) => return Err(format!("inner tag: {e:?}")),
        }
        let path = path_len.map_or("direct".to_string(), |p| format!("path_len {p}"));
        Ok(format!("data_len {}, tag verified, {path}", data.len()))
    }
}

/// Finds the receiver's slot holding the bench channel, or loads it into the first empty one.
pub(crate) async fn load_channel<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    rx: usize,
    name: &str,
    secret: [u8; 16],
) -> Result<Option<u8>, BenchError> {
    let max = nodes.nodes[rx]
        .report
        .as_ref()
        .map_or(0, |r| r.device.max_channels);
    let err = nodes.radio_err(rx);
    let mut empty = None;
    for slot in 0..max {
        let ch = match nodes.comp(rx)?.get_channel(slot).await {
            Ok(ch) => ch,
            Err(meshkeep_companion::Error::Radio(_)) => break,
            Err(e) => return Err(err(e)),
        };
        if ch.secret == secret {
            nodes.note(format!("receiver: channel {name} already in slot {slot}"));
            return Ok(Some(slot));
        }
        if empty.is_none() && ch.name.is_empty() && ch.secret == [0; 16] {
            empty = Some(slot);
        }
    }
    let Some(slot) = empty else { return Ok(None) };
    nodes
        .comp(rx)?
        .set_channel(slot, name, secret)
        .await
        .map_err(err)?;
    nodes.note(format!("receiver: channel {name} loaded into slot {slot}"));
    Ok(Some(slot))
}

/// Reads the offline queue until channel data on `slot`, or until it is empty.
async fn sync_for<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    rx: usize,
    slot: u8,
) -> Result<Option<Event>, BenchError> {
    let err = nodes.radio_err(rx);
    for _ in 0..MAX_SYNC {
        match nodes.comp(rx)?.sync_next_message().await.map_err(&err)? {
            None => return Ok(None),
            Some(ev @ Event::ChannelData { channel_idx, .. }) if channel_idx == slot => {
                return Ok(Some(ev));
            }
            Some(other) => nodes.note(format!("receiver: queued, skipped: {other:?}")),
        }
    }
    Ok(None)
}

/// Waits for the messages-waiting push, then reads the queue.
async fn live_channel_data<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    rx: usize,
    slot: u8,
) -> Result<Option<Event>, BenchError> {
    let w = nodes
        .wait_event(rx, WAIT_MS, |e| matches!(e, Event::MessagesWaiting))
        .await?;
    if w.is_none() {
        // Still read the queue, so the evidence says whether the data arrived without a push.
        let queued = sync_for(nodes, rx, slot).await?;
        nodes.note(format!(
            "receiver: no messages-waiting push; queue {}",
            if queued.is_some() {
                "holds the data"
            } else {
                "empty"
            }
        ));
        return Ok(None);
    }
    sync_for(nodes, rx, slot).await
}

impl B4 {
    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, BenchError> {
        let tx = nodes.role(SENDER)?;
        let rx = nodes.role(RECEIVER)?;
        nodes.note(format!("run {}", self.run));
        let Some(slot) = load_channel(nodes, rx, CHANNEL_NAME, CHANNEL_SECRET).await? else {
            return Ok(Verdict::Inconclusive(
                "receiver has no empty channel slot".into(),
            ));
        };
        if let Some(ev) = sync_for(nodes, rx, u8::MAX).await? {
            nodes.note(format!("receiver: stale message {ev:?}"));
        }
        nodes.note("receiver: offline queue drained");

        let mut failed = Vec::new();
        let mut result = |nodes: &Nodes<K, C>, part: &str, r: Result<String, String>| match r {
            Ok(s) => nodes.note(format!("{part}: pass, {s}")),
            Err(s) => {
                nodes.note(format!("{part}: FAIL, {s}"));
                failed.push(format!("{part}: {s}"));
            }
        };

        // 1. Live flood.
        let (raw, rec) = self.packets.live.clone();
        nodes.send_raw(tx, &raw).await?;
        let got = live_channel_data(nodes, rx, slot).await?;
        result(nodes, "live flood", self.check(got, slot, &rec));

        // 2. Zero-hop channel data.
        let (raw, rec) = self.packets.zero_hop.clone();
        nodes.send_raw(tx, &raw).await?;
        let got = live_channel_data(nodes, rx, slot).await?;
        result(nodes, "zero-hop GRP_DATA", self.check(got, slot, &rec));

        // 3. Zero-hop raw custom.
        let (raw, payload) = self.packets.custom.clone();
        nodes.send_raw(tx, &raw).await?;
        let got = nodes
            .wait_event(rx, WAIT_MS, |e| matches!(e, Event::RawData { .. }))
            .await?;
        let r = match got {
            Some(Event::RawData { payload: p, .. }) if p == payload => {
                Ok(format!("{} bytes", p.len()))
            }
            Some(Event::RawData { payload: p, .. }) => Err(format!("payload {}", hex(&p))),
            _ => Err("no raw data push".into()),
        };
        result(nodes, "zero-hop RAW_CUSTOM", r);

        // 4. Offline queue.
        let (raw, rec) = self.packets.queued.clone();
        nodes.disconnect(rx);
        nodes.send_raw(tx, &raw).await?;
        nodes.sleep(OFFLINE_MS).await;
        nodes.connect(rx).await?;
        nodes.note("receiver: reconnected");
        let got = sync_for(nodes, rx, slot).await?;
        result(nodes, "offline queue", self.check(got, slot, &rec));

        nodes.note(
            "not run: stock repeater check of the zero-hop packets (no repeater on this bench)",
        );
        Ok(Verdict::from_checks(
            failed,
            vec!["stock repeater check of the zero-hop packets (no repeater on this bench)".into()],
        ))
    }
}

impl Scenario for B4 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn roles(&self) -> &'static [&'static str] {
        &[SENDER, RECEIVER]
    }

    fn channel_roles(&self) -> &'static [&'static str] {
        &[RECEIVER]
    }

    fn plan(&self) -> Vec<Planned> {
        let p = &self.packets;
        vec![
            Planned {
                role: SENDER,
                what: format!("live flood GRP_DATA, record {} bytes", p.live.1.len()),
                raw: p.live.0.clone(),
            },
            Planned {
                role: SENDER,
                what: format!("zero-hop GRP_DATA, record {} bytes", p.zero_hop.1.len()),
                raw: p.zero_hop.0.clone(),
            },
            Planned {
                role: SENDER,
                what: "zero-hop RAW_CUSTOM".into(),
                raw: p.custom.0.clone(),
            },
            Planned {
                role: SENDER,
                what: format!(
                    "flood GRP_DATA with the receiver disconnected, record {} bytes",
                    p.queued.1.len()
                ),
                raw: p.queued.0.clone(),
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

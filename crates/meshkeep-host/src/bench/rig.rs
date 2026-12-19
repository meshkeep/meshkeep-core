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

use std::collections::VecDeque;

use meshkeep_companion::{Event, Transport};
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

/// The bench file role of our Meshkeep companion build.
pub const MKCOMPANION: &str = "mkcompanion";

/// A status line from a stock or Meshkeep companion link, with clock deadlines.
pub struct LinkSession<'a, T: Transport, C: HostClock> {
    t: &'a mut T,
    clock: C,
    client: meshkeep_core::proto::client::Client,
    pushes: VecDeque<Vec<u8>>,
    /// Raw packets heard in PUSH_CODE_LOG_RX_DATA pushes, in order.
    pub heard: Vec<Heard>,
    /// Every frame received during the last stock exchange.
    pub last_frames: Vec<Vec<u8>>,
    /// Stock pushes seen (code, body after the code).
    pub stock_pushes: Vec<(u8, Vec<u8>)>,
    pub hello: Option<meshkeep_core::proto::client::HelloReply>,
}

impl<'a, T: Transport, C: HostClock> LinkSession<'a, T, C> {
    pub fn new(t: &'a mut T, clock: C) -> Self {
        Self {
            t,
            clock,
            client: meshkeep_core::proto::client::Client::new(meshkeep_core::proto::F_MAX, 1),
            pushes: VecDeque::new(),
            heard: Vec::new(),
            last_frames: Vec::new(),
            stock_pushes: Vec::new(),
            hello: None,
        }
    }

    fn note_frame(&mut self, frame: &[u8]) {
        if frame.is_empty() {
            return;
        }
        if frame.len() >= 3 && frame[0] == meshkeep_companion::codes::push::LOG_RX_DATA {
            self.heard
                .push(Heard::new(self.clock.now_ms(), frame[3..].to_vec()));
        } else if frame[0] >= 0x80 && frame[0] != meshkeep_core::proto::PUSH_CODE_MESHKEEP {
            self.stock_pushes.push((frame[0], frame[1..].to_vec()));
        }
    }

    /// One frame from the radio, or `None` after `ms` on the clock.
    async fn recv_raw(&mut self, ms: u64) -> Option<Vec<u8>> {
        let clock = self.clock.clone();
        let sleep = clock.sleep_ms(ms);
        tokio::pin!(sleep);
        let f = tokio::select! {
            biased;
            r = self.t.recv() => r.ok()?,
            _ = &mut sleep => return None,
        };
        self.note_frame(&f);
        Some(f)
    }

    /// Waits up to `ms` on the clock and records every rx-log push heard.
    pub async fn listen(&mut self, ms: u64) {
        let deadline = self.clock.now_ms().saturating_add(ms);
        loop {
            let now = self.clock.now_ms();
            if now >= deadline {
                return;
            }
            let _ = self.recv_raw(deadline - now).await;
        }
    }

    async fn wait_exchange(
        &mut self,
        ex: &mut meshkeep_core::proto::client::Exchange,
    ) -> Result<meshkeep_core::proto::client::Step, String> {
        let clock = self.clock.clone();
        let sleep = clock.sleep_ms(meshkeep_core::proto::client::REPLY_TIMEOUT_MS);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                r = self.t.recv() => {
                    let f = r.map_err(|e| e.to_string())?;
                    self.note_frame(&f);
                    if f.first() == Some(&meshkeep_core::proto::PUSH_CODE_MESHKEEP) {
                        self.pushes.push_back(f);
                        continue;
                    }
                    match ex.on_frame(&f) {
                        meshkeep_core::proto::client::Step::Wait => {}
                        s => return Ok(s),
                    }
                }
                _ = &mut sleep => return Ok(ex.on_timeout()),
            }
        }
    }

    pub async fn exchange(
        &mut self,
        mut ex: meshkeep_core::proto::client::Exchange,
    ) -> Result<meshkeep_core::proto::client::Response, String> {
        use meshkeep_core::proto::client::{Failure, Step};
        let mut step = ex.start();
        loop {
            match step {
                Step::Send(f) => {
                    self.t.send(&f).await.map_err(|e| e.to_string())?;
                    step = self.wait_exchange(&mut ex).await?;
                }
                Step::Done(r) => return Ok(r),
                Step::Failed(Failure::NoReply) => return Err("no reply".into()),
                Step::Failed(Failure::LostReply) => return Err("lost reply".into()),
                Step::Failed(Failure::Sequence) => return Err("bad sequence".into()),
                Step::Wait => step = self.wait_exchange(&mut ex).await?,
            }
        }
    }

    pub async fn hello(&mut self) -> Result<meshkeep_core::proto::client::HelloReply, String> {
        let ex = self.client.hello(meshkeep_core::api::FORMAT_2);
        let r = self.exchange(ex).await?;
        if r.status != meshkeep_core::proto::OK {
            return Err(format!(
                "HELLO refused: {}",
                meshkeep_core::proto::client::status_name(r.status)
            ));
        }
        let h = meshkeep_core::proto::client::HelloReply::parse(&r.body)
            .ok_or_else(|| "HELLO reply not understood".to_string())?;
        self.hello = Some(h);
        Ok(h)
    }

    pub async fn set_clock(&mut self, unix: u32) -> Result<(), String> {
        let ex = self.client.set_clock(unix);
        let r = self.exchange(ex).await?;
        if r.status != meshkeep_core::proto::OK {
            return Err(format!(
                "SET_CLOCK refused: {}",
                meshkeep_core::proto::client::status_name(r.status)
            ));
        }
        Ok(())
    }

    pub async fn configure_invite(&mut self, text: &[u8]) -> Result<(), String> {
        let ex = self.client.configure_invite(text);
        let r = self.exchange(ex).await?;
        if r.status != meshkeep_core::proto::OK {
            return Err(format!(
                "CONFIGURE refused: {}",
                meshkeep_core::proto::client::status_name(r.status)
            ));
        }
        Ok(())
    }

    pub async fn command(&mut self, bytes: &[u8]) -> Result<(), String> {
        let ex = self.client.command(bytes);
        let r = self.exchange(ex).await?;
        if r.status != meshkeep_core::proto::OK {
            return Err(format!(
                "COMMAND refused: {}",
                meshkeep_core::proto::client::status_name(r.status)
            ));
        }
        Ok(())
    }

    /// Starts `COMMAND` and writes its first frame without waiting for the reply.
    pub async fn command_start_only(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut ex = self.client.command(bytes);
        match ex.start() {
            meshkeep_core::proto::client::Step::Send(f) => {
                self.t.send(&f).await.map_err(|e| e.to_string())
            }
            _ => Err("command has no first frame".into()),
        }
    }

    pub async fn read_events(
        &mut self,
        journal: u32,
        cursor: u32,
    ) -> Result<(u8, meshkeep_core::proto::client::ReadEventsReply), String> {
        let ex = self.client.read_events(journal, cursor);
        let r = self.exchange(ex).await?;
        if r.status != meshkeep_core::proto::OK && r.status != meshkeep_core::proto::GAP {
            return Err(format!(
                "READ_EVENTS refused: {}",
                meshkeep_core::proto::client::status_name(r.status)
            ));
        }
        let reply = meshkeep_core::proto::client::ReadEventsReply::parse(&r.body)
            .ok_or_else(|| "READ_EVENTS reply not understood".to_string())?;
        Ok((r.status, reply))
    }

    /// Replays from `cursor` (or first on GAP) and collects events up to the
    /// `next` the READ_EVENTS reply gave, plus any already pushed.
    pub async fn read_events_from(
        &mut self,
        journal: u32,
        cursor: u32,
        wait_ms: u64,
    ) -> Result<(u8, u32, u32, Vec<(u32, meshkeep_core::api::Event)>), String> {
        let (status, reply) = self.read_events(journal, cursor).await?;
        let start = if status == meshkeep_core::proto::OK {
            cursor
        } else {
            reply.first_sequence
        };
        let mut reader = meshkeep_core::proto::client::EventReader::new(start);
        reader.restart(status, &reply);
        let mut out = Vec::new();
        let deadline = self.clock.now_ms().saturating_add(wait_ms);
        loop {
            if let Some(frame) = self.pushes.pop_front() {
                if let Some((seq, data)) = reader.on_frame(&frame)
                    && let Ok(Some(ev)) = meshkeep_core::api::Event::decode(&data)
                {
                    out.push((seq, ev));
                }
                continue;
            }
            if reader.next_sequence() >= reply.next_sequence {
                break;
            }
            let now = self.clock.now_ms();
            if now >= deadline {
                break;
            }
            match self.recv_raw(deadline - now).await {
                Some(f) if f.first() == Some(&meshkeep_core::proto::PUSH_CODE_MESHKEEP) => {
                    self.pushes.push_back(f);
                }
                Some(_) => {}
                None => break,
            }
        }
        Ok((status, reply.first_sequence, reply.next_sequence, out))
    }

    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), String> {
        self.t.send(frame).await.map_err(|e| e.to_string())
    }

    /// Sends a stock command frame and waits for a reply whose first byte is `want`.
    pub async fn stock_exchange(&mut self, frame: &[u8], want: u8) -> Result<Vec<u8>, String> {
        self.last_frames.clear();
        self.send_frame(frame).await?;
        let deadline = self
            .clock
            .now_ms()
            .saturating_add(meshkeep_core::proto::client::REPLY_TIMEOUT_MS);
        loop {
            let now = self.clock.now_ms();
            if now >= deadline {
                return Err(format!("no stock reply code {want}"));
            }
            let Some(f) = self.recv_raw(deadline - now).await else {
                return Err(format!("no stock reply code {want}"));
            };
            if f.is_empty() || f[0] == meshkeep_companion::codes::push::LOG_RX_DATA {
                continue;
            }
            self.last_frames.push(f.clone());
            if f[0] == want {
                return Ok(f);
            }
            if f[0] == meshkeep_companion::codes::resp::ERR {
                return Err(format!("stock error {}", f.get(1).copied().unwrap_or(0)));
            }
        }
    }

    /// Sends a stock frame and reads every frame until one starts with `end_code`.
    pub async fn stock_until(
        &mut self,
        frame: &[u8],
        end_code: u8,
    ) -> Result<Vec<Vec<u8>>, String> {
        self.last_frames.clear();
        self.send_frame(frame).await?;
        let deadline = self
            .clock
            .now_ms()
            .saturating_add(meshkeep_core::proto::client::REPLY_TIMEOUT_MS);
        loop {
            let now = self.clock.now_ms();
            if now >= deadline {
                return Err(format!("no stock frame code {end_code}"));
            }
            let Some(f) = self.recv_raw(deadline - now).await else {
                return Err(format!("no stock frame code {end_code}"));
            };
            if f.is_empty() || f[0] == meshkeep_companion::codes::push::LOG_RX_DATA {
                continue;
            }
            self.last_frames.push(f.clone());
            if f[0] == end_code {
                return Ok(self.last_frames.clone());
            }
        }
    }
}

/// A host depot machine driven over a stock companion by a scenario.
pub struct HostDepot {
    depot: meshkeep_core::depot::Depot<meshkeep_core::depot::store::MemStore>,
    record: Option<meshkeep_core::depot::DepotPersist>,
    rng: super::fake::TestRng,
}

impl HostDepot {
    pub fn new(secret: [u8; 16], depot: meshkeep_core::DepotId) -> Self {
        let keys = meshkeep_core::DepotChannelKeys::for_depot(
            &meshkeep_core::MemberKeys::derive(&meshkeep_core::ChannelSecret(secret)),
            depot,
        );
        let store = meshkeep_core::depot::store::MemStore::new(40, 4096).expect("host depot store");
        Self {
            depot: meshkeep_core::depot::Depot::new(keys, Vec::new(), store, None),
            record: None,
            rng: super::fake::TestRng(0x51a7_c0de_0000_0018),
        }
    }

    fn apply(
        &mut self,
        now: u64,
        mut work: Vec<meshkeep_core::depot::DepotOutput>,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let mut next = Vec::new();
            for o in std::mem::take(&mut work) {
                match o {
                    meshkeep_core::depot::DepotOutput::Persist => {
                        self.record = self.depot.persist();
                        next.extend(self.depot.persist_done(now, true, &mut self.rng));
                    }
                    meshkeep_core::depot::DepotOutput::Transmit { raw, .. } => {
                        out.push(raw.to_vec())
                    }
                    _ => {}
                }
            }
            if next.is_empty() {
                break;
            }
            work = next;
        }
        out
    }

    pub fn on_raw(&mut self, now: u64, raw: &[u8]) -> Vec<Vec<u8>> {
        let Ok(pkt) = meshkeep_core::RawPacket::decode(raw) else {
            return Vec::new();
        };
        let out = self.depot.on_raw(now, &pkt, &mut self.rng);
        self.apply(now, out)
    }

    pub fn on_tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        let out = self.depot.on_tick(now, &mut self.rng);
        self.apply(now, out)
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.depot.next_deadline()
    }
}

/// Raw bytes of a message id (18 bytes).
pub fn id_bytes(id: &meshkeep_core::MessageId) -> [u8; 18] {
    let mut b = [0u8; 18];
    b[0..4].copy_from_slice(&id.sender_prefix);
    b[4..6].copy_from_slice(&id.sender_epoch.to_le_bytes());
    b[6..10].copy_from_slice(&id.sequence.to_le_bytes());
    b[10..18].copy_from_slice(&id.digest);
    b
}

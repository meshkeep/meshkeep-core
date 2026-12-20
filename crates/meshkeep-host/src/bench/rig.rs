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

use std::io;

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
    not_run: Vec<String>,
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

    /// Records a check that did not run, so a clean run is NOT RUN, not PASS.
    pub fn skipped(&mut self, what: impl Into<String>) {
        self.not_run.push(what.into());
    }

    pub fn verdict(self) -> Verdict {
        Verdict::from_checks(self.failed, self.not_run)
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

/// A companion link using S12's `radio_cmd::Radio` session over the guarded
/// recorder. The node's transport is moved out of `Nodes` while the session
/// lives and put back on drop.
pub struct LinkSession<'a, K: Connector, C: HostClock> {
    nodes: &'a mut Nodes<K, C>,
    idx: usize,
    clock: C,
    radio: Option<crate::radio_cmd::Radio<super::Recorder<K::T, C>, C>>,
}

fn stock_frame_transmits(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied(),
        Some(
            meshkeep_companion::codes::cmd::SEND_RAW_PACKET
                | meshkeep_companion::codes::cmd::SEND_SELF_ADVERT
                | meshkeep_companion::codes::cmd::SEND_CHANNEL_TXT_MSG
                | meshkeep_companion::codes::cmd::SEND_TRACE_PATH
                | super::CMD_SEND_TXT_MSG
                | super::CMD_REBOOT
        )
    )
}

fn command_transmits(bytes: &[u8]) -> bool {
    matches!(
        meshkeep_core::api::Command::decode(bytes),
        Ok(meshkeep_core::api::Command::Send { .. }
            | meshkeep_core::api::Command::TryAgain { .. }
            | meshkeep_core::api::Command::FetchHistory { .. })
    )
}

impl<'a, K: Connector, C: HostClock> LinkSession<'a, K, C> {
    pub fn new(nodes: &'a mut Nodes<K, C>, idx: usize, clock: C) -> Result<Self, BenchError> {
        let name = nodes.nodes[idx].spec.name.clone();
        let comp = nodes.nodes[idx]
            .comp
            .take()
            .ok_or_else(|| BenchError::Config(format!("{name}: not connected")))?;
        let rec = comp.into_transport();
        let radio = crate::radio_cmd::Radio::from_transport(rec, clock.clone());
        Ok(Self {
            nodes,
            idx,
            clock,
            radio: Some(radio),
        })
    }

    fn radio(&mut self) -> &mut crate::radio_cmd::Radio<super::Recorder<K::T, C>, C> {
        self.radio.as_mut().expect("link session open")
    }

    /// Re-reads the radio's settings through `Nodes` before a transmitting send.
    async fn recheck(&mut self) -> Result<(), String> {
        let Self {
            nodes, idx, radio, ..
        } = self;
        let r = radio.as_mut().expect("link session open");
        nodes
            .recheck_radio(*idx, r)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn hello(&mut self) -> Result<meshkeep_core::proto::client::HelloReply, String> {
        let h = self
            .radio()
            .hello_op()
            .await
            .map_err(crate::radio_cmd::Fail::text)?;
        self.nodes.nodes[self.idx].hello = Some(h);
        Ok(h)
    }

    pub async fn set_clock(&mut self, unix: u32) -> Result<(), String> {
        let r = self.radio();
        r.set_clock_op(unix)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    pub async fn configure_invite(&mut self, text: &[u8]) -> Result<(), String> {
        let r = self.radio();
        r.configure_invite_op(text)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    pub async fn command(&mut self, bytes: &[u8]) -> Result<(), String> {
        if command_transmits(bytes) {
            self.recheck().await?;
            // APP_START ended the Meshkeep session; reopen it before COMMAND.
            let r = self.radio();
            r.hello_op().await.map_err(crate::radio_cmd::Fail::text)?;
        }
        let r = self.radio();
        r.command_op(bytes)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    /// Starts `COMMAND` and writes its first frame without waiting for the reply.
    pub async fn command_start_only(&mut self, bytes: &[u8]) -> Result<(), String> {
        if command_transmits(bytes) {
            self.recheck().await?;
            let r = self.radio();
            r.hello_op().await.map_err(crate::radio_cmd::Fail::text)?;
        }
        let r = self.radio();
        r.command_start_only_op(bytes)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    /// Replays from `cursor` (or first on GAP) and collects events up to the
    /// `next` the READ_EVENTS reply gave.
    pub async fn read_events_from(
        &mut self,
        journal: u32,
        cursor: u32,
        wait_ms: u64,
    ) -> Result<(u8, u32, u32, Vec<(u32, meshkeep_core::api::Event)>), String> {
        let r = self.radio();
        r.read_events_collect(journal, cursor, wait_ms)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    /// Sends `ReportState` for all channels and collects every event pushed
    /// until `ReportDone`, in order with its sequence number.
    pub async fn report_events(&mut self) -> Result<Vec<(u32, meshkeep_core::api::Event)>, String> {
        let r = self.radio();
        r.report_events().await.map_err(|f| f.text())
    }

    /// Like `report_events`, but into a buffer the caller owns: events received before the
    /// future is dropped (a reset timer winning mid-command) stay in `out`.
    pub async fn report_events_into(
        &mut self,
        out: &mut Vec<(u32, meshkeep_core::api::Event)>,
    ) -> Result<(), String> {
        let r = self.radio();
        r.report_events_into(out).await.map_err(|f| f.text())
    }

    /// Reads the radio's `STATUS` reply.
    pub async fn status(&mut self) -> Result<meshkeep_core::proto::client::StatusReply, String> {
        let r = self.radio();
        r.status_reply().await.map_err(|f| f.text())
    }

    /// Pulses the node's serial RTS reset line.
    pub async fn pulse_rts(&mut self, hold_ms: u64) -> Result<bool, String> {
        // The link's own handle: a second open of the port fails with EBUSY.
        let r = self.radio();
        meshkeep_companion::Transport::reset_pulse(r.transport_mut(), hold_ms)
            .await
            .map_err(|e| e.to_string())
    }

    /// Sends a frame (used for the reset command), re-reading settings first.
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), String> {
        if stock_frame_transmits(frame) {
            self.recheck().await?;
        }
        let r = self.radio();
        r.send_frame(frame)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    /// Sends a stock command frame and waits for a reply whose first byte is `want`.
    pub async fn stock_exchange(&mut self, frame: &[u8], want: u8) -> Result<Vec<u8>, String> {
        if stock_frame_transmits(frame) {
            self.recheck().await?;
        }
        let r = self.radio();
        r.stock_exchange(frame, want)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    /// Sends a stock frame and reads every frame until one starts with `end_code`.
    pub async fn stock_until(
        &mut self,
        frame: &[u8],
        end_code: u8,
    ) -> Result<Vec<Vec<u8>>, String> {
        if stock_frame_transmits(frame) {
            self.recheck().await?;
        }
        let r = self.radio();
        r.stock_until(frame, end_code)
            .await
            .map_err(crate::radio_cmd::Fail::text)
    }

    /// Reads frames for `ms` on the clock into `last_frames`, rx logs and pushes.
    pub async fn stock_listen(&mut self, ms: u64) -> Result<Vec<Vec<u8>>, String> {
        let r = self.radio();
        r.stock_listen(ms)
            .await
            .map_err(crate::radio_cmd::Fail::text)?;
        Ok(r.last_frames())
    }

    /// Waits up to `ms` on the clock and records every rx-log push heard.
    pub async fn listen(&mut self, ms: u64) {
        let r = self.radio();
        let _ = r.stock_listen(ms).await;
    }

    pub fn take_heard(&mut self) -> Vec<Heard> {
        let now = self.clock.now_ms();
        self.radio()
            .take_heard()
            .into_iter()
            .map(|raw| Heard::new(now, raw))
            .collect()
    }

    pub fn take_stock_pushes(&mut self) -> Vec<(u8, Vec<u8>)> {
        self.radio().take_stock_pushes()
    }

    pub fn last_frames(&self) -> Vec<Vec<u8>> {
        self.radio
            .as_ref()
            .expect("link session open")
            .last_frames()
    }
}

impl<K: Connector, C: HostClock> Drop for LinkSession<'_, K, C> {
    fn drop(&mut self) {
        if let Some(radio) = self.radio.take() {
            let rec = radio.into_transport();
            let comp = meshkeep_companion::Companion::with_clock(
                rec,
                self.clock.clone(),
                Some(super::CMD_TIMEOUT_MS),
            );
            self.nodes.nodes[self.idx].comp = Some(comp);
        }
    }
}

/// Files of the host depot's state in its data directory: the store log,
/// its keyed record and the channel record, as `mkhost depot` keeps them.
const HOST_DEPOT_STORE: &str = "store.img";
const HOST_DEPOT_KEYED: &str = "store.keyed";
const HOST_DEPOT_PERSIST: &str = "channel.persist";
/// 16 segments of 64 KB: plenty for bench runs.
const HOST_DEPOT_BLOCKS: u32 = 16;

/// A host depot machine driven over a stock companion by a scenario.
///
/// Its store, keyed record and channel record live in a data directory that
/// later runs reopen, as a real depot keeps them across restarts: the same
/// store epoch, send counters above the last run's, and the packets held.
/// A depot rebuilt empty for each run would be a depot that lost its store
/// (spec #343): a companion that accepted its announcements before ignores
/// the new ones as replays, or, in a new epoch, waits up to 10 minutes to
/// confirm it.
pub struct HostDepot {
    depot: meshkeep_core::depot::Depot<crate::filestore::FileStore>,
    persist_path: std::path::PathBuf,
    rng: super::fake::TestRng,
    /// A directory made for this run alone, removed when the depot drops.
    scratch: Option<std::path::PathBuf>,
}

impl Drop for HostDepot {
    fn drop(&mut self) {
        if let Some(d) = self.scratch.take() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

impl HostDepot {
    /// Opens (or creates) the depot's state in `data`. `seed` seeds its
    /// random source; the run's time keeps every run's draws apart.
    pub fn open(
        secret: [u8; 16],
        depot: meshkeep_core::DepotId,
        data: &std::path::Path,
        seed: u64,
    ) -> Result<Self, BenchError> {
        std::fs::create_dir_all(data)?;
        let keys = meshkeep_core::DepotChannelKeys::for_depot(
            &meshkeep_core::MemberKeys::derive(&meshkeep_core::ChannelSecret(secret)),
            depot,
        );
        let mut rng = super::fake::TestRng(0x51a7_c0de_0000_0018 ^ (seed << 16));
        let ids = {
            let mut x = rand_core::RngCore::next_u64(&mut rng) | 1;
            move || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 16) as u32
            }
        };
        let (store, _) = crate::filestore::FileStore::open_keyed(
            &data.join(HOST_DEPOT_STORE),
            &data.join(HOST_DEPOT_KEYED),
            crate::filestore::Config::host(HOST_DEPOT_BLOCKS),
            Box::new(ids),
        )?;
        let persist_path = data.join(HOST_DEPOT_PERSIST);
        let persisted = match std::fs::read(&persist_path) {
            Ok(b) => Some(
                meshkeep_core::depot::DepotPersist::from_bytes(&b).map_err(|_| {
                    BenchError::Config(format!(
                        "host depot record {} is unreadable: delete {} and run again",
                        persist_path.display(),
                        data.display()
                    ))
                })?,
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            depot: meshkeep_core::depot::Depot::new(keys, Vec::new(), store, persisted),
            persist_path,
            rng,
            scratch: None,
        })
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
                        let ok = self.depot.persist().is_some_and(|rec| {
                            crate::depot_cmd::write_atomic(&self.persist_path, &rec.to_bytes())
                                .is_ok()
                        });
                        next.extend(self.depot.persist_done(now, ok, &mut self.rng));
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

/// Opens the host depot in its depot ID's directory under `dir`, or in a new
/// directory for this run under the system temporary directory when none is
/// given.
pub fn open_host_depot(
    dir: Option<&std::path::Path>,
    secret: [u8; 16],
    depot: meshkeep_core::DepotId,
    run: u32,
) -> Result<HostDepot, BenchError> {
    let scratch = dir.is_none();
    let dir = match dir {
        // Keyed by the depot ID and a fingerprint of the channel, so two
        // channels (or two events) served under one ID never share state.
        Some(d) => {
            let keys = meshkeep_core::DepotChannelKeys::for_depot(
                &meshkeep_core::MemberKeys::derive(&meshkeep_core::ChannelSecret(secret)),
                depot,
            );
            // A hash of the key, so no key bytes are in a path.
            let fp = meshkeep_core::content_hash(&keys.depot);
            d.join(format!("{}-{}", hex(&depot.0), hex(&fp.0[..4])))
        }
        None => {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let fresh = std::env::temp_dir().join(format!(
                "mkhost-depot-{}-{}-{run}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                hex(&depot.0)
            ));
            let _ = std::fs::remove_dir_all(&fresh);
            fresh
        }
    };
    let mut h = HostDepot::open(secret, depot, &dir, u64::from(run))?;
    if scratch {
        h.scratch = Some(dir);
    }
    Ok(h)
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

//! `mkhost bench <test>`: scripted bench tests against several companions, with evidence
//! recorded and a hard guard against transmitting off the bench settings.
//!
//! The bench file (TOML) lists the nodes:
//!
//! ```toml
//! [[node]]
//! name = "heltec"
//! port = "/dev/ttyUSB0"     # serial path, or host:port for a WiFi companion
//! role = "sender"
//! ```
//!
//! A node runs a stock companion build, or, when the scenario names its role in
//! [`Scenario::cli_roles`], a repeater build (stock or Meshkeep depot) reached through its serial
//! CLI ([`cli`]). A repeater build answers `CMD_DEVICE_QUERY` as unsupported, and the harness stops
//! with an error naming the node if a companion role is given one. The port of a node is a serial
//! path or `host:port`, so boards on another host are reached through a line bridge.
//!
//! Without `--transmit` nothing is opened: the harness prints the nodes, the settings the guard
//! will require and every packet the test would send, then exits. With it, each radio is read
//! (`CMD_DEVICE_QUERY`, `CMD_APP_START`) and the guard refuses unless every radio is on
//! [`BENCH`]. Before the guard passes, only commands that neither transmit nor change a setting
//! reach a radio; commands that change radio settings never do. Each transmit re-reads the
//! sending radio's settings first. Each scenario names the roles that may load a channel
//! (`CMD_SET_CHANNEL`); no other node is sent one.
//!
//! Run one process per port. Stock `ArduinoSerialInterface` never times out a half-received
//! frame, so if a process died partway through writing `CMD_SEND_RAW_PACKET`, the first bytes this
//! harness writes would complete that frame and the radio could transmit before the guard has
//! read it. Opening the port resets the Heltec V3 but not the Wio Tracker L1: power-cycle a Wio
//! after a run that died mid-write.
//!
//! Evidence goes to a run directory: `frames.txt` (every frame in and out, hex, with a timestamp
//! from the injected clock), `notes.txt` (what the test did) and `summary.txt` (radio settings,
//! per-device airtime, verdict).

pub mod b1;
pub mod b2;
pub mod b3;
pub mod b4;
pub mod b5;
pub mod b7;
pub mod c1;
pub mod c2;
pub mod c3;
pub mod cli;
pub mod compat;
pub mod fake;
pub mod rig;

use std::fmt::{self, Write as _};
use std::fs;
use std::io;
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use meshkeep_companion::codes::{cmd, push, resp};
use meshkeep_companion::{Companion, DeviceInfo, Error as CompError, Event, SelfInfo, Transport};
use meshkeep_core::radio::RadioParams;

use crate::clock::{HostClock, MonotonicClock, Time};
use crate::depot_cmd::{Link, flag_values, hex, one_flag};

/// Name the harness gives itself in `CMD_APP_START`.
pub const APP_NAME: &str = "mkhost-bench";
/// Deadline for one companion command, on the injected clock.
pub const CMD_TIMEOUT_MS: u64 = 5_000;
/// Under `--out`: the c1 and c2 host depot's state, one directory per depot
/// ID, kept between runs (spec #343).
pub const HOST_DEPOT_DIR: &str = "host-depot";
/// Quiet time that ends the drain of stale frames after connecting.
pub const QUIET_MS: u64 = 500;

// Stock companion command codes the bench uses beyond meshkeep-companion's set.
pub const CMD_SEND_TXT_MSG: u8 = 2;
pub const CMD_GET_CONTACTS: u8 = 4;
pub const CMD_SET_ADVERT_NAME: u8 = 8;
pub const CMD_ADD_UPDATE_CONTACT: u8 = 9;
pub const CMD_RESET_PATH: u8 = 13;
pub const CMD_REBOOT: u8 = 19;

// ---------------------------------------------------------------------------
// Bench settings and the guard

/// The radio settings every bench node must report before anything transmits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BenchSettings {
    /// Frequency in kHz, as the companion protocol carries it.
    pub freq_khz: u32,
    /// Accepted distance from `freq_khz`, in kHz. 0 on the bench: the report is exact.
    pub freq_tol_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    /// Coding rate denominator: 8 is 4/8.
    pub cr: u8,
    /// TX power in dBm.
    pub tx_dbm: i8,
}

/// Bench radio settings (spec `docs/bench.md`, Radio settings, as amended by spec #280):
/// 869.462 MHz, 62.5 kHz, SF 8, CR 4/8, minimum TX power.
///
/// The companion protocol reports frequency in whole kHz (`uint32_t freq = _prefs.freq * 1000`,
/// MyMesh.cpp:1094 at a2921870). float32(869.462) is 869.461975, and the single-precision
/// multiply by 1000 rounds to exactly 869462.0, so a radio set to 869.462 always reads back
/// 869462 kHz and the guard wants exactly that. (A radio built with 869.4625 also reads 869462.)
///
/// Minimum TX power is -9 dBm: the protocol reports no board minimum, and the firmware accepts
/// nothing lower (`CMD_SET_RADIO_TX_POWER` refuses below -9, MyMesh.cpp:1453; prefs are clamped
/// to -9, :980).
pub const BENCH: BenchSettings = BenchSettings {
    freq_khz: 869_462,
    freq_tol_khz: 0,
    bw_hz: 62_500,
    sf: 8,
    cr: 8,
    tx_dbm: -9,
};

impl BenchSettings {
    /// What differs between a radio's report and these settings; empty when it matches.
    pub fn mismatches(&self, me: &SelfInfo) -> Vec<String> {
        let mut out = Vec::new();
        if me.freq_khz.abs_diff(self.freq_khz) > self.freq_tol_khz {
            out.push(format!(
                "frequency {} kHz, want {} kHz{}",
                me.freq_khz,
                self.freq_khz,
                self.tol_text()
            ));
        }
        if me.bw_hz != self.bw_hz {
            out.push(format!("bandwidth {} Hz, want {} Hz", me.bw_hz, self.bw_hz));
        }
        if me.sf != self.sf {
            out.push(format!("SF {}, want {}", me.sf, self.sf));
        }
        if me.cr != self.cr {
            out.push(format!("CR 4/{}, want 4/{}", me.cr, self.cr));
        }
        if me.tx_power_dbm != self.tx_dbm {
            out.push(format!(
                "TX power {} dBm, want {} dBm",
                me.tx_power_dbm, self.tx_dbm
            ));
        }
        out
    }

    fn tol_text(&self) -> String {
        if self.freq_tol_khz == 0 {
            String::new()
        } else {
            format!(" (+-{} kHz)", self.freq_tol_khz)
        }
    }

    pub fn describe(&self) -> String {
        format!(
            "{}.{:03} MHz{}, {} Hz, SF {}, CR 4/{}, {} dBm",
            self.freq_khz / 1000,
            self.freq_khz % 1000,
            self.tol_text(),
            self.bw_hz,
            self.sf,
            self.cr,
            self.tx_dbm
        )
    }
}

/// Why the guard refused to transmit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `--transmit` was not given.
    NoTransmit,
    /// One line per radio setting that is off the bench settings.
    Settings(Vec<String>),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoTransmit => f.write_str("not transmitting without --transmit"),
            Refusal::Settings(lines) => {
                write!(f, "off the bench settings: {}", lines.join("; "))
            }
        }
    }
}

/// The guard: transmitting needs `--transmit` and every radio on [`BENCH`].
pub fn guard(transmit: bool, radios: &[(&str, &SelfInfo)]) -> Result<(), Refusal> {
    if !transmit {
        return Err(Refusal::NoTransmit);
    }
    let mut lines = Vec::new();
    for (name, me) in radios {
        for m in BENCH.mismatches(me) {
            lines.push(format!("{name}: {m}"));
        }
    }
    if lines.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Settings(lines))
    }
}

// ---------------------------------------------------------------------------
// Airtime

/// Bench modulation: SF 8, 62.5 kHz, CR 4/8 and the firmware's 32-symbol preamble at SF 8.
pub fn bench_params() -> RadioParams {
    RadioParams::from_companion(BENCH.sf, BENCH.bw_hz, BENCH.cr)
}

/// Time on air for `len` raw bytes on the bench settings, in microseconds.
pub fn airtime_us(len: usize) -> u64 {
    bench_params().airtime_us(len)
}

/// Airtime rounded to 10 ms, in centiseconds.
pub fn airtime_cs(us: u64) -> u64 {
    (us + 5_000) / 10_000
}

/// Airtime in seconds to two places, as `docs/airtime.md` quotes it.
pub fn airtime_text(us: u64) -> String {
    let cs = airtime_cs(us);
    format!("{}.{:02} s", cs / 100, cs % 100)
}

// ---------------------------------------------------------------------------
// Bench file

/// One node of the bench file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSpec {
    pub name: String,
    /// Serial path, or `host:port` for a WiFi companion.
    pub port: String,
    pub role: String,
}

/// The parsed bench file.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BenchFile {
    pub nodes: Vec<NodeSpec>,
}

/// Errors of the bench harness.
#[derive(Debug)]
pub enum BenchError {
    Usage(String),
    Config(String),
    Io(io::Error),
    Radio(String, CompError),
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BenchError::Usage(s) | BenchError::Config(s) => f.write_str(s),
            BenchError::Io(e) => write!(f, "io: {e}"),
            BenchError::Radio(node, e) => write!(f, "{node}: {e}"),
        }
    }
}

impl std::error::Error for BenchError {}

impl From<io::Error> for BenchError {
    fn from(e: io::Error) -> Self {
        BenchError::Io(e)
    }
}

fn quoted(v: &str, line: usize) -> Result<String, BenchError> {
    v.trim()
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .filter(|v| !v.contains('"'))
        .map(str::to_string)
        .ok_or_else(|| BenchError::Config(format!("bench file line {line}: want a quoted string")))
}

impl BenchFile {
    /// Parses `[[node]]` tables with `name`, `port` and `role`, all quoted strings.
    pub fn parse(text: &str) -> Result<Self, BenchError> {
        let mut nodes: Vec<[Option<String>; 3]> = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let n = i + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[node]]" {
                nodes.push([None, None, None]);
                continue;
            }
            let bad = || BenchError::Config(format!("bench file line {n}: {line}"));
            let (k, v) = line.split_once('=').ok_or_else(bad)?;
            // A comment after the value.
            let v = match v.find(" #") {
                Some(p) if v[..p].trim().ends_with('"') => &v[..p],
                _ => v,
            };
            let node = nodes.last_mut().ok_or_else(bad)?;
            let slot = match k.trim() {
                "name" => 0,
                "port" => 1,
                "role" => 2,
                _ => return Err(bad()),
            };
            if node[slot].is_some() {
                return Err(BenchError::Config(format!(
                    "bench file line {n}: {} given twice",
                    k.trim()
                )));
            }
            node[slot] = Some(quoted(v, n)?);
        }
        let mut out = BenchFile::default();
        for (i, [name, port, role]) in nodes.into_iter().enumerate() {
            let missing =
                |what: &str| BenchError::Config(format!("bench file node {}: no {what}", i + 1));
            let name = name
                .filter(|s| !s.is_empty())
                .ok_or_else(|| missing("name"))?;
            let port = port
                .filter(|s| !s.is_empty())
                .ok_or_else(|| missing("port"))?;
            let role = role
                .filter(|s| !s.is_empty())
                .ok_or_else(|| missing("role"))?;
            if out.nodes.iter().any(|x| x.name == name) {
                return Err(BenchError::Config(format!("bench file: node {name} twice")));
            }
            out.nodes.push(NodeSpec { name, port, role });
        }
        if out.nodes.is_empty() {
            return Err(BenchError::Config("bench file: no [[node]]".into()));
        }
        Ok(out)
    }

    /// Checks that each role appears on exactly one node.
    pub fn check_roles(&self, roles: &[&str]) -> Result<(), BenchError> {
        for r in roles {
            match self.nodes.iter().filter(|n| n.role == *r).count() {
                1 => {}
                0 => {
                    return Err(BenchError::Config(format!(
                        "bench file: no node with role {r}"
                    )));
                }
                _ => {
                    return Err(BenchError::Config(format!(
                        "bench file: role {r} on two nodes"
                    )));
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Evidence

/// Direction of a recorded frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Host to radio.
    Out,
    /// Radio to host.
    In,
    /// Host to radio, stopped by the guard and never written.
    Blocked,
}

/// One frame on a companion link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameRec {
    pub t_ms: u64,
    pub node: usize,
    pub dir: Dir,
    pub bytes: Vec<u8>,
}

/// Airtime one device used and heard, from the frames on its link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceAirtime {
    /// Packets the radio accepted for sending from a transmit command
    /// (`CMD_SEND_RAW_PACKET`, `CMD_SEND_SELF_ADVERT`,
    /// `CMD_SEND_CHANNEL_TXT_MSG`, `CMD_SEND_TRACE_PATH` or
    /// `CMD_SEND_TXT_MSG`, answered OK or SENT). Frames the Meshkeep core
    /// transmits itself (member floods after a COMMAND send) are not counted.
    pub sent: u32,
    /// Airtime of the sent packets whose raw length the harness can tell
    /// from the command frame: raw packets and traces. The stock commands
    /// that build a packet on the radio from its own state report no
    /// length, so they count in `sent` only.
    pub sent_us: u64,
    /// Packets the radio reported hearing (`PUSH_CODE_LOG_RX_DATA`).
    pub heard: u32,
    pub heard_us: u64,
}

/// Everything recorded during a run.
#[derive(Debug, Default)]
pub struct Log {
    pub frames: Vec<FrameRec>,
    pub notes: Vec<(u64, String)>,
    pub airtime: Vec<DeviceAirtime>,
}

pub type SharedLog = Arc<Mutex<Log>>;

/// Whether a command code may reach a radio. Before the guard passes, only the reads the harness
/// uses; after it, raw sends, and channel loads on nodes whose role may load one. Settings
/// changes and every other command never pass: they would move a radio off what the guard read.
/// What a node's role may do once the guard is armed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub may_set_channel: bool,
    /// SET_ADVERT_NAME, ADD_UPDATE_CONTACT, SEND_TXT_MSG and RESET_PATH.
    pub may_admin: bool,
    /// CMD_REBOOT.
    pub may_reboot: bool,
    /// CMD_MESHKEEP.
    pub may_meshkeep: bool,
}

pub fn command_allowed(code: u8, armed: bool, scope: Scope) -> bool {
    match code {
        cmd::APP_START
        | cmd::DEVICE_QUERY
        | cmd::SYNC_NEXT_MESSAGE
        | cmd::GET_CHANNEL
        | CMD_GET_CONTACTS => true,
        cmd::SEND_RAW_PACKET
        | cmd::SEND_SELF_ADVERT
        | cmd::SEND_CHANNEL_TXT_MSG
        | cmd::SEND_TRACE_PATH => armed,
        CMD_SEND_TXT_MSG | CMD_ADD_UPDATE_CONTACT | CMD_SET_ADVERT_NAME | CMD_RESET_PATH => {
            armed && scope.may_admin
        }
        CMD_REBOOT => armed && scope.may_reboot,
        meshkeep_core::proto::CMD_MESHKEEP => armed && scope.may_meshkeep,
        cmd::SET_CHANNEL => armed && scope.may_set_channel,
        _ => false,
    }
}

/// A transport that records every frame and enforces the guard.
///
/// `resync` only drains: it never writes the serial pad, since the pad can complete a frame
/// another process left half written, and that frame could be a transmit.
pub struct Recorder<T, C> {
    inner: T,
    node: usize,
    log: SharedLog,
    armed: Arc<AtomicBool>,
    /// What this node's role may do once armed.
    scope: Scope,
    clock: C,
    /// A transmitting command waiting for its answer.
    pending_tx: Option<PendingTx>,
}

/// One transmitting command awaiting its reply. `bytes` is the raw packet
/// length when the command frame says it.
#[derive(Clone, Copy)]
struct PendingTx {
    bytes: Option<usize>,
}

/// The transmit a stock command frame asks for, if any, with its raw packet
/// length when the frame carries enough to tell.
fn pending_tx(frame: &[u8]) -> Option<PendingTx> {
    let code = frame.first().copied()?;
    match code {
        cmd::SEND_RAW_PACKET => Some(PendingTx {
            bytes: Some(frame.len().saturating_sub(2)),
        }),
        // Trace frame: code, tag, auth, flags and the path, which upstream
        // appends to its nine-byte trace payload.
        cmd::SEND_TRACE_PATH => Some(PendingTx {
            bytes: Some(frame.len().saturating_add(1)),
        }),
        cmd::SEND_SELF_ADVERT | cmd::SEND_CHANNEL_TXT_MSG | CMD_SEND_TXT_MSG => {
            Some(PendingTx { bytes: None })
        }
        _ => None,
    }
}

impl<T: Transport, C: HostClock> Recorder<T, C> {
    pub fn new(
        inner: T,
        node: usize,
        log: SharedLog,
        armed: Arc<AtomicBool>,
        scope: Scope,
        clock: C,
    ) -> Self {
        Recorder {
            inner,
            node,
            log,
            armed,
            scope,
            clock,
            pending_tx: None,
        }
    }

    fn record(&self, dir: Dir, bytes: &[u8]) {
        let rec = FrameRec {
            t_ms: self.clock.now_ms(),
            node: self.node,
            dir,
            bytes: bytes.to_vec(),
        };
        self.log.lock().unwrap().frames.push(rec);
    }
}

impl<T: Transport, C: HostClock> Transport for Recorder<T, C> {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let code = frame.first().copied().unwrap_or(0);
        if !command_allowed(code, self.armed.load(Ordering::SeqCst), self.scope) {
            self.record(Dir::Blocked, frame);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("bench guard: command {code} not allowed"),
            ));
        }
        self.record(Dir::Out, frame);
        self.pending_tx = pending_tx(frame);
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        let f = self.inner.recv().await?;
        self.record(Dir::In, &f);
        let code = f.first().copied().unwrap_or(0);
        let mut log = self.log.lock().unwrap();
        if log.airtime.len() <= self.node {
            log.airtime.resize(self.node + 1, DeviceAirtime::default());
        }
        let a = &mut log.airtime[self.node];
        if code == push::LOG_RX_DATA && f.len() > 3 {
            a.heard += 1;
            a.heard_us += airtime_us(f.len() - 3);
        } else if code < 0x80
            && let Some(tx) = self.pending_tx.take()
            && matches!(code, resp::OK | resp::SENT)
        {
            a.sent += 1;
            if let Some(len) = tx.bytes {
                a.sent_us += airtime_us(len);
            }
        }
        Ok(f)
    }

    async fn resync(&mut self) -> io::Result<()> {
        self.pending_tx = None;
        Ok(())
    }

    fn resync_recovers_poison(&self) -> bool {
        self.inner.resync_recovers_poison()
    }
}

// ---------------------------------------------------------------------------
// Nodes and scenarios

/// Opens the link to a node. Real runs use [`RealConnector`]; tests use [`fake::FakeAir`].
pub trait Connector {
    type T: Transport;
    /// The line link to a repeater CLI node.
    type Cli: cli::CliLink;
    fn open(&mut self, node: &NodeSpec) -> impl Future<Output = io::Result<Self::T>>;
    fn open_cli(&mut self, node: &NodeSpec) -> impl Future<Output = io::Result<Self::Cli>>;
    /// Gives the connector the run's clock, when it is a fake one, so fake radios tick on it.
    fn set_fake_clock(&mut self, _clock: meshkeep_companion::FakeClock) {}
    /// Whether this node has a serial line whose RTS can hardware-reset it.
    fn has_rts(&self, _node: &NodeSpec) -> bool {
        false
    }
    /// Hardware reset over the serial line: DTR low, RTS high for `hold_ms`,
    /// then RTS low. Returns `Ok(false)` when the node has no serial line.
    fn pulse_rts(
        &mut self,
        _node: &NodeSpec,
        _hold_ms: u64,
    ) -> impl Future<Output = io::Result<bool>> {
        async { Ok(false) }
    }
}

/// A CLI link to a serial port or a `host:port` bridge.
pub enum CliReal {
    Serial(cli::LineLink<tokio_serial::SerialStream>),
    Tcp(cli::LineLink<tokio::net::TcpStream>),
}

impl cli::CliLink for CliReal {
    async fn send_line(&mut self, line: &str) -> io::Result<()> {
        match self {
            CliReal::Serial(l) => l.send_line(line).await,
            CliReal::Tcp(l) => l.send_line(line).await,
        }
    }
    async fn recv_line(&mut self) -> io::Result<String> {
        match self {
            CliReal::Serial(l) => l.recv_line().await,
            CliReal::Tcp(l) => l.recv_line().await,
        }
    }
}

/// Serial or TCP, the way `mkhost depot` picks: a path starting with `/` is serial, anything
/// else with a colon is `host:port`.
pub struct RealConnector;

impl Connector for RealConnector {
    type T = Link;
    type Cli = CliReal;
    fn has_rts(&self, node: &NodeSpec) -> bool {
        node.port.starts_with('/')
    }
    fn pulse_rts(
        &mut self,
        node: &NodeSpec,
        hold_ms: u64,
    ) -> impl Future<Output = io::Result<bool>> {
        let serial = node.port.starts_with('/');
        let path = node.port.clone();
        async move {
            if !serial {
                return Ok(false);
            }
            use tokio_serial::{SerialPort, SerialPortBuilderExt};
            let mut port = tokio_serial::new(&path, meshkeep_companion::SERIAL_BAUD)
                .open_native_async()
                .map_err(|e| io::Error::other(e.to_string()))?;
            port.write_data_terminal_ready(false)
                .map_err(|e| io::Error::other(e.to_string()))?;
            port.write_request_to_send(true)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tokio::time::sleep(std::time::Duration::from_millis(hold_ms)).await;
            port.write_request_to_send(false)
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(true)
        }
    }
    async fn open_cli(&mut self, node: &NodeSpec) -> io::Result<CliReal> {
        use tokio_serial::SerialPortBuilderExt;
        if !node.port.starts_with('/') && node.port.contains(':') {
            let s = tokio::net::TcpStream::connect(&node.port).await?;
            s.set_nodelay(true)?;
            Ok(CliReal::Tcp(cli::LineLink::new(s)))
        } else {
            let port = tokio_serial::new(&node.port, meshkeep_companion::SERIAL_BAUD)
                .open_native_async()
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(CliReal::Serial(cli::LineLink::new(port)))
        }
    }
    async fn open(&mut self, node: &NodeSpec) -> io::Result<Link> {
        if !node.port.starts_with('/') && node.port.contains(':') {
            Ok(Link::Tcp(meshkeep_companion::tcp(&node.port).await?))
        } else {
            Ok(Link::Serial(meshkeep_companion::serial(&node.port)?))
        }
    }
}

/// What a radio reported when the harness connected.
#[derive(Clone, Debug)]
pub struct RadioReport {
    pub device: DeviceInfo,
    pub me: SelfInfo,
}

pub type BenchCompanion<K, C> = Companion<Recorder<<K as Connector>::T, C>, C>;

/// One bench node.
pub struct Node<K: Connector, C: HostClock> {
    pub spec: NodeSpec,
    /// `None` while disconnected.
    pub comp: Option<BenchCompanion<K, C>>,
    /// Last report read from the radio.
    pub report: Option<RadioReport>,
    /// Last Meshkeep `HELLO` reply read on this node, if any.
    pub hello: Option<meshkeep_core::proto::client::HelloReply>,
    /// This node is a repeater build reached through its CLI, not a companion.
    pub is_cli: bool,
    /// Try companion first, then CLI.
    pub probe: bool,
    may_admin: bool,
    may_reboot: bool,
    may_meshkeep: bool,
    /// `None` while disconnected.
    pub cli: Option<K::Cli>,
    /// Last report read from the CLI.
    pub cli_report: Option<cli::CliReport>,
    may_set_channel: bool,
}

/// The nodes of a run, connected through recording, guarded links.
pub struct Nodes<K: Connector, C: HostClock> {
    pub nodes: Vec<Node<K, C>>,
    connector: K,
    clock: C,
    log: SharedLog,
    armed: Arc<AtomicBool>,
}

impl<K: Connector, C: HostClock> Nodes<K, C> {
    /// `channel_roles`: roles whose nodes may be sent `CMD_SET_CHANNEL` once armed.
    pub fn new(bench: &BenchFile, channel_roles: &[&str], connector: K, clock: C) -> Self {
        Self::with_cli(bench, channel_roles, &[], connector, clock)
    }

    /// As [`Nodes::new`], with `cli_roles`: roles whose nodes are repeater builds on their CLI.
    pub fn with_cli(
        bench: &BenchFile,
        channel_roles: &[&str],
        cli_roles: &[&str],
        connector: K,
        clock: C,
    ) -> Self {
        Self::with_cli_probe(
            bench,
            channel_roles,
            cli_roles,
            &[],
            RolePerms::default(),
            connector,
            clock,
        )
    }

    /// As [`Nodes::with_cli`], with `probe_roles`: roles tried as a companion
    /// first, then as a CLI build if the companion handshake says unsupported.
    pub fn with_cli_probe(
        bench: &BenchFile,
        channel_roles: &[&str],
        cli_roles: &[&str],
        probe_roles: &[&str],
        roles: RolePerms,
        connector: K,
        clock: C,
    ) -> Self {
        let log = SharedLog::default();
        log.lock().unwrap().airtime = vec![DeviceAirtime::default(); bench.nodes.len()];
        Nodes {
            nodes: bench
                .nodes
                .iter()
                .map(|spec| Node {
                    may_set_channel: channel_roles.contains(&spec.role.as_str()),
                    may_admin: roles.admin.contains(&spec.role.as_str()),
                    may_reboot: roles.reboot.contains(&spec.role.as_str()),
                    may_meshkeep: roles.meshkeep.contains(&spec.role.as_str()),
                    spec: spec.clone(),
                    comp: None,
                    report: None,
                    hello: None,
                    is_cli: cli_roles.contains(&spec.role.as_str()),
                    probe: probe_roles.contains(&spec.role.as_str()),
                    cli: None,
                    cli_report: None,
                })
                .collect(),
            connector,
            clock,
            log,
            armed: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn log(&self) -> &SharedLog {
        &self.log
    }

    /// Index of the node with this role. The run checks roles first, so a scenario's own role
    /// is always there.
    pub fn role(&self, role: &str) -> Result<usize, BenchError> {
        self.nodes
            .iter()
            .position(|n| n.spec.role == role)
            .ok_or_else(|| BenchError::Config(format!("no node with role {role}")))
    }

    fn name(&self, i: usize) -> String {
        self.nodes[i].spec.name.clone()
    }

    /// Maps a companion error on node `i` to a bench error naming the node.
    pub fn radio_err(&self, i: usize) -> impl Fn(CompError) -> BenchError + use<K, C> {
        let name = self.name(i);
        move |e| BenchError::Radio(name.clone(), e)
    }

    /// The connected companion of node `i`.
    pub fn comp(&mut self, i: usize) -> Result<&mut BenchCompanion<K, C>, BenchError> {
        let name = self.name(i);
        self.nodes[i]
            .comp
            .as_mut()
            .ok_or_else(|| BenchError::Config(format!("{name}: not connected")))
    }

    /// Writes a line to `notes.txt` with the clock time.
    pub fn note(&self, s: impl Into<String>) {
        let t = self.clock.now_ms();
        self.log.lock().unwrap().notes.push((t, s.into()));
    }

    /// Opens node `i`, drains stale frames and reads its device info and settings.
    pub async fn connect(&mut self, i: usize) -> Result<(), BenchError> {
        if self.nodes[i].is_cli {
            return self.connect_cli(i).await;
        }
        let probe = self.nodes[i].probe;
        match self.connect_companion(i).await {
            Ok(_) => Ok(()),
            Err(e) if probe => {
                self.nodes[i].comp = None;
                self.nodes[i].report = None;
                self.nodes[i].is_cli = true;
                match self.connect_cli_inner(i, true).await {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        self.nodes[i].is_cli = false;
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Opens a repeater node's CLI, drains boot output and reads its settings. Nothing that
    /// transmits or changes a setting is sent.
    async fn connect_cli(&mut self, i: usize) -> Result<(), BenchError> {
        self.connect_cli_inner(i, false).await
    }

    async fn connect_cli_inner(&mut self, i: usize, clear_line: bool) -> Result<(), BenchError> {
        use cli::{CliLink, exchange};
        let name = self.name(i);
        let io_err =
            |name: &str, e: io::Error| BenchError::Radio(name.to_string(), CompError::Io(e));
        let mut link = self
            .connector
            .open_cli(&self.nodes[i].spec)
            .await
            .map_err(|e| io_err(&name, e))?;
        if clear_line {
            // A probe sent a binary stock frame into the line CLI's buffer; end that line
            // and drain the reply before anything else.
            let _ = link.send_line("").await;
        }
        cli::drain(&mut link, &self.clock, cli::CLI_QUIET_MS)
            .await
            .map_err(|e| io_err(&name, e))?;
        let mut ask = async |line: &str| -> Result<String, BenchError> {
            let r = exchange(&mut link, &self.clock, line)
                .await
                .map_err(|e| io_err(&name, e))?;
            self.log.lock().unwrap().notes.push((
                self.clock.now_ms(),
                format!("{name}: cli {line:?} -> {}", r.replace('\n', " | ")),
            ));
            Ok(r)
        };
        let radio = ask("get radio").await?;
        let tx = ask("get tx").await?;
        let repeat = ask("get repeat").await?;
        let key = ask("get public.key").await?;
        let ver = ask("ver").await?;
        let cfg = |what: String| BenchError::Config(format!("{name}: {what}"));
        let radio = cli::CliRadio::parse(&radio, &tx).map_err(&cfg)?;
        let public_key = cli::parse_public_key(&key).map_err(&cfg)?;
        let report = cli::CliReport {
            radio,
            repeat: repeat.trim() == "> on",
            public_key,
            ver: ver.trim().to_string(),
            name: name.clone(),
        };
        let off = BENCH.mismatches(&report.me());
        if self.armed.load(Ordering::SeqCst) && !off.is_empty() {
            self.armed.store(false, Ordering::SeqCst);
            self.nodes[i].cli_report = Some(report);
            return Err(cfg(Refusal::Settings(off).to_string()));
        }
        self.nodes[i].cli = Some(link);
        self.nodes[i].cli_report = Some(report);
        Ok(())
    }

    /// Runs a CLI line on node `i` and returns the reply. A line that is not on the allowed
    /// list ([`cli::cli_allowed`]) is recorded as blocked and never written.
    pub async fn cli(&mut self, i: usize, line: &str) -> Result<String, BenchError> {
        let name = self.name(i);
        if !cli::cli_allowed(line, self.armed.load(Ordering::SeqCst)) {
            self.note(format!("{name}: cli {line:?} blocked by the guard"));
            return Err(BenchError::Config(format!(
                "{name}: bench guard: cli {line:?} not allowed"
            )));
        }
        let clock = self.clock.clone();
        let link = self.nodes[i]
            .cli
            .as_mut()
            .ok_or_else(|| BenchError::Config(format!("{name}: not connected")))?;
        let r = cli::exchange(link, &clock, line)
            .await
            .map_err(|e| BenchError::Radio(name.clone(), CompError::Io(e)))?;
        self.note(format!(
            "{name}: cli {line:?} -> {}",
            r.replace('\n', " | ")
        ));
        Ok(r)
    }

    /// Sends a transmitting CLI line from node `i` after re-reading its radio settings. Refuses
    /// (without sending) if the radio has moved off the bench settings since the guard.
    pub async fn cli_transmit(&mut self, i: usize, line: &str) -> Result<String, BenchError> {
        let name = self.name(i);
        let radio = self.cli(i, "get radio").await?;
        let tx = self.cli(i, "get tx").await?;
        let r = cli::CliRadio::parse(&radio, &tx)
            .map_err(|e| BenchError::Config(format!("{name}: {e}")))?;
        let off = BENCH.mismatches(&r.as_self_info(&name, [0; 32]));
        if !off.is_empty() {
            self.armed.store(false, Ordering::SeqCst);
            return Err(BenchError::Config(format!(
                "{name}: {}",
                Refusal::Settings(off)
            )));
        }
        self.cli(i, line).await
    }

    async fn connect_companion(&mut self, i: usize) -> Result<&RadioReport, BenchError> {
        let t = self
            .connector
            .open(&self.nodes[i].spec)
            .await
            .map_err(|e| BenchError::Radio(self.name(i), CompError::Io(e)))?;
        let scope = Scope {
            may_set_channel: self.nodes[i].may_set_channel,
            may_admin: self.nodes[i].may_admin,
            may_reboot: self.nodes[i].may_reboot,
            may_meshkeep: self.nodes[i].may_meshkeep,
        };
        let rec = Recorder::new(
            t,
            i,
            self.log.clone(),
            self.armed.clone(),
            scope,
            self.clock.clone(),
        );
        let mut comp = Companion::with_clock(rec, self.clock.clone(), Some(CMD_TIMEOUT_MS));
        let err = self.radio_err(i);
        comp.resync(QUIET_MS).await.map_err(&err)?;
        let device = match comp.device_query(3).await {
            Ok(d) => d,
            // ERR_CODE_UNSUPPORTED_CMD: how a depot or repeater build answers a stock command
            // (meshkeep-firmware depot.cpp `mk_depot_frame`).
            Err(CompError::Radio(1)) => {
                return Err(BenchError::Config(format!(
                    "{}: device query unsupported, so not a stock companion (a Meshkeep depot or repeater build?); flash a companion build",
                    self.name(i)
                )));
            }
            Err(e) => return Err(err(e)),
        };
        let me = comp.app_start(APP_NAME).await.map_err(&err)?;
        let off = BENCH.mismatches(&me);
        if self.armed.load(Ordering::SeqCst) && !off.is_empty() {
            // A radio reconnected during a run must still be on the bench settings.
            self.armed.store(false, Ordering::SeqCst);
            self.nodes[i].report = Some(RadioReport { device, me });
            return Err(BenchError::Config(format!(
                "{}: {}",
                self.name(i),
                Refusal::Settings(off)
            )));
        }
        self.nodes[i].comp = Some(comp);
        self.nodes[i].report = Some(RadioReport { device, me });
        Ok(self.nodes[i].report.as_ref().unwrap())
    }

    /// Closes node `i`'s link, as an app disconnecting.
    pub fn disconnect(&mut self, i: usize) {
        self.nodes[i].comp = None;
        self.note(format!("{}: disconnected", self.name(i)));
    }

    /// Whether node `i` has a serial line whose RTS can hardware-reset it.
    pub fn has_rts(&self, i: usize) -> bool {
        self.connector.has_rts(&self.nodes[i].spec)
    }

    /// Pulses node `i`'s serial RTS reset line. Returns `Ok(false)` when the
    /// node has no serial line.
    pub async fn pulse_rts(&mut self, i: usize, hold_ms: u64) -> Result<bool, BenchError> {
        let name = self.name(i);
        self.connector
            .pulse_rts(&self.nodes[i].spec, hold_ms)
            .await
            .map_err(|e| BenchError::Radio(name, CompError::Io(e)))
    }

    /// Reads the settings of every connected node and runs the guard over them.
    pub fn guard_all(&self, transmit: bool) -> Result<(), Refusal> {
        let radios: Vec<(&str, &SelfInfo)> = self
            .nodes
            .iter()
            .filter_map(|n| n.report.as_ref().map(|r| (n.spec.name.as_str(), &r.me)))
            .collect();
        let cli_me: Vec<(&str, SelfInfo)> = self
            .nodes
            .iter()
            .filter_map(|n| {
                n.cli_report
                    .as_ref()
                    .map(|r| (n.spec.name.as_str(), r.me()))
            })
            .collect();
        let mut radios = radios;
        radios.extend(cli_me.iter().map(|(n, me)| (*n, me)));
        guard(transmit, &radios)
    }

    /// Lets transmit commands through. Only [`run`] calls this, after the guard passed.
    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Checks one read of a radio's settings against the bench settings; a
    /// mismatch disarms the guard for the rest of the run.
    fn check_me(&mut self, i: usize, me: &SelfInfo) -> Result<(), BenchError> {
        let name = self.name(i);
        let off = BENCH.mismatches(me);
        if !off.is_empty() {
            self.armed.store(false, Ordering::SeqCst);
            self.note(format!("{name}: {}", Refusal::Settings(off.clone())));
            return Err(BenchError::Config(format!(
                "{name}: {}",
                Refusal::Settings(off)
            )));
        }
        Ok(())
    }

    /// Re-reads node `i`'s settings through its stock companion link.
    pub async fn check_settings_now(&mut self, i: usize) -> Result<(), BenchError> {
        let err = self.radio_err(i);
        let me = self.comp(i)?.app_start(APP_NAME).await.map_err(&err)?;
        self.check_me(i, &me)
    }

    /// Re-reads the settings of a radio reached through its companion session
    /// (the S12 client) before a transmitting frame is written.
    pub async fn recheck_radio<T: Transport>(
        &mut self,
        i: usize,
        radio: &mut crate::radio_cmd::Radio<T, C>,
    ) -> Result<(), BenchError> {
        let name = self.name(i);
        let me = radio
            .self_info_now()
            .await
            .map_err(|e| BenchError::Config(format!("{name}: {}", e.text())))?;
        self.check_me(i, &me)
    }

    /// Sends a raw packet from node `i`, after re-reading its settings. Refuses (without
    /// sending) if the radio has moved off the bench settings since the guard.
    pub async fn send_raw(&mut self, i: usize, raw: &[u8]) -> Result<(), BenchError> {
        let name = self.name(i);
        let err = self.radio_err(i);
        let me = self.comp(i)?.app_start(APP_NAME).await.map_err(&err)?;
        self.check_me(i, &me)?;
        self.note(format!(
            "{name}: send {} bytes, airtime {}: {}",
            raw.len(),
            airtime_text(airtime_us(raw.len())),
            hex(raw)
        ));
        self.comp(i)?.send_raw(raw).await.map_err(&err)
    }

    /// Waits up to `ms` on the clock for an event on node `i` that `want` accepts. Other events
    /// are noted and dropped.
    pub async fn wait_event(
        &mut self,
        i: usize,
        ms: u64,
        mut want: impl FnMut(&Event) -> bool,
    ) -> Result<Option<Event>, BenchError> {
        let clock = self.clock.clone();
        let err = self.radio_err(i);
        let sleep = clock.sleep_ms(ms);
        tokio::pin!(sleep);
        loop {
            let comp = self.comp(i)?;
            let ev = tokio::select! {
                biased;
                ev = comp.next_event() => ev.map_err(&err)?,
                _ = &mut sleep => return Ok(None),
            };
            if want(&ev) {
                return Ok(Some(ev));
            }
        }
    }

    /// Waits `ms` on the injected clock.
    pub async fn sleep(&self, ms: u64) {
        self.clock.sleep_ms(ms).await
    }
}

/// The outcome of a bench test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail(String),
    /// The test could not decide (a radio error, a missing node).
    Inconclusive(String),
    /// Nothing failed, but one or more checks did not run on this bench.
    NotRun(String),
}

impl Verdict {
    /// The verdict from the failed checks and the checks that did not run. A
    /// failure wins; otherwise a check that did not run gives NOT RUN, never PASS.
    pub fn from_checks(failed: Vec<String>, not_run: Vec<String>) -> Self {
        if !failed.is_empty() {
            Verdict::Fail(failed.join("; "))
        } else if !not_run.is_empty() {
            Verdict::NotRun(not_run.join("; "))
        } else {
            Verdict::Pass
        }
    }

    /// `mkhost bench` exit code: 0 PASS, 1 FAIL or INCONCLUSIVE, 3 NOT RUN.
    pub fn exit_code(&self) -> i32 {
        match self {
            Verdict::Pass => 0,
            Verdict::Fail(_) | Verdict::Inconclusive(_) => 1,
            Verdict::NotRun(_) => 3,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Pass => f.write_str("PASS"),
            Verdict::Fail(r) => write!(f, "FAIL: {r}"),
            Verdict::Inconclusive(r) => write!(f, "INCONCLUSIVE: {r}"),
            Verdict::NotRun(r) => write!(f, "NOT RUN: {r}"),
        }
    }
}

impl From<BenchError> for Verdict {
    fn from(e: BenchError) -> Self {
        Verdict::Inconclusive(e.to_string())
    }
}

/// One packet a scenario will send, for the dry run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planned {
    pub role: &'static str,
    pub what: String,
    pub raw: Vec<u8>,
}

/// Roles a scenario lets use the extra armed commands.
#[derive(Clone, Copy, Debug, Default)]
pub struct RolePerms {
    pub admin: &'static [&'static str],
    pub reboot: &'static [&'static str],
    pub meshkeep: &'static [&'static str],
}

/// A bench test.
#[allow(async_fn_in_trait)]
pub trait Scenario {
    /// The name on the command line.
    fn name(&self) -> &'static str;
    /// Roles the bench file must give, one node each.
    fn roles(&self) -> &'static [&'static str];
    /// Roles whose nodes may be sent `CMD_SET_CHANNEL`. None by default.
    fn channel_roles(&self) -> &'static [&'static str] {
        &[]
    }
    /// Roles whose nodes are repeater builds reached through their CLI. None by default.
    fn cli_roles(&self) -> &'static [&'static str] {
        &[]
    }
    /// Roles whose nodes may be either a companion or a CLI repeater build: the
    /// harness tries the companion handshake first and falls back to the CLI.
    fn probe_roles(&self) -> &'static [&'static str] {
        &[]
    }
    /// Roles allowed SET_ADVERT_NAME, ADD_UPDATE_CONTACT and SEND_TXT_MSG when armed.
    fn admin_roles(&self) -> &'static [&'static str] {
        &[]
    }
    /// Roles allowed CMD_REBOOT when armed.
    fn reboot_roles(&self) -> &'static [&'static str] {
        &[]
    }
    /// Roles allowed CMD_MESHKEEP when armed.
    fn meshkeep_roles(&self) -> &'static [&'static str] {
        &[]
    }
    /// Every packet the test sends, in order.
    fn plan(&self) -> Vec<Planned>;
    /// Runs the test. All nodes are connected, the guard has passed and transmit is armed.
    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        clock: &C,
    ) -> Verdict;
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// No `--transmit`: the plan was printed and nothing was opened.
    DryRun,
    /// The guard refused after reading the radios; evidence was written.
    Refused(Refusal),
    /// The scenario ran; evidence was written.
    Ran(Verdict),
}

/// The dry-run text: nodes, the settings the guard requires, and every packet.
pub fn plan_text<S: Scenario>(scenario: &S, bench: &BenchFile) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "bench {}: dry run, nothing opened or sent",
        scenario.name()
    );
    let _ = writeln!(s, "guard: every radio on {}", BENCH.describe());
    for n in &bench.nodes {
        let _ = writeln!(s, "node {} ({}) on {}", n.name, n.role, n.port);
    }
    for (i, p) in scenario.plan().iter().enumerate() {
        let name = bench
            .nodes
            .iter()
            .find(|n| n.role == p.role)
            .map_or("?", |n| n.name.as_str());
        if p.raw.is_empty() {
            let _ = writeln!(s, "{} {} ({}): {}", i + 1, name, p.role, p.what);
            continue;
        }
        let _ = writeln!(
            s,
            "{} {} ({}): {}, {} bytes, {}: {}",
            i + 1,
            name,
            p.role,
            p.what,
            p.raw.len(),
            airtime_text(airtime_us(p.raw.len())),
            hex(&p.raw)
        );
    }
    let _ = writeln!(s, "run with --transmit to send");
    s
}

/// Runs `scenario` on the bench. Without `transmit` this only writes the plan to `out`.
/// Otherwise it connects every node, guards, runs and writes the evidence to `dir`.
pub async fn run<S: Scenario, K: Connector, C: HostClock>(
    scenario: &mut S,
    bench: &BenchFile,
    connector: K,
    clock: C,
    transmit: bool,
    dir: &FsPath,
    out: &mut dyn io::Write,
) -> Result<Outcome, BenchError> {
    bench.check_roles(scenario.roles())?;
    if let Err(Refusal::NoTransmit) = guard(transmit, &[]) {
        out.write_all(plan_text(scenario, bench).as_bytes())?;
        return Ok(Outcome::DryRun);
    }
    fs::create_dir_all(dir)?;
    let mut connector = connector;
    if let Some(fc) = clock.fake_clock() {
        connector.set_fake_clock(fc);
    }
    let mut nodes = Nodes::with_cli_probe(
        bench,
        scenario.channel_roles(),
        scenario.cli_roles(),
        scenario.probe_roles(),
        RolePerms {
            admin: scenario.admin_roles(),
            reboot: scenario.reboot_roles(),
            meshkeep: scenario.meshkeep_roles(),
        },
        connector,
        clock.clone(),
    );
    nodes.note(format!("bench {}: start", scenario.name()));
    let mut failed = None;
    for i in 0..nodes.nodes.len() {
        if let Err(e) = nodes.connect(i).await {
            failed = Some(e);
            break;
        }
    }
    let outcome = match failed {
        Some(e) => {
            nodes.note(format!("connect failed: {e}"));
            Outcome::Ran(Verdict::Inconclusive(e.to_string()))
        }
        None => match nodes.guard_all(transmit) {
            Err(r) => {
                nodes.note(format!("guard: {r}"));
                Outcome::Refused(r)
            }
            Ok(()) => {
                nodes.note("guard: all radios on the bench settings; transmit armed");
                nodes.arm();
                let v = scenario.run(&mut nodes, &clock).await;
                nodes.note(format!("verdict: {v}"));
                Outcome::Ran(v)
            }
        },
    };
    write_evidence(dir, scenario.name(), &nodes, &outcome)?;
    Ok(outcome)
}

fn dir_name(d: Dir) -> &'static str {
    match d {
        Dir::Out => "out",
        Dir::In => "in",
        Dir::Blocked => "blocked",
    }
}

/// Writes `frames.txt`, `notes.txt` and `summary.txt` into `dir`.
pub fn write_evidence<K: Connector, C: HostClock>(
    dir: &FsPath,
    test: &str,
    nodes: &Nodes<K, C>,
    outcome: &Outcome,
) -> io::Result<()> {
    let log = nodes.log.lock().unwrap();
    let name = |i: usize| nodes.nodes[i].spec.name.as_str();

    let mut frames = String::new();
    for f in &log.frames {
        let _ = writeln!(
            frames,
            "{} {} {} {}",
            f.t_ms,
            name(f.node),
            dir_name(f.dir),
            hex(&f.bytes)
        );
    }
    fs::write(dir.join("frames.txt"), frames)?;

    let mut notes = String::new();
    for (t, n) in &log.notes {
        let _ = writeln!(notes, "{t} {n}");
    }
    fs::write(dir.join("notes.txt"), notes)?;

    let mut s = String::new();
    let _ = writeln!(s, "test {test}");
    let _ = writeln!(s, "bench settings {}", BENCH.describe());
    for (i, n) in nodes.nodes.iter().enumerate() {
        let _ = write!(
            s,
            "node {} role {} port {}",
            n.spec.name, n.spec.role, n.spec.port
        );
        if let Some(r) = &n.cli_report {
            let _ = writeln!(
                s,
                " cli {} freq {:.3} MHz bw {:.1} kHz sf {} cr 4/{} tx {} dBm repeat {} key {}",
                r.ver,
                r.radio.freq_mhz,
                r.radio.bw_khz,
                r.radio.sf,
                r.radio.cr,
                r.radio.tx_dbm,
                if r.repeat { "on" } else { "off" },
                hex(&r.public_key),
            );
            continue;
        }
        match &n.report {
            Some(r) => {
                let _ = writeln!(
                    s,
                    " firmware {} ({}, v{}) {} name {:?} freq {} kHz bw {} Hz sf {} cr 4/{} tx {} dBm max {} dBm repeat {}",
                    r.device.version,
                    r.device.build_date,
                    r.device.firmware_ver,
                    r.device.manufacturer,
                    r.me.name,
                    r.me.freq_khz,
                    r.me.bw_hz,
                    r.me.sf,
                    r.me.cr,
                    r.me.tx_power_dbm,
                    r.me.max_tx_power_dbm,
                    r.device
                        .repeat_enabled
                        .map_or("unknown", |b| if b { "on" } else { "off" }),
                );
            }
            None => {
                let _ = writeln!(s, " not read");
            }
        }
        if let Some(h) = &n.hello {
            let _ = writeln!(
                s,
                "hello {} protocol {} abi {} core {}.{}.{} roles 0x{:02x}",
                n.spec.name,
                h.protocol,
                h.abi_version,
                h.core_version[0],
                h.core_version[1],
                h.core_version[2],
                h.roles
            );
        }
        let a = log.airtime.get(i).copied().unwrap_or_default();
        let _ = writeln!(
            s,
            "airtime {} sent {} packets {} heard {} packets {}",
            n.spec.name,
            a.sent,
            airtime_text(a.sent_us),
            a.heard,
            airtime_text(a.heard_us)
        );
    }
    let verdict = match outcome {
        Outcome::DryRun => "DRY RUN".to_string(),
        Outcome::Refused(r) => format!("REFUSED: {r}"),
        Outcome::Ran(v) => v.to_string(),
    };
    let _ = writeln!(s, "verdict {verdict}");
    fs::write(dir.join("summary.txt"), s)
}

// ---------------------------------------------------------------------------
// Command line

pub const USAGE: &str = "mkhost bench <test> --bench <file> [--transmit] [--out <dir>] [--invite-file <file>] [--rts-seed <n>] [--under-test depot|companion]\nexit codes: 0 PASS or dry run, 1 FAIL, INCONCLUSIVE or refused, 3 NOT RUN (some check did not run)\nc3 uses --invite-file; --rts-seed <n> pulses the serial RTS line at a drawn offset (ms) into the stream, and falls back to CMD_REBOOT where there is no serial line";

/// Tests `mkhost bench` knows.
pub const TESTS: &[&str] = &[
    b1::NAME,
    b2::NAME,
    b3::NAME,
    b4::NAME,
    b5::NAME,
    b7::NAME,
    c1::NAME,
    c2::NAME,
    c3::NAME,
    compat::NAME,
];

/// `mkhost bench <test> --bench <file> [--transmit] [--out <dir>] [--invite-file <file>] [--rts-seed <n>]`; the invite
/// is for `c1`, `c2`, `c3` and `compat`; `--rts-seed` is for `c3`. The run directory is
/// `<out>/<test>-<unix seconds>`, `out` defaulting to `bench-runs`. Returns the exit code:
/// 0 PASS or dry run, 1 FAIL, INCONCLUSIVE or refused, 3 NOT RUN.
pub async fn cmd_bench(args: &[String]) -> Result<i32, BenchError> {
    let usage = || BenchError::Usage(format!("usage: {USAGE}\ntests: {}", TESTS.join(", ")));
    let test = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .ok_or_else(usage)?;
    let flag = |e: crate::depot_cmd::CmdError| BenchError::Usage(e.to_string());
    let file = one_flag(args, "--bench").map_err(flag)?;
    let transmit = args.iter().any(|a| a == "--transmit");
    let out_root = match flag_values(args, "--out").as_slice() {
        [] => "bench-runs".to_string(),
        [o] => o.clone(),
        _ => return Err(BenchError::Usage("--out given twice".into())),
    };
    let bench = BenchFile::parse(&fs::read_to_string(&file)?)?;
    let clock = MonotonicClock::new();
    let dir = FsPath::new(&out_root).join(format!("{test}-{}", clock.unix()));
    let mut stdout = io::stdout();
    let outcome = match test.as_str() {
        b4::NAME => {
            run(
                &mut b4::B4::new(clock.unix()),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        b1::NAME => {
            run(
                &mut b1::B1::new(clock.unix()),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        b2::NAME => {
            run(
                &mut b2::B2::new(clock.unix()),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        b3::NAME => {
            run(
                &mut b3::B3::new(clock.unix()),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        b5::NAME => {
            run(
                &mut b5::B5::new(clock.unix()),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        b7::NAME => {
            run(
                &mut b7::B7::new(clock.unix()),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        c1::NAME => {
            let invite = meshkeep_core::invite::Invite::from_text(
                fs::read_to_string(one_flag(args, "--invite-file").map_err(flag)?)?.trim(),
            )
            .map_err(|e| BenchError::Config(format!("invite file: {e:?}")))?;
            run(
                &mut c1::C1::new(clock.unix(), invite)
                    .with_host_depot_dir(FsPath::new(&out_root).join(HOST_DEPOT_DIR)),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        c2::NAME => {
            let invite = meshkeep_core::invite::Invite::from_text(
                fs::read_to_string(one_flag(args, "--invite-file").map_err(flag)?)?.trim(),
            )
            .map_err(|e| BenchError::Config(format!("invite file: {e:?}")))?;
            run(
                &mut c2::C2::new(clock.unix(), invite)
                    .with_host_depot_dir(FsPath::new(&out_root).join(HOST_DEPOT_DIR)),
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        c3::NAME => {
            let invite = meshkeep_core::invite::Invite::from_text(
                fs::read_to_string(one_flag(args, "--invite-file").map_err(flag)?)?.trim(),
            )
            .map_err(|e| BenchError::Config(format!("invite file: {e:?}")))?;
            let rts_seed = match flag_values(args, "--rts-seed").as_slice() {
                [] => None,
                [v] => Some(v.parse::<u64>().map_err(|_| {
                    BenchError::Usage(format!("--rts-seed wants a nonnegative integer, got {v:?}"))
                })?),
                _ => return Err(BenchError::Usage("--rts-seed given twice".into())),
            };
            let mut scn = c3::C3::new(clock.unix(), invite);
            if let Some(seed) = rts_seed {
                scn = scn.with_rts_seed(seed);
            }
            run(
                &mut scn,
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        compat::NAME => {
            let invite = meshkeep_core::invite::Invite::from_text(
                fs::read_to_string(one_flag(args, "--invite-file").map_err(flag)?)?.trim(),
            )
            .map_err(|e| BenchError::Config(format!("invite file: {e:?}")))?;
            let under_test_companion = match flag_values(args, "--under-test").as_slice() {
                [] => false,
                [v] if v == "depot" => false,
                [v] if v == "companion" => true,
                [_] => {
                    return Err(BenchError::Usage(
                        "--under-test wants depot or companion".into(),
                    ));
                }
                _ => return Err(BenchError::Usage("--under-test given twice".into())),
            };
            let text = invite.to_text();
            let mut compat = compat::Compat::new(clock.unix(), invite.secret)
                .with_depots(invite.depots.iter().map(|d| d.0).collect())
                .with_invite_text(text);
            if under_test_companion {
                compat = compat.with_under_test_companion();
            }
            run(
                &mut compat,
                &bench,
                RealConnector,
                clock,
                transmit,
                &dir,
                &mut stdout,
            )
            .await?
        }
        _ => return Err(usage()),
    };
    match outcome {
        Outcome::DryRun => Ok(0),
        Outcome::Refused(r) => {
            eprintln!("mkhost: refused, {r}. Evidence in {}", dir.display());
            Ok(1)
        }
        Outcome::Ran(v) => {
            println!("{v}. Evidence in {}", dir.display());
            Ok(v.exit_code())
        }
    }
}

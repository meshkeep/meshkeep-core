//! `mkhost provision` and `mkhost depot`: a depot on a computer attached to a
//! stock companion, for bench tests and the reference (ADR 0022).
//!
//! [`DepotHost`] composes the companion client, the depot machine and the
//! file-backed store. It decodes every RX log push, feeds the machine, sends
//! what comes back with `send_raw` in transmit order and writes the machine's
//! keyed record. Clock, randomness and transport are parameters.
//!
//! Companion limits (bench, Known limits of the host depot): the radio pushes
//! no packet over 173 raw bytes, so longer ones are never seen and cannot be
//! logged one by one; a push of exactly 173 bytes may have been cut, and is
//! logged as such. A send is limited to 174 raw bytes, 172 - P of payload along
//! a path of P bytes; an output over that is logged and not sent. A full radio
//! transmit queue (`ERR_CODE_TABLE_FULL`) is not a loss: the output stays
//! queued and is retried with a growing delay. Outputs also stay queued when
//! the connection fails, and go out after the reconnect; a send that timed out
//! may already have gone out, so it can be sent twice. At most 64 are kept:
//! past that the lowest-priority entry, oldest first, is dropped with a
//! `limit tx-queue-drop` line. Each case has its own
//! log line (`limit rx-cap`, `limit tx-too-long`, `limit tx-queue-full`).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path as FsPath, PathBuf};

use meshkeep_companion::{Companion, Error as CompError, Event, StreamTransport, Transport};
use meshkeep_core::depot::store::Recovery;
use meshkeep_core::depot::{
    Depot, DepotOutput, DepotPersist, DepotState, MAX_AREA_PATHS, Omitted, Priority, Provisioning,
};
use meshkeep_core::radio::RadioParams;
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, Invite, MAX_APP_RX_LOG, MAX_APP_TX, MemberKeys, Path,
    RawPacket,
};
use rand_core::RngCore;

use crate::clock::{HostClock, MonotonicClock};
use crate::filestore::{Config, FileStore};

/// Segments of the store file by default: 256 of 64 KB, 16 MB.
pub const DEFAULT_BLOCKS: u32 = 256;
const STORE_FILE: &str = "store.img";
const PERSIST_FILE: &str = "channel.persist";
const KEYED_FILE: &str = "store.keyed";
/// `ERR_CODE_TABLE_FULL`: the radio's transmit queue has no room.
const ERR_TABLE_FULL: u8 = 3;
/// First wait after a full radio queue, doubled up to [`QUEUE_RETRY_MAX_MS`].
const QUEUE_RETRY_MS: u64 = 250;
/// Most transmissions kept waiting for the radio.
const QUEUE_MAX: usize = 64;
const QUEUE_RETRY_MAX_MS: u64 = 4_000;

#[derive(Debug)]
pub enum CmdError {
    Usage(String),
    Config(String),
    Io(io::Error),
    Companion(CompError),
    Store(String),
}

impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CmdError::Usage(s) | CmdError::Config(s) | CmdError::Store(s) => f.write_str(s),
            CmdError::Io(e) => write!(f, "io: {e}"),
            CmdError::Companion(e @ CompError::Radio(_)) => write!(f, "{e}"),
            CmdError::Companion(e) => write!(f, "radio: {e}"),
        }
    }
}

impl std::error::Error for CmdError {}

impl From<io::Error> for CmdError {
    fn from(e: io::Error) -> Self {
        CmdError::Io(e)
    }
}

impl From<CompError> for CmdError {
    fn from(e: CompError) -> Self {
        CmdError::Companion(e)
    }
}

// ---------------------------------------------------------------------------
// Provisioning file

pub(crate) fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>, CmdError> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(CmdError::Config(format!("bad hex: {s}")));
    }
    (0..s.len() / 2)
        .map(|i| {
            u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| CmdError::Config(format!("bad hex: {s}")))
        })
        .collect()
}

/// An area path as text: `<hash size>:<hex>`, for example `2:a1a2b1b2`.
pub fn parse_path(s: &str) -> Result<Path, CmdError> {
    let bad = || CmdError::Config(format!("bad area path {s:?}, want <hash size 1-3>:<hex>"));
    let (size, bytes) = s.split_once(':').ok_or_else(bad)?;
    let size: u8 = size.parse().map_err(|_| bad())?;
    if !(1..=3).contains(&size) {
        return Err(bad());
    }
    let bytes = unhex(bytes).map_err(|_| bad())?;
    if bytes.len() % usize::from(size) != 0 || bytes.len() / usize::from(size) > 63 {
        return Err(bad());
    }
    let hops = (bytes.len() / usize::from(size)) as u8;
    Path::from_wire(((size - 1) << 6) | hops, &bytes).map_err(|_| bad())
}

fn path_text(p: &Path) -> String {
    format!("{}:{}", p.hash_size(), hex(p.bytes()))
}

/// The provisioning file text: the wire format section 8 fields, never the
/// channel secret.
pub fn provisioning_to_toml(p: &Provisioning) -> String {
    let k = &p.keys;
    let mut s = String::new();
    s.push_str("# Meshkeep depot provisioning. Holds the depot keys: keep it private.\n");
    let _ = writeln!(s, "channel_hash = \"{:02x}\"", k.channel_hash);
    let _ = writeln!(s, "depot_id = \"{}\"", hex(&k.depot_id.0));
    let _ = writeln!(s, "k_depot = \"{}\"", hex(&k.depot));
    let _ = writeln!(s, "k_lenc = \"{}\"", hex(&k.link.enc));
    let _ = writeln!(s, "k_lmac = \"{}\"", hex(&k.link.mac));
    let paths: Vec<String> = p
        .area_paths
        .iter()
        .map(|a| format!("\"{}\"", path_text(a)))
        .collect();
    let _ = writeln!(s, "area_paths = [{}]", paths.join(", "));
    s
}

fn string_value(v: &str) -> Result<&str, CmdError> {
    v.trim()
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or_else(|| CmdError::Config(format!("expected a quoted string, got {v}")))
}

/// Reads the file [`provisioning_to_toml`] writes.
pub fn provisioning_from_toml(text: &str) -> Result<Provisioning, CmdError> {
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| CmdError::Config(format!("bad line: {line}")))?;
        fields.push((k.trim(), v.trim()));
    }
    let get = |name: &str| -> Result<&str, CmdError> {
        fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .ok_or_else(|| CmdError::Config(format!("missing {name}")))
    };
    let field = |name: &str, len: usize| -> Result<Vec<u8>, CmdError> {
        let b = unhex(string_value(get(name)?)?)?;
        if b.len() != len {
            return Err(CmdError::Config(format!("{name} must be {len} bytes")));
        }
        Ok(b)
    };
    let list = get("area_paths")?
        .trim()
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .ok_or_else(|| CmdError::Config("area_paths must be a list".into()))?;
    let mut paths = Vec::new();
    for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        paths.push(parse_path(string_value(item)?)?);
    }
    if paths.len() > MAX_AREA_PATHS {
        return Err(CmdError::Config(format!(
            "at most {MAX_AREA_PATHS} area paths"
        )));
    }
    let mut b = Vec::new();
    b.extend(field("channel_hash", 1)?);
    b.extend(field("depot_id", 4)?);
    b.extend(field("k_depot", 32)?);
    b.extend(field("k_lenc", 16)?);
    b.extend(field("k_lmac", 32)?);
    b.push(paths.len() as u8);
    for p in &paths {
        b.push(p.path_len_byte());
        b.extend_from_slice(p.bytes());
    }
    Provisioning::from_bytes(&b)
        .map_err(|_| CmdError::Config("provisioning fields are invalid".into()))
}

/// The provisioning for a new random depot ID on the invite's channel. The
/// invite's secret is used to derive the depot's keys and is not kept.
pub fn provision(
    invite_text: &str,
    areas: &[String],
    rng: &mut impl RngCore,
) -> Result<Provisioning, CmdError> {
    let invite = Invite::from_text(invite_text)
        .map_err(|_| CmdError::Config("invite is not valid".into()))?;
    let mut area_paths = Vec::new();
    for a in areas {
        area_paths.push(parse_path(a)?);
    }
    if area_paths.len() > MAX_AREA_PATHS {
        return Err(CmdError::Usage(format!(
            "at most {MAX_AREA_PATHS} area paths"
        )));
    }
    let mut id = [0u8; 4];
    rng.fill_bytes(&mut id);
    let keys = MemberKeys::derive(&ChannelSecret(invite.secret.0));
    Ok(Provisioning {
        keys: DepotChannelKeys::for_depot(&keys, DepotId(id)),
        area_paths,
    })
}

// ---------------------------------------------------------------------------
// The host depot

/// One log line per event, plain ASCII.
pub type LogFn = Box<dyn FnMut(&str)>;

/// A depot on one companion.
pub struct DepotHost<T: Transport, C: HostClock, R: RngCore> {
    /// `None` after a failed `run`: the transport is closed before any reconnect.
    comp: Option<Companion<T, C>>,
    clock: C,
    rng: R,
    depot: Depot<FileStore>,
    persist_path: PathBuf,
    log: LogFn,
    /// Transmissions not yet sent, in machine order: the radio queue was full
    /// or the connection failed. Sent first on the next apply.
    queued: Vec<(Priority, Vec<u8>)>,
    /// Local time before which the radio's full queue is not tried again.
    retry_at: Option<u64>,
    /// The wait after the next full-queue answer.
    retry_ms: u64,
}

impl<T: Transport, C: HostClock, R: RngCore> DepotHost<T, C, R> {
    /// Opens (or creates) the store and keyed record in `data` and starts the
    /// depot machine over them. A store that held no usable log means every
    /// channel gets a new epoch; the machine handles that.
    pub fn open(
        prov: Provisioning,
        data: &FsPath,
        cfg: Config,
        comp: Companion<T, C>,
        clock: C,
        mut rng: R,
        mut log: LogFn,
    ) -> Result<Self, CmdError> {
        fs::create_dir_all(data)?;
        let ids = {
            let mut x = rng.next_u64() | 1;
            move || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 16) as u32
            }
        };
        let (store, rec) = FileStore::open_keyed(
            &data.join(STORE_FILE),
            &data.join(KEYED_FILE),
            cfg,
            Box::new(ids),
        )?;
        let persist_path = data.join(PERSIST_FILE);
        let persisted = match fs::read(&persist_path) {
            Ok(b) => Some(DepotPersist::from_bytes(&b).map_err(|_| {
                CmdError::Store(format!(
                    "{PERSIST_FILE} is unreadable. Stop mkhost, restore or delete {}, start again.",
                    persist_path.display()
                ))
            })?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        log(&format!(
            "start depot={} store={} record={}",
            hex(&prov.keys.depot_id.0),
            match rec {
                Recovery::Intact => "intact",
                Recovery::NewLog(_) => "new-log",
            },
            if persisted.is_some() { "found" } else { "none" }
        ));
        let depot = Depot::new(prov.keys, prov.area_paths, store, persisted);
        Ok(Self {
            comp: Some(comp),
            clock,
            rng,
            depot,
            persist_path,
            log,
            queued: Vec::new(),
            retry_at: None,
            retry_ms: QUEUE_RETRY_MS,
        })
    }

    pub fn depot(&self) -> &Depot<FileStore> {
        &self.depot
    }

    pub fn depot_mut(&mut self) -> &mut Depot<FileStore> {
        &mut self.depot
    }

    pub fn companion_mut(&mut self) -> Option<&mut Companion<T, C>> {
        self.comp.as_mut()
    }

    /// Replace the companion after a reconnect.
    pub fn set_companion(&mut self, comp: Companion<T, C>) {
        self.comp = Some(comp);
        self.retry_at = None;
        self.retry_ms = QUEUE_RETRY_MS;
    }

    /// Keep an output for later, dropping the lowest-priority oldest entry
    /// when over [`QUEUE_MAX`].
    fn enqueue(&mut self, priority: Priority, raw: Vec<u8>) {
        self.queued.push((priority, raw));
        if self.queued.len() > QUEUE_MAX {
            let worst = self.queued.iter().map(|(p, _)| *p as u8).max().unwrap_or(0);
            if let Some(i) = self.queued.iter().position(|(p, _)| *p as u8 == worst) {
                self.queued.remove(i);
                self.log(&format!(
                    "limit tx-queue-drop prio={worst} max={QUEUE_MAX}: oldest of the lowest priority dropped"
                ));
            }
        }
    }

    fn log(&mut self, s: &str) {
        (self.log)(s);
    }

    /// When to call [`Self::tick`] next, in local milliseconds.
    pub fn next_deadline(&self) -> Option<u64> {
        let retry = if self.queued.is_empty() {
            None
        } else {
            self.retry_at
        };
        match (self.depot.next_deadline(), retry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Transmissions waiting for the radio.
    pub fn queued_len(&self) -> usize {
        self.queued.len()
    }

    /// Run the machine's timers and send what is due.
    pub async fn tick(&mut self) -> Result<(), CmdError> {
        let now = self.clock.now_ms();
        let out = self.depot.on_tick(now, &mut self.rng);
        self.apply(out).await
    }

    /// Feed one companion event. Only RX log pushes matter to a depot.
    pub async fn handle_event(&mut self, ev: Event) -> Result<(), CmdError> {
        let Event::RxLog { snr, rssi, raw } = ev else {
            return Ok(());
        };
        if raw.len() >= MAX_APP_RX_LOG {
            self.log(&format!(
                "limit rx-cap len={} max={MAX_APP_RX_LOG}: may be cut, longer packets are never pushed",
                raw.len()
            ));
        }
        let pkt = match RawPacket::decode(&raw) {
            Ok(p) => p,
            Err(_) => {
                self.log(&format!("rx skip len={} undecodable", raw.len()));
                return Ok(());
            }
        };
        self.log(&format!(
            "rx type={:02x} len={} path={} snr_q={snr} rssi={rssi}",
            pkt.payload_type,
            raw.len(),
            pkt.path.hops()
        ));
        let now = self.clock.now_ms();
        let out = self.depot.on_raw(now, &pkt, &mut self.rng);
        self.apply(out).await
    }

    /// Write the keyed record, durable, then tell the machine.
    fn write_record(&mut self) -> bool {
        let Some(rec) = self.depot.persist() else {
            return false;
        };
        match write_atomic(&self.persist_path, &rec.to_bytes()) {
            Ok(()) => true,
            Err(e) => {
                self.log(&format!("record write failed: {e}"));
                false
            }
        }
    }

    /// Carry out the machine's outputs: records and state first, then
    /// transmissions in transmit order, after any still queued. A send that
    /// fails leaves it and everything after it queued; the records and state
    /// the machine produced meanwhile are still handled.
    pub async fn apply(&mut self, outputs: Vec<DepotOutput>) -> Result<(), CmdError> {
        let mut work = outputs;
        let mut tx = std::mem::take(&mut self.queued);
        let mut failed: Option<CmdError> = None;
        loop {
            let mut next = Vec::new();
            for o in std::mem::take(&mut work) {
                match o {
                    DepotOutput::Persist => {
                        let ok = self.write_record();
                        let now = self.clock.now_ms();
                        next.extend(self.depot.persist_done(now, ok, &mut self.rng));
                    }
                    DepotOutput::StateChanged(s) => self.log(&format!("state {}", state_name(s))),
                    DepotOutput::Omitted {
                        what,
                        count,
                        len,
                        path_bytes,
                    } => self.log(&format!(
                        "limit tx-too-long what={} count={count} payload={len} path={path_bytes} max_payload={}: not sent",
                        omitted_name(what),
                        172usize.saturating_sub(path_bytes)
                    )),
                    DepotOutput::Transmit { priority, raw } => tx.push((priority, raw.to_vec())),
                }
            }
            tx.sort_by_key(|(p, _)| *p as u8);
            for (priority, raw) in std::mem::take(&mut tx) {
                if failed.is_some() || !self.may_send() {
                    self.enqueue(priority, raw);
                    continue;
                }
                match self.transmit(priority, &raw).await {
                    Ok(true) => {}
                    Ok(false) => self.enqueue(priority, raw),
                    Err(e) => {
                        failed = Some(e);
                        self.enqueue(priority, raw);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            work = next;
            tx = std::mem::take(&mut self.queued);
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// False while waiting out a full radio queue.
    fn may_send(&self) -> bool {
        self.retry_at.is_none_or(|t| self.clock.now_ms() >= t)
    }

    /// Sends one output. `Ok(true)` sent or deliberately dropped, `Ok(false)`
    /// the radio's queue is full and it must be kept.
    async fn transmit(&mut self, priority: Priority, raw: &[u8]) -> Result<bool, CmdError> {
        if raw.len() > MAX_APP_TX {
            let (payload, p) = RawPacket::decode(raw)
                .map(|r| (r.payload.len(), r.path.bytes().len()))
                .unwrap_or((raw.len(), 0));
            self.log(&format!(
                "limit tx-too-long len={} max={MAX_APP_TX} payload={payload} path={p} max_payload={}: not sent",
                raw.len(),
                172usize.saturating_sub(p)
            ));
            return Ok(true);
        }
        let Some(comp) = self.comp.as_mut() else {
            return Err(CompError::Closed.into());
        };
        match comp.send_raw(raw).await {
            Ok(()) => {
                self.retry_at = None;
                self.retry_ms = QUEUE_RETRY_MS;
                self.log(&format!("tx prio={} len={}", priority as u8, raw.len()));
                Ok(true)
            }
            Err(CompError::Radio(ERR_TABLE_FULL)) => {
                let wait = self.retry_ms;
                self.retry_at = Some(self.clock.now_ms() + wait);
                self.retry_ms = (wait * 2).min(QUEUE_RETRY_MAX_MS);
                self.log(&format!(
                    "limit tx-queue-full len={} retry_ms={wait}: kept",
                    raw.len()
                ));
                Ok(false)
            }
            Err(CompError::Radio(c)) => {
                self.log(&format!("tx failed radio_error={c} len={}", raw.len()));
                Ok(true)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Run until the connection fails. Events are handled as they arrive and
    /// the machine's timers fire at its deadlines.
    ///
    /// On return the companion (and with it the serial port or socket) is
    /// closed, so a reconnect can open the same device again.
    pub async fn run(&mut self) -> Result<(), CmdError> {
        let r = self.run_inner().await;
        self.comp = None;
        r
    }

    async fn run_inner(&mut self) -> Result<(), CmdError> {
        self.tick().await?;
        loop {
            let now = self.clock.now_ms();
            let wait = self
                .next_deadline()
                .map_or(60_000, |d| d.saturating_sub(now).max(1));
            let clock = self.clock.clone();
            tokio::select! {
                biased;
                ev = async {
                    match self.comp.as_mut() {
                        Some(c) => c.next_event().await,
                        None => Err(CompError::Closed),
                    }
                } => {
                    match ev {
                        Ok(ev) => self.handle_event(ev).await?,
                        Err(e @ (CompError::Malformed(_) | CompError::FrameTooLong(_))) => {
                            self.log(&format!("rx skip bad frame from companion: {e}"));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                _ = clock.sleep_ms(wait) => self.tick().await?,
            }
        }
    }
}

fn omitted_name(o: Omitted) -> &'static str {
    match o {
        Omitted::Announce => "announce",
        Omitted::Replay => "replay",
        Omitted::PushBatch => "push-batch",
        Omitted::PushSymbols => "push-symbols",
    }
}

fn state_name(s: DepotState) -> &'static str {
    match s {
        DepotState::Running => "running",
        DepotState::Full => "full",
        DepotState::Stuck => "stuck",
    }
}

/// Write `bytes` to `path` so a crash leaves the old or the new file: temp
/// file, sync, rename, sync the directory.
pub(crate) fn write_atomic(path: &FsPath, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        fs::File::open(if dir.as_os_str().is_empty() {
            FsPath::new(".")
        } else {
            dir
        })?
        .sync_all()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command line

/// Random bytes from the operating system, read from one open `/dev/urandom`.
///
/// Opening can fail, and does so up front; a read from the open device does
/// not fail in practice, and the infallible `RngCore` methods stop the
/// process if it ever does rather than fall back to something weaker.
pub struct OsRng(fs::File);

impl OsRng {
    pub fn new() -> io::Result<Self> {
        fs::File::open("/dev/urandom").map(Self)
    }
}

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.try_fill_bytes(dest).is_err() {
            eprintln!("mkhost: cannot read /dev/urandom");
            std::process::exit(1);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        use std::io::Read;
        self.0.read_exact(dest).map_err(rand_core::Error::new)
    }
}

pub(crate) fn flag_values(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name && !w[1].starts_with("--"))
        .map(|w| w[1].clone())
        .collect()
}

pub(crate) fn one_flag(args: &[String], name: &str) -> Result<String, CmdError> {
    let mut v = flag_values(args, name);
    match v.len() {
        1 => Ok(v.remove(0)),
        0 => Err(CmdError::Usage(format!("missing {name}"))),
        _ => Err(CmdError::Usage(format!("{name} given twice"))),
    }
}

/// `mkhost provision (--invite <MESHKEEP:...> | --invite-file <file>) --out depot.toml [--area 2:a1a2]...`
pub fn cmd_provision(args: &[String]) -> Result<(), CmdError> {
    let invite = match (
        flag_values(args, "--invite").is_empty(),
        flag_values(args, "--invite-file").is_empty(),
    ) {
        (false, true) => {
            eprintln!("{}", crate::depot_prov::INVITE_ARGV_WARNING);
            one_flag(args, "--invite")?
        }
        (true, false) => fs::read_to_string(one_flag(args, "--invite-file")?)?,
        _ => {
            return Err(CmdError::Usage(
                "give one of --invite or --invite-file".into(),
            ));
        }
    };
    let out = one_flag(args, "--out")?;
    let areas = flag_values(args, "--area");
    let prov = provision(&invite, &areas, &mut OsRng::new()?)?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&out)?;
    f.write_all(provisioning_to_toml(&prov).as_bytes())?;
    f.sync_all()?;
    println!("depot {} written to {out}", hex(&prov.keys.depot_id.0));
    Ok(())
}

/// The serial or TCP link to a real companion.
pub enum Link {
    Serial(StreamTransport<tokio_serial::SerialStream>),
    Tcp(StreamTransport<tokio::net::TcpStream>),
}

impl Transport for Link {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        match self {
            Link::Serial(t) => t.send(frame).await,
            Link::Tcp(t) => t.send(frame).await,
        }
    }
    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Link::Serial(t) => t.recv().await,
            Link::Tcp(t) => t.recv().await,
        }
    }
    fn resync_recovers_poison(&self) -> bool {
        match self {
            Link::Serial(t) => t.resync_recovers_poison(),
            Link::Tcp(t) => t.resync_recovers_poison(),
        }
    }
    async fn resync(&mut self) -> io::Result<()> {
        match self {
            Link::Serial(t) => t.resync().await,
            Link::Tcp(t) => t.resync().await,
        }
    }
    async fn reset_pulse(&mut self, hold_ms: u64) -> io::Result<bool> {
        match self {
            Link::Serial(t) => pulse_serial_reset(t.io_mut(), hold_ms).await.map(|()| true),
            Link::Tcp(_) => Ok(false),
        }
    }
}

/// DTR low, RTS high for `hold_ms`, RTS low, on an already open port.
pub async fn pulse_serial_reset<P: tokio_serial::SerialPort>(
    port: &mut P,
    hold_ms: u64,
) -> io::Result<()> {
    let e = |e: tokio_serial::Error| io::Error::other(e.to_string());
    port.write_data_terminal_ready(false).map_err(e)?;
    port.write_request_to_send(true).map_err(e)?;
    tokio::time::sleep(std::time::Duration::from_millis(hold_ms)).await;
    port.write_request_to_send(false).map_err(e)?;
    Ok(())
}

/// The modulation settings a companion reported at `app_start`, for the
/// depot's packet spacing.
pub fn radio_params(me: &meshkeep_companion::SelfInfo) -> RadioParams {
    RadioParams::from_companion(me.sf, me.bw_hz, me.cr)
}

/// A serial path starts with `/`; anything else with a colon is `host:port`.
/// Returns the companion and the radio settings it reported.
async fn connect(
    radio: &str,
    clock: MonotonicClock,
) -> Result<(Companion<Link, MonotonicClock>, RadioParams), CmdError> {
    let link = if !radio.starts_with('/') && radio.contains(':') {
        Link::Tcp(meshkeep_companion::tcp(radio).await?)
    } else {
        Link::Serial(meshkeep_companion::serial(radio)?)
    };
    let mut comp = Companion::with_clock(link, clock, Some(5000));
    comp.resync(500).await?;
    comp.device_query(3).await?;
    let me = comp.app_start("mkhost").await?;
    Ok((comp, radio_params(&me)))
}

/// The line `mkhost --version` prints and the depot logs first on start.
pub fn version_line() -> String {
    format!(
        "mkhost meshkeep-core {} ({})",
        meshkeep_core::CORE_VERSION,
        meshkeep_core::CORE_COMMIT
    )
}

/// `--port`, or the older `legacy` name with a deprecation line.
pub(crate) fn port_flag(args: &[String], legacy: &str) -> Result<String, CmdError> {
    if flag_values(args, legacy).is_empty() {
        return one_flag(args, "--port");
    }
    eprintln!("mkhost: {legacy} is deprecated, use --port");
    one_flag(args, legacy)
}

/// `mkhost depot --config depot.toml --port <serial path or host:port> --data <dir>`
///
/// Runs until stopped; a lost radio connection is retried every 5 seconds of the host clock.
pub async fn cmd_depot(args: &[String]) -> Result<(), CmdError> {
    let cfg_path = one_flag(args, "--config")?;
    let radio = port_flag(args, "--radio")?;
    let data = PathBuf::from(one_flag(args, "--data")?);
    let prov = provisioning_from_toml(&fs::read_to_string(&cfg_path)?)?;
    println!("{}", version_line());
    let clock = MonotonicClock::new();
    let mut host = None;
    reconnect_loop(
        &clock,
        || connect(&radio, clock),
        async |(comp, radio)| {
            let h = match host.take() {
                Some(mut h) => {
                    DepotHost::set_companion(&mut h, comp);
                    h
                }
                None => DepotHost::open(
                    prov.clone(),
                    &data,
                    Config::host(DEFAULT_BLOCKS),
                    comp,
                    clock,
                    OsRng::new()?,
                    Box::new(|s| println!("{s}")),
                )?,
            };
            let h = host.insert(h);
            // The depot spaces its packets by this radio's airtime.
            h.depot_mut().set_radio(radio);
            println!(
                "radio connected sf={} bw={} cr={} preamble={}",
                radio.sf, radio.bw_hz, radio.cr, radio.preamble
            );
            if let Err(e) = h.run().await {
                println!("radio lost: {e}");
            }
            Ok(true)
        },
    )
    .await
}

/// Wait between radio connection attempts.
const RECONNECT_MS: u64 = 5000;

/// Connect, run the session, and on any loss or failure wait [`RECONNECT_MS`] on the clock and
/// try again. Ends only when `session` returns `Ok(false)` or an error; the real session never
/// returns `Ok(false)`.
async fn reconnect_loop<C, T, Co, Fut, S>(
    clock: &C,
    mut connect: Co,
    mut session: S,
) -> Result<(), CmdError>
where
    C: HostClock,
    Co: FnMut() -> Fut,
    Fut: Future<Output = Result<T, CmdError>>,
    S: AsyncFnMut(T) -> Result<bool, CmdError>,
{
    loop {
        match connect().await {
            Ok(comp) => {
                if !session(comp).await? {
                    return Ok(());
                }
            }
            Err(e) => println!("radio connect failed: {e}"),
        }
        clock.sleep_ms(RECONNECT_MS).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshkeep_companion::FakeClock;
    use std::cell::Cell;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn a_flag_is_not_taken_as_a_value() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(flag_values(&a(&["--area", "2:a1a2"]), "--area"), ["2:a1a2"]);
        assert!(flag_values(&a(&["--area", "--out", "x"]), "--area").is_empty());
        assert!(matches!(
            one_flag(&a(&["--out", "--invite", "x"]), "--out"),
            Err(CmdError::Usage(_))
        ));
    }

    /// Poll once without a runtime: the fake clock needs no reactor.
    fn poll_once<F: Future>(f: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        f.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn a_failed_connect_waits_five_fake_seconds_then_retries() {
        let clock = FakeClock::new();
        let attempts = Cell::new(0u32);
        let connected = Cell::new(false);
        let fut = reconnect_loop(
            &clock,
            || {
                attempts.set(attempts.get() + 1);
                let ok = attempts.get() >= 2;
                async move {
                    if ok {
                        Ok(())
                    } else {
                        Err(CmdError::Usage("no radio".into()))
                    }
                }
            },
            async |()| {
                connected.set(true);
                Ok(false)
            },
        );
        let mut fut = pin!(fut);
        assert!(poll_once(fut.as_mut()).is_pending());
        assert_eq!(attempts.get(), 1);
        clock.advance(RECONNECT_MS - 1);
        assert!(poll_once(fut.as_mut()).is_pending());
        assert_eq!(attempts.get(), 1);
        clock.advance(1);
        assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(()))));
        assert_eq!(attempts.get(), 2);
        assert!(connected.get());
    }
}

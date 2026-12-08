//! `mkhost client`: a member on a stock companion, with the outbox and member sync
//! running on the host (issue meshkeep-spec#58).
//!
//! `Client` drives the core's member facade ([`Member`]), which composes the outbox, one
//! member sync per pinned depot, the path book and the channel view and owns durability
//! ordering. This module owns the clocks (injected through [`Time`] and the companion's
//! clock), the random source, the state directory and the radio: it writes each record the
//! member asks for, answers it, and sends only the packets the member releases.
//!
//! State directory layout:
//! - `invite.txt`: the invite text.
//! - `meta`: `slot=N`, the companion channel slot.
//! - `stream`: format version, sender epoch and next sequence, 7 bytes (6 without the version).
//! - `outbox/<id>`: one outbox message record each.
//! - `sync/<depot>`: member sync's record for each pinned depot.
//! - `log`: one line per message heard (`h`) or sent (`o`), replayed at start into the view.
//! - `checked/<depot>`, `path/<depot>`: last time a depot was current, and the best path.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path as FsPath, PathBuf};

use meshkeep_companion::{Clock, Companion, Event, Transport};
use meshkeep_core::member::{CLASS_MESSAGE, CLASS_STREAM, CLASS_SYNC};
use meshkeep_core::message::{MessageId, SenderStream};
use meshkeep_core::outbox::{OutboxState, Refusal};
use meshkeep_core::sync::{MemberSync, SyncTimers};
use meshkeep_core::view::ViewItem;
use meshkeep_core::{
    ChannelSecret, DepotId, Invite, Member, MemberConfig, MemberEvent, MemberKeys, MemberOutput,
    MemberTerms, Millis, Now, RecordKey, channel, record,
};
use rand_core::RngCore;

use crate::clock::MonotonicClock;

/// Companion protocol version this client speaks.
const APP_VER: u8 = 3;
const APP_NAME: &str = "mkhost";
/// Sends a channel packet carries: the 16-bit data type of Meshkeep's records.
const DATA_TYPE: u16 = channel::DATA_TYPE;

/// Host time: monotonic milliseconds and the wall clock, both injected.
pub trait Time {
    fn mono_ms(&self) -> Millis;
    fn unix(&self) -> u32;
}

/// The real clocks.
pub struct HostTime {
    start: std::time::Instant,
}

impl HostTime {
    pub fn new() -> Self {
        Self {
            start: std::time::Instant::now(),
        }
    }
}

impl Default for HostTime {
    fn default() -> Self {
        Self::new()
    }
}

impl Time for HostTime {
    fn mono_ms(&self) -> Millis {
        self.start.elapsed().as_millis() as Millis
    }

    fn unix(&self) -> u32 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32)
    }
}

/// A random source seeded from the operating system.
pub struct OsRng(u64);

impl OsRng {
    pub fn new() -> Self {
        use std::io::Read as _;
        let mut b = [0u8; 8];
        let ok = fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .is_ok();
        if !ok {
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| d.as_nanos() as u64);
            b = n.to_le_bytes();
        }
        Self(u64::from_le_bytes(b) | 1)
    }
}

impl Default for OsRng {
    fn default() -> Self {
        Self::new()
    }
}

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Companion(meshkeep_companion::Error),
    /// The command cannot run; the text is the one line to print.
    Msg(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "state: {e}"),
            Error::Companion(e) => write!(f, "companion: {e}"),
            Error::Msg(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<meshkeep_companion::Error> for Error {
    fn from(e: meshkeep_companion::Error) -> Self {
        Error::Companion(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn hex(b: &[u8]) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

/// `2026-12-08 09:30Z`.
pub fn fmt_utc(unix: u32) -> String {
    let days = i64::from(unix / 86_400);
    let secs = unix % 86_400;
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60
    )
}

/// The on-disk state.
pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &FsPath {
        &self.root
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.path(name)).ok()
    }

    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        let p = self.path(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = p.with_extension("tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, &p)?;
        if let Some(parent) = p.parent()
            && let Ok(d) = fs::File::open(parent)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn remove(&self, name: &str) {
        let _ = fs::remove_file(self.path(name));
    }

    /// Delete a record and make the deletion durable. A record already gone is fine.
    fn delete(&self, name: &str) -> Result<()> {
        let p = self.path(name);
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        if let Some(parent) = p.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    fn list(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.path(dir))
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| !n.ends_with(".tmp"))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    fn append(&self, name: &str, line: &str) -> Result<()> {
        let p = self.path(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = fs::OpenOptions::new().create(true).append(true).open(p)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(())
    }

    fn wipe(&self) {
        for d in ["outbox", "sync", "checked", "path"] {
            let _ = fs::remove_dir_all(self.path(d));
        }
        for f in ["log", "stream"] {
            self.remove(f);
        }
    }

    fn load_invite(&self) -> Result<Invite> {
        let text = self.read("invite.txt").ok_or_else(|| {
            Error::Msg("no invite: run `client join <MESHKEEP:...>` first".into())
        })?;
        Invite::from_text(&String::from_utf8_lossy(&text))
            .map_err(|_| Error::Msg("stored invite is damaged; join again".into()))
    }
}

fn state_word(s: OutboxState) -> String {
    match s {
        OutboxState::Queued => "queued".into(),
        OutboxState::Sent => "sent".into(),
        OutboxState::Waiting => "waiting".into(),
        OutboxState::Checking => "checking".into(),
        OutboxState::Held => "held".into(),
        OutboxState::Stored(n) => format!("stored {n}"),
        OutboxState::Retired { expired: true } => "expired".into(),
        OutboxState::Retired { expired: false } => "retired".into(),
        OutboxState::Discarded => "discarded".into(),
    }
}

fn who(own: [u8; 4], prefix: [u8; 4]) -> String {
    if prefix == own {
        "me".into()
    } else {
        hex(&prefix)
    }
}

/// One line for a view item.
pub fn item_line(own: [u8; 4], item: &ViewItem) -> String {
    match item {
        ViewItem::Message {
            id, text, state, ..
        } => {
            let mut s = format!(
                "msg {}/{} {}",
                who(own, id.sender_prefix),
                id.sequence,
                clean(text)
            );
            if let Some(st) = state {
                s.push_str(&format!(" [{}]", state_word(*st)));
            }
            s
        }
        ViewItem::Gap {
            stream,
            from,
            to,
            expired,
        } => {
            let range = if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            };
            let word = if *expired { "expired" } else { "missing" };
            format!("gap {}/{range} {word}", who(own, stream.0))
        }
        ViewItem::Conflict { a, b } => format!(
            "conflict {}/{}",
            who(own, a.sender_prefix),
            b.sequence.max(a.sequence)
        ),
        ViewItem::UnknownMissing { stream } => {
            format!("gap {} many missing", who(own, stream.0))
        }
        ViewItem::Unreadable { stream, sequence } => {
            format!("msg {}/{sequence} unreadable", who(own, stream.0))
        }
        ViewItem::EarlierOnDepot => "note earlier messages on the depot".into(),
    }
}

/// What `status` shows for one depot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepotStatus {
    pub depot: DepotId,
    pub checked_at: Option<u32>,
    pub epoch: Option<u16>,
    pub path: Option<Vec<u8>>,
}

fn status_line(s: &DepotStatus) -> String {
    let checked = s.checked_at.map_or("never".to_string(), fmt_utc);
    let epoch = s.epoch.map_or("-".to_string(), |e| format!("{e:04x}"));
    let path = match &s.path {
        None => "-".to_string(),
        Some(p) if p.is_empty() => "direct".to_string(),
        Some(p) => hex(p),
    };
    format!(
        "depot {} checked {checked} epoch {epoch} path {path}",
        hex(&s.depot.0)
    )
}

/// The stored channel as one line per item, with no radio.
pub fn history(dir: &StateDir) -> Result<Vec<String>> {
    let invite = dir.load_invite()?;
    let own = dir
        .read("own")
        .and_then(|b| b.get(..4).map(|s| [s[0], s[1], s[2], s[3]]))
        .unwrap_or([0; 4]);
    let mut m = Member::new(member_config(&invite, own));
    replay_log(dir, &mut m);
    Ok(m.view().items().iter().map(|i| item_line(own, i)).collect())
}

fn member_config(invite: &Invite, own: [u8; 4]) -> MemberConfig {
    MemberConfig::new(MemberKeys::derive(&invite.secret), own, terms_of(invite))
}

fn terms_of(invite: &Invite) -> MemberTerms {
    MemberTerms {
        depots: invite.depots.to_vec(),
        valid_from: invite.valid_from,
        valid_until: invite.valid_until,
        region: region_of(invite),
    }
}

/// The log replayed into a member's view, in the order it was written.
fn replay_log(dir: &StateDir, m: &mut Member) {
    let log = read_log(dir);
    let (mut hi, mut oi) = (0, 0);
    for is_heard in log.order {
        if is_heard {
            let (t, p) = &log.heard[hi];
            hi += 1;
            m.replay_heard(p, *t);
        } else {
            let (id, ts, rcv, text) = &log.own[oi];
            oi += 1;
            m.replay_own(id, *ts, text, *rcv);
        }
    }
}
/// Per-depot status from the state directory alone; no radio needed.
pub fn status(dir: &StateDir) -> Result<Vec<String>> {
    let invite = dir.load_invite()?;
    let mut out = Vec::new();
    for d in invite.depots.iter() {
        let name = hex(&d.0);
        let checked_at = dir
            .read(&format!("checked/{name}"))
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes);
        let epoch = dir
            .read(&format!("sync/{name}"))
            .and_then(|v| {
                MemberSync::restore(
                    MemberKeys::derive(&invite.secret),
                    *d,
                    SyncTimers::default(),
                    &v,
                )
                .ok()
            })
            .and_then(|s| s.epochs().last().map(|e| e.0));
        let path = dir.read(&format!("path/{name}"));
        out.push(status_line(&DepotStatus {
            depot: *d,
            checked_at,
            epoch,
            path,
        }));
    }
    Ok(out)
}

/// Member text made safe to print: control characters and anything outside ASCII are escaped.
pub fn clean(text: &str) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        if c == ' ' || c.is_ascii_graphic() {
            s.push(c);
        } else if c.is_ascii() {
            let _ = write!(s, "\\x{:02x}", c as u8);
        } else {
            let _ = write!(s, "\\u{{{:x}}}", c as u32);
        }
    }
    s
}

/// An error that costs one frame, not the connection.
fn skippable(e: &meshkeep_companion::Error) -> bool {
    matches!(
        e,
        meshkeep_companion::Error::Malformed(_) | meshkeep_companion::Error::FrameTooLong(_)
    )
}

fn refusal_text(r: Refusal) -> &'static str {
    match r {
        Refusal::TooLong => "text too long",
        Refusal::Full => "outbox full",
        Refusal::StreamSpent => "sender stream spent",
    }
}

/// The member: companion, the core's member facade and the state on disk.
pub struct Client<T: Transport, C: Clock, R: RngCore> {
    comp: Companion<T, C>,
    clock: C,
    dir: StateDir,
    time: Box<dyn Time>,
    rng: R,
    invite: Invite,
    own: [u8; 4],
    member: Member,
    /// The first failed write of the current call, as the line to report.
    write_error: Option<String>,
    refused: Option<Refusal>,
    lines: Vec<String>,
    sent_id: Option<MessageId>,
    saved_paths: BTreeMap<[u8; 4], Vec<u8>>,
}

fn open_companion<T: Transport, C: Clock>(
    t: T,
    clock: C,
    timeout_ms: Option<u64>,
) -> Companion<T, C> {
    Companion::with_clock(t, clock, timeout_ms)
}

/// Companion command deadline.
pub const COMMAND_TIMEOUT_MS: u64 = 10_000;

/// Store an invite and load its channel into a companion slot.
pub async fn join<T: Transport, C: Clock>(
    dir: &StateDir,
    transport: T,
    clock: C,
    time: &dyn Time,
    rng: &mut impl RngCore,
    invite_text: &str,
) -> Result<Vec<String>> {
    let invite = Invite::from_text(invite_text)
        .map_err(|_| Error::Msg("invite refused: not a valid invite".into()))?;
    let mut comp = open_companion(transport, clock, Some(COMMAND_TIMEOUT_MS));
    let info = comp.device_query(APP_VER).await?;
    let name: String = if invite.event_name.is_empty() {
        "meshkeep".into()
    } else {
        {
            let mut n = invite.event_name.to_string();
            while n.len() > 31 {
                n.pop();
            }
            n
        }
    };
    let secret = invite.secret.0;
    let mut found = None;
    let mut free = None;
    for slot in 0..info.max_channels {
        match comp.get_channel(slot).await {
            Ok(c) => {
                if c.secret == secret {
                    found = Some(slot);
                    break;
                }
                if free.is_none() && c.secret == [0u8; 16] {
                    free = Some(slot);
                }
            }
            Err(meshkeep_companion::Error::Radio(_)) => break,
            Err(e) => return Err(e.into()),
        }
    }
    let slot = found
        .or(free)
        .ok_or_else(|| Error::Msg("no free channel slot on the companion".into()))?;
    if found.is_none() {
        comp.set_channel(slot, &name, secret).await?;
    }
    // A different channel starts afresh; the same one keeps its state.
    let same = dir
        .load_invite()
        .map(|old| old.secret.0 == invite.secret.0)
        .unwrap_or(false);
    if !same {
        dir.wipe();
    }
    dir.write("invite.txt", invite.to_text().as_bytes())?;
    dir.write("meta", format!("slot={slot}\n").as_bytes())?;
    if dir.read("stream").is_none() {
        let s = SenderStream::new(rng, &[]);
        write_stream(dir, s)?;
    }
    let _ = time;
    Ok(vec![format!(
        "joined {} slot {slot} depots {} valid {} to {}",
        clean(&invite.event_name),
        invite.depots.len(),
        fmt_utc(invite.valid_from),
        fmt_utc(invite.valid_until)
    )])
}

/// The sender stream record: format version 1, epoch, next sequence. A 6-byte file from
/// before the version byte is read as version 1.
fn write_stream(dir: &StateDir, s: SenderStream) -> Result<()> {
    let mut b = Vec::with_capacity(7);
    b.push(1);
    b.extend_from_slice(&s.epoch.to_le_bytes());
    b.extend_from_slice(&s.next_sequence.to_le_bytes());
    dir.write("stream", &b)
}

fn stream_record(dir: &StateDir) -> Option<Vec<u8>> {
    let b = dir.read("stream")?;
    if b.len() == 6 {
        let mut v = vec![1];
        v.extend_from_slice(&b);
        Some(v)
    } else {
        Some(b)
    }
}

#[cfg(test)]
fn read_stream(dir: &StateDir) -> Option<SenderStream> {
    let b = stream_record(dir)?;
    if b.len() != 7 || b[0] != 1 {
        return None;
    }
    Some(SenderStream {
        epoch: u16::from_le_bytes([b[1], b[2]]),
        next_sequence: u32::from_le_bytes([b[3], b[4], b[5], b[6]]),
    })
}

/// Where a record lives in the state directory.
fn record_file(key: &RecordKey) -> Option<String> {
    match key.class {
        CLASS_STREAM => Some("stream".into()),
        CLASS_MESSAGE => Some(format!("outbox/{}", hex(&key.id[..14]))),
        CLASS_SYNC => Some(format!("sync/{}", hex(&key.id[..4]))),
        _ => None,
    }
}

fn key_of(class: u8, name: &str) -> Option<RecordKey> {
    let b = unhex(name)?;
    let want = match class {
        CLASS_MESSAGE => 14,
        CLASS_SYNC => 4,
        _ => return None,
    };
    if b.len() != want {
        return None;
    }
    let mut id = [0u8; 16];
    id[..want].copy_from_slice(&b);
    Some(RecordKey { class, id })
}

/// The log lines, replayed into the view without printing.
struct Replay {
    heard: Vec<(u32, Vec<u8>)>,
    own: Vec<(MessageId, u32, u32, String)>,
    order: Vec<bool>,
}

fn read_log(dir: &StateDir) -> Replay {
    let mut r = Replay {
        heard: Vec::new(),
        own: Vec::new(),
        order: Vec::new(),
    };
    let text = dir
        .read("log")
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        match f.as_slice() {
            ["h", received, payload] => {
                if let (Ok(t), Some(p)) = (received.parse(), unhex(payload)) {
                    r.heard.push((t, p));
                    r.order.push(true);
                }
            }
            ["o", received, id, ts, text] => {
                let (Ok(rcv), Ok(ts), Some(idb), Some(tb)) =
                    (received.parse(), ts.parse(), unhex(id), unhex(text))
                else {
                    continue;
                };
                if idb.len() != 18 {
                    continue;
                }
                let mut prefix = [0u8; 4];
                prefix.copy_from_slice(&idb[..4]);
                let mut digest = [0u8; 8];
                digest.copy_from_slice(&idb[10..18]);
                let id = MessageId {
                    sender_prefix: prefix,
                    sender_epoch: u16::from_le_bytes([idb[4], idb[5]]),
                    sequence: u32::from_le_bytes([idb[6], idb[7], idb[8], idb[9]]),
                    digest,
                };
                r.own
                    .push((id, ts, rcv, String::from_utf8_lossy(&tb).into_owned()));
                r.order.push(false);
            }
            _ => {}
        }
    }
    r
}

fn id_bytes(id: &MessageId) -> Vec<u8> {
    let mut b = Vec::with_capacity(18);
    b.extend_from_slice(&id.sender_prefix);
    b.extend_from_slice(&id.sender_epoch.to_le_bytes());
    b.extend_from_slice(&id.sequence.to_le_bytes());
    b.extend_from_slice(&id.digest);
    b
}

impl<T: Transport, C: Clock, R: RngCore> Client<T, C, R> {
    /// Connect to the companion and bring the member up from the state directory.
    pub async fn start(
        dir: StateDir,
        transport: T,
        clock: C,
        time: Box<dyn Time>,
        rng: R,
    ) -> Result<Self> {
        let invite = dir.load_invite()?;
        let mut comp = open_companion(transport, clock.clone(), Some(COMMAND_TIMEOUT_MS));
        let me = comp.self_info(APP_NAME).await?;
        let mut own = [0u8; 4];
        own.copy_from_slice(&me.public_key[..4]);
        // The firmware refuses to move its clock back; that answer is fine.
        match comp.set_time(time.unix()).await {
            Ok(()) | Err(meshkeep_companion::Error::Radio(_)) => {}
            Err(e) => return Err(e.into()),
        }
        dir.write("own", &own)?;
        let mut member = Member::new(member_config(&invite, own));
        let mut lines = Vec::new();
        let mut records: Vec<(RecordKey, String)> = Vec::new();
        if dir.read("stream").is_some() {
            records.push((RecordKey::stream(), "stream".into()));
        }
        for (class, sub) in [(CLASS_MESSAGE, "outbox"), (CLASS_SYNC, "sync")] {
            for name in dir.list(sub) {
                if let Some(k) = key_of(class, &name) {
                    records.push((k, format!("{sub}/{name}")));
                }
            }
        }
        for (key, file) in records {
            let value = if key.class == CLASS_STREAM {
                stream_record(&dir)
            } else {
                dir.read(&file)
            };
            let Some(v) = value else { continue };
            if let Err(e) = member.restore(&key, &v) {
                lines.push(format!("note record {file} skipped: {e:?}"));
            }
        }
        replay_log(&dir, &mut member);
        let mut c = Client {
            comp,
            clock,
            dir,
            time,
            rng,
            invite,
            own,
            member,
            write_error: None,
            refused: None,
            lines,
            sent_id: None,
            saved_paths: BTreeMap::new(),
        };
        let now = c.now();
        c.member.start(now, &mut c.rng).map_err(|e| match e {
            meshkeep_core::Error::UnknownVersion => {
                Error::Msg("refused: state was written by a newer mkhost; update it".into())
            }
            e => Error::Msg(format!("refused: state unusable ({e:?})")),
        })?;
        c.member.companion_connected(now, &mut c.rng);
        c.flush().await?;
        Ok(c)
    }

    fn now(&self) -> Now {
        let unix = self.time.unix();
        Now::new(self.time.mono_ms(), (unix != 0).then_some(unix))
    }

    /// Lines produced since the last call.
    pub fn take_lines(&mut self) -> Vec<String> {
        std::mem::take(&mut self.lines)
    }

    pub fn own_prefix(&self) -> [u8; 4] {
        self.own
    }

    pub fn outbox_state(&self, id: &MessageId) -> Option<OutboxState> {
        self.member.outbox_state(id)
    }

    /// The id of the message `send` queued last.
    pub fn last_sent(&self) -> Option<MessageId> {
        self.sent_id
    }

    /// The channel as one line per item.
    pub fn history_lines(&self) -> Vec<String> {
        self.member
            .view()
            .items()
            .iter()
            .map(|i| item_line(self.own, i))
            .collect()
    }

    /// Queue a text. Refused with one line outside the invite's validity window, and
    /// reported as a fault if a state write failed (the message waits for it).
    pub async fn send(&mut self, text: &str) -> Result<()> {
        let wall = self.time.unix();
        if wall != 0 && !self.invite.is_valid_at(wall) {
            return Err(Error::Msg(format!(
                "refused: outside invite window ({} to {}, now {})",
                fmt_utc(self.invite.valid_from),
                fmt_utc(self.invite.valid_until),
                fmt_utc(wall)
            )));
        }
        let now = self.now();
        self.refused = None;
        self.write_error = None;
        let r = self.member.send(now, text, &mut self.rng);
        self.flush().await?;
        if let Some(e) = self.write_error.take() {
            return Err(Error::Msg(e));
        }
        match (r, self.refused.take()) {
            (Err(e), _) => Err(Error::Msg(format!("refused: {e:?}"))),
            (Ok(_), Some(reason)) => Err(Error::Msg(format!("refused: {}", refusal_text(reason)))),
            (Ok(_), None) => Ok(()),
        }
    }

    /// Feed one companion event.
    pub async fn on_event(&mut self, ev: Event) -> Result<()> {
        let now = self.now();
        match ev {
            Event::RxLog { raw, .. } => {
                self.member.on_rx(now, &raw, &mut self.rng);
            }
            Event::MessagesWaiting => loop {
                let e = match self.comp.sync_next_message().await {
                    Ok(Some(e)) => e,
                    Ok(None) => break,
                    Err(e) if skippable(&e) => {
                        self.lines.push("note bad frame from companion".into());
                        break;
                    }
                    Err(e) => return Err(e.into()),
                };
                match e {
                    Event::ChannelData {
                        data_type, data, ..
                    } if data_type == DATA_TYPE => {
                        let now = self.now();
                        self.member.on_channel_record(now, &data, &mut self.rng);
                        self.drain();
                    }
                    _ => {}
                }
            },
            Event::ChannelData {
                data_type, data, ..
            } if data_type == DATA_TYPE => {
                self.member.on_channel_record(now, &data, &mut self.rng);
            }
            _ => {}
        }
        self.flush().await
    }

    /// Run every timer that is due.
    pub async fn tick(&mut self) -> Result<()> {
        let now = self.now();
        self.member.tick(now, &mut self.rng);
        self.flush().await
    }

    /// The earliest monotonic time a timer needs a call.
    pub fn next_deadline(&self) -> Option<Millis> {
        self.member.next_deadline()
    }

    fn save_paths(&mut self) {
        for d in self.member.depots() {
            let Some(p) = self.member.best_path(d) else {
                continue;
            };
            let b = p.bytes().to_vec();
            if self.saved_paths.get(&d.0) != Some(&b) {
                let _ = self.dir.write(&format!("path/{}", hex(&d.0)), &b);
                self.saved_paths.insert(d.0, b);
            }
        }
    }

    fn write_failed(&mut self, e: Error) {
        if self.write_error.is_none() {
            self.write_error = Some(format!("fault: state write failed ({e}); held until saved"));
        }
    }

    fn log_line(&mut self, line: &str) {
        if let Err(e) = self.dir.append("log", line) {
            self.write_failed(e);
        }
    }

    /// Take every output of the member: write records, answer them, report events.
    fn drain(&mut self) {
        while let Some(o) = self.member.poll_output() {
            match o {
                MemberOutput::Persist { key, value } => {
                    let r = match record_file(&key) {
                        None => Ok(()),
                        Some(f) if value.is_empty() => self.dir.delete(&f),
                        Some(f) => self.dir.write(&f, &value),
                    };
                    let ok = r.is_ok();
                    if let Err(e) = r {
                        self.write_failed(e);
                    }
                    let now = self.now();
                    self.member.persist_done(now, ok);
                }
                MemberOutput::Event(e) => self.on_member_event(e),
            }
        }
    }

    fn on_member_event(&mut self, e: MemberEvent) {
        match e {
            MemberEvent::Queued {
                message,
                sender_ts,
                text,
            } => {
                let wall = self.time.unix();
                self.sent_id = Some(message);
                self.log_line(&format!(
                    "o {wall} {} {sender_ts} {}",
                    hex(&id_bytes(&message)),
                    hex(text.as_bytes())
                ));
            }
            MemberEvent::State { message, state } => {
                self.lines.push(format!(
                    "state me/{} {}",
                    message.sequence,
                    state_word(state)
                ));
            }
            MemberEvent::Refused { reason } => {
                self.refused = Some(reason);
                self.lines
                    .push(format!("refused: {}", refusal_text(reason)));
            }
            MemberEvent::DepotNotStoring { depot } => {
                self.lines
                    .push(format!("depot {} not storing", hex(&depot.0)));
            }
            MemberEvent::Heard { payload, received } => {
                self.log_line(&format!("h {received} {}", hex(&payload)));
            }
            MemberEvent::Message { id, text, .. } => {
                self.lines.push(format!(
                    "msg {}/{} {}",
                    hex(&id.sender_prefix),
                    id.sequence,
                    clean(&text)
                ));
            }
            MemberEvent::Gap { stream, sequence } => {
                self.lines.push(format!(
                    "gap {}/{} missing",
                    who(self.own, stream.0),
                    sequence
                ));
            }
            MemberEvent::InviteUpdate(u) => self.on_invite_update(&u),
            MemberEvent::CheckedAt { depot, unix } => {
                if let Some(at) = unix {
                    let _ = self
                        .dir
                        .write(&format!("checked/{}", hex(&depot.0)), &at.to_le_bytes());
                }
            }
            MemberEvent::StorageFault => {
                self.lines
                    .push("fault: state writes failing; retrying every 10 minutes".into());
            }
            MemberEvent::StorageRecovered => {
                self.lines.push("note state writes recovered".into());
            }
        }
    }

    fn on_invite_update(&mut self, u: &record::InviteUpdate) {
        let upd = meshkeep_core::InviteUpdate {
            version: u.invite_version,
            valid_until: u.valid_until,
            depots: u.depots.clone(),
        };
        if !self.invite.apply_update(&upd) {
            return;
        }
        if let Err(e) = self
            .dir
            .write("invite.txt", self.invite.to_text().as_bytes())
        {
            self.write_failed(e);
        }
        self.lines.push(format!(
            "invite v{} valid to {}",
            self.invite.version,
            fmt_utc(self.invite.valid_until)
        ));
        let now = self.now();
        let terms = terms_of(&self.invite);
        let _ = self.member.invite_changed(now, terms, &mut self.rng);
    }

    /// Drain the member, then send every packet it releases.
    async fn flush(&mut self) -> Result<()> {
        self.drain();
        self.save_paths();
        if let Some(e) = &self.write_error
            && !self.lines.contains(e)
        {
            self.lines.push(e.clone());
        }
        loop {
            let now = self.now();
            let Some(t) = self.member.poll_transmit(now) else {
                break;
            };
            self.comp.send_raw(&t.raw).await?;
        }
        Ok(())
    }
    /// Process events and timers until `until` (monotonic ms) passes, `stop` says so, or
    /// the radio closes. Lines are handed to `out` as they appear.
    pub async fn run(
        &mut self,
        until: Option<Millis>,
        out: &mut dyn FnMut(&str),
        stop: &dyn Fn(&Self) -> bool,
    ) -> Result<()> {
        loop {
            for l in self.take_lines() {
                out(&l);
            }
            if stop(self) {
                return Ok(());
            }
            let now = self.time.mono_ms();
            if until.is_some_and(|u| now >= u) {
                return Ok(());
            }
            let wake = [until, self.next_deadline()].into_iter().flatten().min();
            let wait = wake.map_or(u64::MAX / 2, |w| w.saturating_sub(now));
            let sleep = self.clock.sleep_ms(wait);
            tokio::select! {
                ev = self.comp.next_event() => match ev {
                    Ok(ev) => self.on_event(ev).await?,
                    Err(e) if skippable(&e) => {
                        self.lines.push("note bad frame from companion".into());
                    }
                    Err(e) => return Err(e.into()),
                },
                () = sleep => {}
            }
            self.tick().await?;
        }
    }

    /// Process everything the radio has ready, then the timers due now. Ends when the
    /// transport reports end of stream; for tests on a scripted radio.
    pub async fn pump(&mut self) -> Result<()> {
        loop {
            match self.comp.next_event().await {
                Ok(ev) => self.on_event(ev).await?,
                Err(meshkeep_companion::Error::Closed) => break,
                Err(e) if skippable(&e) => self.lines.push("note bad frame from companion".into()),
                Err(e) => return Err(e.into()),
            }
        }
        self.tick().await
    }

    pub fn mono_ms(&self) -> Millis {
        self.time.mono_ms()
    }

    /// Give the companion back (tests inspect the scripted radio).
    pub fn into_companion(self) -> Companion<T, C> {
        self.comp
    }

    pub fn secret(&self) -> &ChannelSecret {
        &self.invite.secret
    }
}

fn region_of(invite: &Invite) -> Option<[u8; 16]> {
    if invite.region.is_empty() {
        None
    } else {
        meshkeep_core::region_key(&invite.region).ok()
    }
}

const CLIENT_USAGE: &str = "usage: mkhost client [--state DIR] (--tcp HOST:PORT | --serial PATH) COMMAND\n\
commands: join INVITE | send TEXT [--wait SECS] | watch | status | history\n\
status and history need no radio";

enum Link {
    Tcp(String),
    Serial(String),
}

enum Cmd {
    Join(String),
    Send { text: String, wait_s: u64 },
    Watch,
    Status,
    History,
}

fn parse(args: Vec<String>) -> std::result::Result<(StateDir, Option<Link>, Cmd), String> {
    let mut it = args.into_iter().peekable();
    let mut state = None;
    let mut link = None;
    let mut rest = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--state" => state = it.next(),
            "--tcp" => link = it.next().map(Link::Tcp),
            "--serial" => link = it.next().map(Link::Serial),
            _ => rest.push(a),
        }
    }
    let state = state.map(std::path::PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var_os("HOME").unwrap_or_default();
        std::path::PathBuf::from(home).join(".meshkeep-client")
    });
    let mut r = rest.into_iter();
    let cmd = match r.next().as_deref() {
        Some("join") => Cmd::Join(r.next().ok_or(CLIENT_USAGE)?),
        Some("send") => {
            let mut text = None;
            let mut wait_s = 20;
            while let Some(a) = r.next() {
                if a == "--wait" {
                    wait_s = r
                        .next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--wait needs seconds")?;
                } else {
                    text = Some(a);
                }
            }
            Cmd::Send {
                text: text.ok_or(CLIENT_USAGE)?,
                wait_s,
            }
        }
        Some("watch") => Cmd::Watch,
        Some("status") => Cmd::Status,
        Some("history") => Cmd::History,
        _ => return Err(CLIENT_USAGE.into()),
    };
    Ok((StateDir::new(state), link, cmd))
}

async fn run<T: Transport>(t: T, dir: StateDir, cmd: Cmd) -> Result<()> {
    let say = &mut |l: &str| println!("{l}");
    match cmd {
        Cmd::Join(invite) => {
            let lines = join(
                &dir,
                t,
                MonotonicClock::new(),
                &HostTime::new(),
                &mut OsRng::new(),
                &invite,
            )
            .await?;
            lines.iter().for_each(|l| say(l));
        }
        Cmd::Send { text, wait_s } => {
            let time: Box<dyn Time> = Box::new(HostTime::new());
            let mut c = Client::start(dir, t, MonotonicClock::new(), time, OsRng::new()).await?;
            c.send(&text).await?;
            let until = c.mono_ms() + wait_s * 1000;
            c.run(Some(until), say, &|c| {
                c.last_sent()
                    .and_then(|id| c.outbox_state(&id))
                    .is_some_and(|s| matches!(s, OutboxState::Stored(_)))
            })
            .await?;
        }
        Cmd::Watch => {
            let time: Box<dyn Time> = Box::new(HostTime::new());
            let mut c = Client::start(dir, t, MonotonicClock::new(), time, OsRng::new()).await?;
            for l in c.history_lines() {
                say(&l);
            }
            c.run(None, say, &|_| false).await?;
        }
        Cmd::Status | Cmd::History => unreachable!(),
    }
    Ok(())
}

/// `mkhost client ...`: the member CLI. `args` follow the word `client`.
pub async fn cmd_client(args: &[String]) -> Result<()> {
    let (dir, link, cmd) = parse(args.to_vec()).map_err(Error::Msg)?;
    match (&cmd, link) {
        (Cmd::Status, _) => status(&dir)?.iter().for_each(|l| println!("{l}")),
        (Cmd::History, _) => history(&dir)?.iter().for_each(|l| println!("{l}")),
        (_, None) => return Err(Error::Msg("give --tcp HOST:PORT or --serial PATH".into())),
        (_, Some(Link::Tcp(addr))) => run(meshkeep_companion::tcp(&addr).await?, dir, cmd).await?,
        (_, Some(Link::Serial(path))) => {
            let mut t = meshkeep_companion::serial(&path)?;
            let _ = t.resync().await;
            run(t, dir, cmd).await?
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

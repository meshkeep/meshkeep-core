//! The radio side of the Meshkeep companion sub-protocol: frames, chunking,
//! sessions, and the depot ops behind the provisioning password
//! (meshkeep-spec `docs/companion-protocol.md`, `docs/wire-format.md`
//! section 8, ADR 0033).
//!
//! Sans-IO. The host gives [`Server::rx`] each frame a client sends, with the
//! client's ID and the transport it came over, and sends whatever
//! [`Server::poll`] returns. Frames exclude the serial `<` or `>` and length.
//! The node the depot ops act on is reached through [`Backend`].
//!
//! The server keeps three kinds of keyed record, written through
//! [`Server::poll_output`] and [`Server::persist_done`] like the core's own:
//!
//! | Class | Id | Value |
//! |---|---|---|
//! | 5 [`CLASS_PASSWORD`] | zeros | version 1, salt (16), verifier (32), failures (1) |
//! | 6 [`CLASS_SETTINGS`] | zeros | version 1, ESP-NOW (1), ESP-NOW channel (1) |
//! | 7 [`CLASS_DEPOT_RECORD`] | depot ID, then zeros | version 1, the depot channel record as provisioned |
//!
//! A reply that reports something persisted is returned only once that
//! write is answered `ok`.

pub mod client;
pub mod client_events;
pub mod journal;
pub mod journal_nor;
pub mod pbkdf2;
mod writer;

#[cfg(test)]
mod journal_nor_tests;
#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod tests;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use rand_core::{CryptoRng, RngCore};

use self::journal::{Journal, JournalStore};
use self::journal_nor::{NorJournal, NorRegion, ResetMarker};
use crate::depot::blockstore::Storage;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::api::Command;
use crate::error::Error;
use crate::member::RecordKey;
use crate::time::{Millis, Now};
use crate::types::DepotId;

use writer::Writer;

/// Command code of every Meshkeep frame from the app.
pub const CMD_MESHKEEP: u8 = 0xD0;
/// Response code of every Meshkeep reply.
pub const RESP_CODE_MESHKEEP: u8 = 0x50;
/// Push code of Meshkeep pushes.
pub const PUSH_CODE_MESHKEEP: u8 = 0xD0;
/// Push kind of an `EVENT` push.
pub const PUSH_EVENT: u8 = 0x01;
/// Upstream `CMD_APP_START`: ends the client's session.
pub const CMD_APP_START: u8 = 1;
/// Upstream `CMD_DEVICE_QUERY`: ends the client's session.
pub const CMD_DEVICE_QUERY: u8 = 22;

/// The build's version as `HELLO` reports it: major, minor and patch from
/// [`crate::CORE_VERSION`], read from its digits after a leading `v` (so
/// `v0.3.0-2-g...` is 0.3.0 and `fieldtest-core-v1` is 1.0.0), or from its
/// start when that is a digit; otherwise 0.0.0. A bare git hash reads 0.0.0.
pub const CORE_VERSION_NUMBERS: [u16; 3] = parse_version(crate::CORE_VERSION);

const fn is_git_hash(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() < 7 || b.len() > 40 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_hexdigit() {
            return false;
        }
        i += 1;
    }
    true
}

const fn parse_version(v: &str) -> [u16; 3] {
    let mut out = [0u16; 3];
    // A bare git hash is not a version, even when it starts with digits.
    if is_git_hash(v) {
        return out;
    }
    let b = v.as_bytes();
    // Start after the last `v` that a digit follows, else at 0.
    let mut i = 0;
    let mut start = 0;
    while i + 1 < b.len() {
        if b[i] == b'v' && b[i + 1].is_ascii_digit() {
            start = i + 1;
        }
        i += 1;
    }
    if b.is_empty() || !b[start].is_ascii_digit() {
        return out;
    }
    let (mut i, mut part) = (start, 0);
    while i < b.len() && part < 3 {
        match b[i] {
            b'.' => part += 1,
            c @ b'0'..=b'9' => {
                out[part] = out[part]
                    .saturating_mul(10)
                    .saturating_add((c - b'0') as u16)
            }
            _ => break,
        }
        i += 1;
    }
    out
}

/// Highest sub-protocol version this radio speaks.
pub const PROTOCOL_VERSION: u8 = 1;
/// Smallest frame budget F.
pub const F_MIN: usize = 64;
/// Largest frame budget F.
pub const F_MAX: usize = 173;
/// Most parts in one chunked transfer.
pub const MAX_PARTS: u8 = 32;
/// Largest core command or event, `MK_RECORD_MAX`.
pub const MAX_TRANSFER: u16 = 1024;
/// Most bytes one chunked transfer may carry here: a `CONFIGURE` kind byte
/// and a record of up to `MAX_TRANSFER`.
const TRANSFER_CAP: usize = 1 + MAX_TRANSFER as usize;

/// Failed reads of one event in a row that end a stream's journal.
const STREAM_READ_TRIES: u8 = 4;
/// Wait before each retry of a failed stream read, as for failed appends.
const STREAM_READ_WAIT_MS: [Millis; 3] = [1_000, 10_000, 60_000];

#[derive(Clone, Copy)]
struct ReadFail {
    seq: u32,
    tries: u8,
    due: Millis,
}

pub const OP_HELLO: u8 = 0x01;
pub const OP_STATUS: u8 = 0x02;
pub const OP_SET_CLOCK: u8 = 0x03;
pub const OP_CONFIGURE: u8 = 0x04;
pub const OP_COMMAND: u8 = 0x05;
pub const OP_READ_EVENTS: u8 = 0x06;
pub const OP_DEPOT_INFO: u8 = 0x07;
pub const OP_UNLOCK: u8 = 0x08;
pub const OP_SET_PASSWORD: u8 = 0x09;
pub const OP_DEPOT_CHANNEL: u8 = 0x0A;
pub const OP_DEPOT_RESET: u8 = 0x0B;
pub const OP_DEPOT_ANNOUNCEMENTS: u8 = 0x0C;
pub const OP_DEPOT_SETTINGS: u8 = 0x0D;

/// `CONFIGURE` kinds, as `mk_configure`'s.
pub const CFG_DEPOT_CHANNEL: u8 = 1;
pub const CFG_INVITE: u8 = 2;
pub const CFG_REMOVE_CHANNEL: u8 = 3;
pub const CFG_DEPOT_REMOVE: u8 = 4;

pub const OK: u8 = 0;
pub const CONTINUE: u8 = 1;
pub const GAP: u8 = 2;
pub const BAD_SEQUENCE: u8 = 3;
pub const BAD_FRAME: u8 = 4;
pub const UNKNOWN_OP: u8 = 5;
pub const NO_SESSION: u8 = 6;
pub const LOCKED: u8 = 7;
pub const DENIED: u8 = 8;
pub const NOT_ALLOWED: u8 = 9;

/// Shortest and longest provisioning password, in bytes.
pub const PASSWORD_MIN: usize = 8;
pub const PASSWORD_MAX: usize = 63;
/// PBKDF2-HMAC-SHA256 rounds for the password verifier.
pub const PASSWORD_ITERATIONS: u32 = 4096;
/// Wrong passwords in a row after which `UNLOCK` is held off.
pub const MAX_FAILURES: u8 = 5;
/// How long `UNLOCK` is held off after the last failure, monotonic ms.
pub const HOLD_OFF_MS: Millis = 60_000;
/// An unlock ends after this long with no depot op from its session.
pub const UNLOCK_IDLE_MS: Millis = 10 * 60_000;

/// Most depot channels a depot holds.
pub const MAX_DEPOT_CHANNELS: u8 = 9;
/// `DEPOT_RESET`'s body.
pub const WIPE: &[u8; 4] = b"WIPE";

/// Record class of the provisioning password.
pub const CLASS_PASSWORD: u8 = 5;
/// Record class of the depot settings.
pub const CLASS_SETTINGS: u8 = 6;
/// Record class of a depot channel record as provisioned; id is the depot
/// ID, then zeros.
pub const CLASS_DEPOT_RECORD: u8 = 7;
const RECORD_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const VERIFIER_LEN: usize = 32;
const PASSWORD_RECORD_LEN: usize = 1 + SALT_LEN + VERIFIER_LEN + 1;

/// Capability bit: the radio runs the depot role.
pub const CAP_DEPOT: u64 = 4;

/// The link a frame came over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Transport {
    /// USB or hardware serial.
    Serial = 0,
    /// BLE; upstream pairs with a passkey.
    Ble = 1,
    /// The web endpoint, reached through the radio's own access point.
    OwnAp = 2,
    /// The web endpoint, reached from a station network.
    Station = 3,
}

impl Transport {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Serial,
            1 => Self::Ble,
            2 => Self::OwnAp,
            3 => Self::Station,
            _ => return None,
        })
    }

    /// The password and keys may cross it.
    pub fn trusted(self) -> bool {
        self != Self::Station
    }
}

/// What the server is built for, from the host at init.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// The radio has the depot role.
    pub depot: bool,
    /// The depot has ESP-NOW.
    pub espnow: bool,
    /// The radio has the member role (`max_member_channels` 1 to 4).
    pub member: bool,
}

/// `HELLO` fields the node knows.
#[derive(Clone, Copy, Debug, Default)]
pub struct HelloInfo {
    pub abi_version: u32,
    pub capabilities: u64,
    pub command_version: u8,
    pub event_version: u8,
    /// Bit 0 member. The server adds bit 1 when built as a depot.
    pub roles: u8,
    pub faults: u8,
    pub clock: u8,
    pub journal_id: u32,
    pub first_sequence: u32,
    pub next_sequence: u32,
}

/// The journal's identity and sequence window, for `READ_EVENTS` and the
/// journal fields of `HELLO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalInfo {
    pub id: u32,
    pub first: u32,
    pub next: u32,
}

enum Engine {
    /// Two files on a filesystem, or the host's.
    Files {
        journal: Journal,
        store: Box<dyn JournalStore>,
    },
    /// A ring of erase blocks on raw NOR flash.
    Nor {
        journal: NorJournal,
        dev: Box<dyn Storage>,
    },
}

struct JournalInner {
    engine: Engine,
    /// The ID a restart takes: drawn from the injected generator at open,
    /// then stepped.
    spare_id: u32,
    /// A restart failed part way: the journal holds nothing usable and takes
    /// no append until a restart succeeds.
    dead: bool,
}

/// A shared handle to the event journal: the server reads pushes from it and
/// the node appends events to it.
#[derive(Clone)]
pub struct JournalHandle {
    inner: Rc<RefCell<JournalInner>>,
}

// SAFETY: the core is single-owner: a Node, its Server and the journal
// handle are driven from one task. Send lets hosts keep a Server in a mutex;
// two threads must never use one handle at the same time.
unsafe impl Send for JournalHandle {}

#[allow(clippy::result_unit_err)]
impl JournalHandle {
    /// Opens the journal over `store`. See [`Journal::open`].
    #[inline(never)]
    pub fn open(
        store: Box<dyn JournalStore>,
        size_bytes: u32,
        rng: &mut impl RngCore,
    ) -> Result<Self, ()> {
        let mut store = store;
        let journal = Journal::open(store.as_mut(), size_bytes, rng)?;
        let spare_id = rng.next_u32();
        Ok(Self {
            inner: Rc::new(RefCell::new(JournalInner {
                engine: Engine::Files { journal, store },
                spare_id,
                dead: false,
            })),
        })
    }

    /// Opens the journal on raw NOR flash over `region` of `dev`. See
    /// [`NorJournal::open`]; with a `marker`, see [`NorJournal::open_marked`].
    #[inline(never)]
    pub fn open_nor(
        dev: Box<dyn Storage>,
        region: NorRegion,
        rng: &mut impl RngCore,
        marker: Option<&mut dyn ResetMarker>,
    ) -> Result<Self, ()> {
        let mut dev = dev;
        let journal = match marker {
            Some(m) => NorJournal::open_marked(dev.as_mut(), region, rng, m)?,
            None => NorJournal::open(dev.as_mut(), region, rng)?,
        };
        let spare_id = rng.next_u32();
        Ok(Self {
            inner: Rc::new(RefCell::new(JournalInner {
                engine: Engine::Nor { journal, dev },
                spare_id,
                dead: false,
            })),
        })
    }

    pub fn info(&self) -> JournalInfo {
        let inner = self.inner.borrow();
        let (id, first, next) = match &inner.engine {
            Engine::Files { journal, .. } => (journal.id(), journal.first(), journal.next()),
            Engine::Nor { journal, .. } => (journal.id(), journal.first(), journal.next()),
        };
        JournalInfo { id, first, next }
    }

    pub fn append(&self, event: &[u8]) -> Result<u32, ()> {
        if self.needs_restart() {
            self.restart()?;
        }
        let mut inner = self.inner.borrow_mut();
        match &mut inner.engine {
            Engine::Files { journal, store } => journal.append(store.as_mut(), event),
            Engine::Nor { journal, dev } => journal.append(dev.as_mut(), event),
        }
    }

    pub fn read(&self, sequence: u32, out: &mut [u8]) -> Result<Option<usize>, ()> {
        let mut inner = self.inner.borrow_mut();
        match &mut inner.engine {
            Engine::Files { journal, store } => journal.read(store.as_mut(), sequence, out),
            Engine::Nor { journal, dev } => journal.read(dev.as_mut(), sequence, out),
        }
    }

    /// True after a restart failed part way and until one succeeds. The
    /// journal takes no append meanwhile.
    pub fn needs_restart(&self) -> bool {
        self.inner.borrow().dead
    }

    /// Starts a new journal: a new ID and sequences from 0, every held event
    /// dropped. The server does this when events cannot be read. On failure
    /// the journal is refused appends until a later restart succeeds.
    pub fn restart(&self) -> Result<(), ()> {
        let mut inner = self.inner.borrow_mut();
        let mut id = inner.spare_id;
        let cur = match &inner.engine {
            Engine::Files { journal, .. } => journal.id(),
            Engine::Nor { journal, .. } => journal.id(),
        };
        while id == 0 || id == cur {
            id = id.wrapping_mul(0x9e37_79b9).wrapping_add(1);
        }
        let r = match &mut inner.engine {
            Engine::Files { journal, store } => journal.restart(store.as_mut(), id),
            Engine::Nor { journal, dev } => journal.restart(dev.as_mut(), id),
        };
        inner.dead = r.is_err();
        if r.is_ok() {
            inner.spare_id = id.wrapping_mul(0x9e37_79b9).wrapping_add(1);
        }
        r
    }
}

/// `STATUS` fields: the matching `mk_status` fields, in wire order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatusInfo {
    pub store_state: u8,
    pub store_epoch: u16,
    pub held_packets: u32,
    pub oldest_held_s: u32,
    pub outbox_messages: u32,
    pub rx_taken: u32,
    pub rx_ignored: u32,
    pub heap_budget: u32,
    pub heap_used: u32,
    pub heap_peak: u32,
    pub last_error: i32,
    pub faults: u8,
}

/// `DEPOT_INFO` fields the node knows.
#[derive(Clone, Copy, Debug, Default)]
pub struct DepotInfo {
    pub channels: u8,
    pub store_state: u8,
    pub store_bytes: u32,
    pub store_used: u32,
    pub running_s: u32,
    pub faults: u8,
}

/// One depot channel as `DEPOT_CHANNEL` reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelRead {
    pub hash: u8,
    pub depot_id: [u8; 4],
    pub epoch: u16,
    pub held: u32,
    pub oldest_s: u32,
    pub path_count: u8,
    pub digest: [u8; 4],
}

/// The node the depot ops act on.
pub trait Backend {
    fn hello(&self) -> HelloInfo;
    fn status(&self) -> StatusInfo;
    fn depot_info(&self) -> DepotInfo;
    /// `mk_configure` for kinds 1 and 4; an error is a negative ABI code.
    fn configure(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32>;
    /// `mk_configure` for kinds 2 and 3; an error is a negative ABI code.
    fn configure_member(&mut self, _now: Now, _kind: u8, _bytes: &[u8]) -> Result<(), i32> {
        Err(-5)
    }
    /// `mk_command`; an error is a negative ABI code.
    fn command(&mut self, _now: Now, _cmd: &[u8]) -> Result<(), i32> {
        Err(-5)
    }
    /// `SET_CLOCK` accepted a new Meshkeep wall clock at `now`: re-check
    /// state that waits on a time condition without waiting for its timer.
    fn clock_changed(&mut self, _now: Now) {}
    /// The depot channel at `index` in slot order.
    fn depot_channel(&self, index: u8) -> Option<ChannelRead>;
    /// The last announcements of the depot channel at `index` in slot order:
    /// appends k (1) and k entries of 7 bytes, or nothing past the last.
    fn depot_announcements(&self, index: u8, out: &mut Vec<u8>);
}

/// One frame for the host to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub transport: Transport,
    pub client: u8,
    pub frame: Vec<u8>,
    /// `DEPOT_RESET`: delete every depot-channel, password and settings
    /// record, erase the store, make that durable, send the frame, reboot.
    pub wipe: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub espnow: u8,
    pub channel: u8,
}

const DEFAULT_SETTINGS: Settings = Settings {
    espnow: 1,
    channel: 1,
};

enum Password {
    None,
    Set {
        salt: [u8; SALT_LEN],
        verifier: [u8; VERIFIER_LEN],
    },
    /// The record is from a newer version or damaged: no password can be
    /// checked and none set until `DEPOT_RESET`.
    Unreadable,
}

struct Transfer {
    op: u8,
    tag: u8,
    parts: u8,
    next: u8,
    /// Wiped on drop: UNLOCK and SET_PASSWORD carry the plaintext.
    data: Zeroizing<Vec<u8>>,
}

struct Session {
    client: Peer,
    f: usize,
    unlocked: bool,
    last_depot_op: Millis,
    transfer: Option<Transfer>,
    /// Next journal sequence to push, once `READ_EVENTS` has started a stream.
    stream: Option<u32>,
    /// The journal was restarted under this session's stream: it gets no
    /// events until it sends `READ_EVENTS` and hears `GAP`.
    stale: bool,
}

struct Push {
    peer: Peer,
    sequence: u32,
    parts: u8,
    next_part: u8,
    chunk: usize,
    data: Vec<u8>,
    reply: Reply,
}

struct Queued {
    reply: Reply,
    /// Held until every change up to this generation is durable.
    wait: Option<u32>,
    /// Held until every record the member call queued is durable.
    member_wait: bool,
}

/// The sub-protocol server. One per radio.
pub struct Server {
    cfg: Config,
    sessions: Vec<Session>,
    password: Password,
    failures: u8,
    last_failure: Option<Millis>,
    settings: Settings,
    settings_unreadable: bool,
    /// Depot channel records restored or written, by depot ID.
    records: Vec<(DepotId, Vec<u8>)>,
    /// Depot IDs whose record is from a newer version.
    records_unreadable: Vec<DepotId>,
    writer: Writer,
    out: VecDeque<Queued>,
    /// A `DEPOT_RESET` was answered: nothing more until the reboot.
    wiping: bool,
    pbkdf2_runs: u32,
    /// Meshkeep wall clock offset over `mono` milliseconds, once `SET_CLOCK`.
    clock_offset_ms: Option<i64>,
    /// The latest Unix time set by `SET_CLOCK`, until `clock_take`.
    clock_pending: Option<u32>,
    /// The last `Now` seen had a non-zero `unix_s`.
    saw_unix: bool,
    /// The backend's member records are all durable, as last reported by
    /// the host before polling replies.
    member_settled: bool,
    /// The event journal, once the host attached one.
    journal: Option<JournalHandle>,
    /// The sequence a stream read keeps failing on, how many times in a row,
    /// and when the next try is due.
    read_fails: Option<ReadFail>,
    /// The last time the server was given.
    now: Millis,
    /// The event currently being pushed, one part per poll.
    push: Option<Push>,
}

/// A session's key: the transport and the host's client ID on it.
type Peer = (Transport, u8);

/// What [`Server::rx`] made of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rx {
    /// A Meshkeep frame: one reply follows from [`Server::poll`].
    Meshkeep,
    /// Not Meshkeep: the host handles it as a stock frame.
    Stock,
}

fn key(class: u8, id4: [u8; 4]) -> RecordKey {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&id4);
    RecordKey { class, id }
}

fn verifier(password: &[u8], salt: &[u8; SALT_LEN]) -> [u8; VERIFIER_LEN] {
    let mut v = [0u8; VERIFIER_LEN];
    pbkdf2::pbkdf2_hmac_sha256(password, salt, PASSWORD_ITERATIONS, &mut v);
    v
}

/// A core error code (negative) as a status.
fn core_status(code: i32) -> u8 {
    0x80 | (code.unsigned_abs().min(0x7f) as u8)
}

fn is_chunked(op: u8) -> bool {
    matches!(op, OP_CONFIGURE | OP_COMMAND | OP_UNLOCK | OP_SET_PASSWORD)
}

fn push_frame(sequence: u32, part: u8, parts: u8, chunk: usize, data: &[u8]) -> Vec<u8> {
    let start = usize::from(part).saturating_mul(chunk);
    let end = start.saturating_add(chunk).min(data.len());
    let body = if start < end { &data[start..end] } else { &[] };
    let mut frame = Vec::with_capacity(8 + body.len());
    frame.push(PUSH_CODE_MESHKEEP);
    frame.push(PUSH_EVENT);
    frame.extend_from_slice(&sequence.to_le_bytes());
    frame.push(part);
    frame.push(parts);
    frame.extend_from_slice(body);
    frame
}

fn seq_in_window(seq: u32, first: u32, next: u32) -> bool {
    seq.wrapping_sub(first) <= next.wrapping_sub(first)
}

impl Server {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            sessions: Vec::new(),
            password: Password::None,
            failures: 0,
            last_failure: None,
            settings: DEFAULT_SETTINGS,
            settings_unreadable: false,
            records: Vec::new(),
            records_unreadable: Vec::new(),
            writer: Writer::default(),
            out: VecDeque::new(),
            wiping: false,
            pbkdf2_runs: 0,
            clock_offset_ms: None,
            clock_pending: None,
            saw_unix: false,
            member_settled: true,
            journal: None,
            read_fails: None,
            now: 0,
            push: None,
        }
    }

    /// Attaches the event journal the host opened: `HELLO` reports it,
    /// `READ_EVENTS` serves it and [`Self::poll`] pushes its events.
    pub fn set_journal(&mut self, journal: JournalHandle) {
        self.journal = Some(journal);
    }

    /// The journal's identity and sequence window, if attached.
    pub fn journal_info(&self) -> Option<JournalInfo> {
        self.journal.as_ref().map(|j| j.info())
    }

    /// Tells the server whether every record queued by a member op is
    /// durable, so a reply waiting on them can go out.
    pub fn set_member_settled(&mut self, settled: bool) {
        self.member_settled = settled;
    }

    /// The Meshkeep wall clock at `now`, once `SET_CLOCK` has set it.
    pub fn unix(&self, now: Now) -> Option<u32> {
        let offset = self.clock_offset_ms?;
        let mono = i64::try_from(now.mono).unwrap_or(i64::MAX);
        let ms = offset.saturating_add(mono);
        if ms <= 0 {
            return Some(0);
        }
        Some((ms / 1000).min(i64::from(u32::MAX)) as u32)
    }

    /// Takes the latest time set by `SET_CLOCK`, once.
    pub fn clock_take(&mut self) -> Option<u32> {
        self.clock_pending.take()
    }

    /// How many times a password has been through PBKDF2 since `new`.
    pub fn pbkdf2_runs(&self) -> u32 {
        self.pbkdf2_runs
    }

    /// Takes one stored record before [`Self::start`]. `Ok(false)` if the
    /// class is not the server's. A newer record is `UnknownVersion`: keep
    /// it; the server never writes over it. A damaged password record locks
    /// the depot until `DEPOT_RESET`, rather than leave it open to a claim.
    pub fn restore(&mut self, key: &RecordKey, value: &[u8]) -> Result<bool, Error> {
        match key.class {
            CLASS_PASSWORD => {
                let r = Self::read_password(value);
                match r {
                    Ok((salt, verifier, failures)) => {
                        self.password = Password::Set { salt, verifier };
                        self.failures = failures;
                    }
                    Err(_) => self.password = Password::Unreadable,
                }
                r.map(|_| true)
            }
            CLASS_SETTINGS => match value {
                [v, ..] if *v > RECORD_VERSION => {
                    self.settings_unreadable = true;
                    Err(Error::UnknownVersion)
                }
                [RECORD_VERSION, e @ 0..=1, c @ 1..=13, ..] => {
                    self.settings = Settings {
                        espnow: *e,
                        channel: *c,
                    };
                    Ok(true)
                }
                _ => Err(Error::Invalid("settings record")),
            },
            CLASS_DEPOT_RECORD => {
                let d = DepotId([key.id[0], key.id[1], key.id[2], key.id[3]]);
                self.records.retain(|(r, _)| *r != d);
                self.records_unreadable.retain(|r| *r != d);
                match value.split_first() {
                    Some((v, _)) if *v > RECORD_VERSION => {
                        self.records_unreadable.push(d);
                        Err(Error::UnknownVersion)
                    }
                    Some((&RECORD_VERSION, rec)) if !rec.is_empty() => {
                        self.records.push((d, rec.to_vec()));
                        Ok(true)
                    }
                    _ => Err(Error::Invalid("depot channel record")),
                }
            }
            _ => Ok(false),
        }
    }

    fn read_password(v: &[u8]) -> Result<([u8; SALT_LEN], [u8; VERIFIER_LEN], u8), Error> {
        let (&ver, _) = v.split_first().ok_or(Error::Truncated)?;
        if ver > RECORD_VERSION {
            return Err(Error::UnknownVersion);
        }
        if ver != RECORD_VERSION || v.len() < PASSWORD_RECORD_LEN {
            return Err(Error::Invalid("password record"));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&v[1..1 + SALT_LEN]);
        let mut ver_ = [0u8; VERIFIER_LEN];
        ver_.copy_from_slice(&v[1 + SALT_LEN..1 + SALT_LEN + VERIFIER_LEN]);
        Ok((salt, ver_, v[1 + SALT_LEN + VERIFIER_LEN]))
    }

    /// Depot channel records restored, for the host to configure before it
    /// starts the node.
    pub fn depot_records(&self) -> impl Iterator<Item = &[u8]> {
        self.records.iter().map(|(_, r)| r.as_slice())
    }

    /// Arms the hold-off: a depot that starts with 5 or more failures in a
    /// row takes no guess for 60 s.
    pub fn start(&mut self, now: Now) {
        self.saw_unix = now.unix.is_some();
        if self.failures >= MAX_FAILURES {
            self.last_failure = Some(now.mono);
        }
    }

    /// Depot settings in effect: ESP-NOW (0 off, 1 on) and its channel; both
    /// 0 on a depot without ESP-NOW.
    pub fn settings(&self) -> Settings {
        if self.cfg.espnow {
            self.settings
        } else {
            Settings {
                espnow: 0,
                channel: 0,
            }
        }
    }

    /// Bit 0: a write of the server's records has failed four times in a
    /// row.
    pub fn faults(&self) -> u8 {
        let restarting = self.journal.as_ref().is_some_and(|j| j.needs_restart());
        u8::from(self.writer.fault())
            | (u8::from(restarting || self.sessions.iter().any(|s| s.stale)) << 1)
    }

    /// The client's connection ended, its DTR dropped, it sent a stock
    /// handshake command, or a CLI line came on its port.
    pub fn session_end(&mut self, transport: Transport, client: u8) {
        self.end((transport, client));
    }

    fn end(&mut self, peer: Peer) {
        self.sessions.retain(|s| s.client != peer);
        if self.push.as_ref().is_some_and(|p| p.peer == peer) {
            self.push = None;
        }
    }

    /// The next frame to send: any ready reply first, then `EVENT` pushes
    /// for a streaming session, one frame per call. The parts of one event
    /// are consecutive. A reply to one client keeps its order; a reply
    /// waiting for a write holds back only its own client's. A reply for a
    /// client that has gone may still come: drop the frame but act on `wipe`.
    pub fn poll(&mut self) -> Option<Reply> {
        if self.push.is_some() {
            return self.take_push_part();
        }
        if let Some(i) = self.next_reply() {
            return self.out.remove(i).map(|q| q.reply);
        }
        if self.start_push() {
            return self.take_push_part();
        }
        None
    }

    /// The frame [`Self::poll`] would return, left queued.
    pub fn peek(&mut self) -> Option<&Reply> {
        if self.push.is_none() && self.next_reply().is_none() {
            self.start_push();
        }
        if let Some(p) = self.push.as_ref() {
            return Some(&p.reply);
        }
        let i = self.next_reply()?;
        Some(&self.out[i].reply)
    }

    fn take_push_part(&mut self) -> Option<Reply> {
        let p = self.push.as_mut()?;
        let peer = p.peer;
        let reply = Reply {
            transport: peer.0,
            client: peer.1,
            frame: core::mem::take(&mut p.reply.frame),
            wipe: false,
        };
        p.next_part += 1;
        let done = p.next_part >= p.parts;
        if done {
            self.push = None;
        } else if let Some(p) = self.push.as_mut() {
            p.reply.frame = push_frame(p.sequence, p.next_part, p.parts, p.chunk, &p.data);
        }
        Some(reply)
    }

    /// Starts pushing the next journaled event for a streaming session, if
    /// any has one. Reads the event from the journal by sequence into one
    /// event buffer; the journal itself is not copied.
    fn start_push(&mut self) -> bool {
        let Some(journal) = self.journal.clone() else {
            return false;
        };
        let info = journal.info();
        let held = info.next.wrapping_sub(info.first);
        let mut pick = None;
        for i in 0..self.sessions.len() {
            let s = &mut self.sessions[i];
            let Some(mut seq) = s.stream else {
                continue;
            };
            // A stream that fell behind the ring skips the dropped events.
            if seq.wrapping_sub(info.first) > held {
                seq = info.first;
                s.stream = Some(seq);
            }
            if seq == info.next {
                continue;
            }
            pick = Some((i, seq, s.f, s.client));
            break;
        }
        let Some((idx, seq, f, peer)) = pick else {
            return false;
        };
        if self
            .read_fails
            .is_some_and(|r| r.seq == seq && self.now < r.due)
        {
            return false;
        }
        let mut data = alloc::vec![0u8; MAX_TRANSFER as usize];
        match journal.read(seq, &mut data) {
            Ok(Some(len)) => {
                self.read_fails = None;
                data.truncate(len);
                if let Some(s) = self.sessions.get_mut(idx) {
                    s.stream = Some(seq.wrapping_add(1));
                }
                let chunk = f.saturating_sub(8).max(1);
                let parts = if data.is_empty() {
                    1
                } else {
                    data.len().div_ceil(chunk).min(255) as u8
                };
                let frame = push_frame(seq, 0, parts, chunk, &data);
                self.push = Some(Push {
                    peer,
                    sequence: seq,
                    parts,
                    next_part: 0,
                    chunk,
                    data,
                    reply: Reply {
                        transport: peer.0,
                        client: peer.1,
                        frame,
                        wipe: false,
                    },
                });
                true
            }
            Ok(None) | Err(()) => {
                // Leave the stream cursor where it is and retry on a later
                // poll, so a transient read failure does not stop the stream.
                // A read that keeps failing ends the journal instead.
                self.stream_read_failed(&journal, seq);
                false
            }
        }
    }

    /// A read of `seq` for a stream failed. It is tried again after 1 s,
    /// 10 s and 60 s; the fourth failure restarts the journal with a new ID.
    /// Every stream stops, whether or not the restart worked, and each app
    /// whose stream stopped hears `GAP` at its next `READ_EVENTS`. The
    /// journal fault bit shows until then, and while a restart is failing
    /// (the journal takes no append meanwhile).
    fn stream_read_failed(&mut self, journal: &JournalHandle, seq: u32) {
        let tries = match self.read_fails {
            Some(r) if r.seq == seq => r.tries.saturating_add(1),
            _ => 1,
        };
        if tries < STREAM_READ_TRIES {
            let wait = STREAM_READ_WAIT_MS[usize::from(tries) - 1];
            self.read_fails = Some(ReadFail {
                seq,
                tries,
                due: self.now.saturating_add(wait),
            });
            return;
        }
        self.read_fails = None;
        let _ = journal.restart();
        self.push = None;
        for s in self.sessions.iter_mut() {
            if s.stream.take().is_some() {
                s.stale = true;
            }
        }
    }

    fn next_reply(&self) -> Option<usize> {
        let mut blocked: Vec<Peer> = Vec::new();
        for (i, q) in self.out.iter().enumerate() {
            let peer = (q.reply.transport, q.reply.client);
            if blocked.contains(&peer) {
                continue;
            }
            if q.wait.is_none_or(|g| self.writer.settled(g))
                && (!q.member_wait || self.member_settled)
            {
                return Some(i);
            }
            blocked.push(peer);
        }
        None
    }

    /// A record write is ready for [`Self::poll_output`].
    pub fn output_ready(&self) -> bool {
        self.writer.ready()
    }

    /// A record write is waiting for [`Self::persist_done`].
    pub fn in_flight(&self) -> bool {
        self.writer.in_flight()
    }

    /// The next record to write; an empty value deletes it. Answer with
    /// [`Self::persist_done`].
    pub fn poll_output(&mut self) -> Option<(RecordKey, &[u8])> {
        self.writer.poll()
    }

    /// The record [`Self::poll_output`] would return, not yet offered.
    pub fn peek_output(&self) -> Option<(RecordKey, &[u8])> {
        self.writer.peek()
    }

    /// `ok` only once the record is durable. A failed write is offered again
    /// after 1 s, 10 s, 60 s, then every 10 minutes.
    pub fn persist_done(&mut self, now: Now, ok: bool) {
        self.saw_unix = now.unix.is_some();
        self.writer.done(now.mono, ok);
    }

    pub fn tick(&mut self, now: Now) {
        self.now = now.mono;
        self.saw_unix = now.unix.is_some();
        self.writer.tick(now.mono);
    }

    pub fn next_deadline(&self) -> Option<Millis> {
        self.writer.next_deadline()
    }

    fn reply(&mut self, client: Peer, op: u8, tag: u8, status: u8, body: &[u8], wait: Option<u32>) {
        self.push_reply(client, op, tag, status, body, wait, false);
    }

    fn reply_member(&mut self, client: Peer, op: u8, tag: u8, status: u8, body: &[u8]) {
        self.push_reply(client, op, tag, status, body, None, true);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_reply(
        &mut self,
        client: Peer,
        op: u8,
        tag: u8,
        status: u8,
        body: &[u8],
        wait: Option<u32>,
        member_wait: bool,
    ) {
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&[RESP_CODE_MESHKEEP, op, tag, status]);
        frame.extend_from_slice(body);
        self.out.push_back(Queued {
            reply: Reply {
                transport: client.0,
                client: client.1,
                frame,
                wipe: false,
            },
            wait,
            member_wait,
        });
    }

    fn session(&mut self, client: Peer) -> Option<&mut Session> {
        self.sessions.iter_mut().find(|s| s.client == client)
    }

    /// One frame over `transport` from `client`. Every Meshkeep frame gets
    /// exactly one reply from [`Self::poll`].
    pub fn rx<B: Backend>(
        &mut self,
        now: Now,
        transport: Transport,
        client: u8,
        frame: &[u8],
        backend: &mut B,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Rx {
        self.saw_unix = now.unix.is_some();
        self.now = now.mono;
        let client: Peer = (transport, client);
        let Some((&code, rest)) = frame.split_first() else {
            return Rx::Stock;
        };
        if code != CMD_MESHKEEP {
            // Any other frame discards a partial transfer; the handshake
            // commands end the session.
            if let Some(s) = self.session(client) {
                s.transfer = None;
            }
            if code == CMD_APP_START || code == CMD_DEVICE_QUERY {
                self.end(client);
            }
            return Rx::Stock;
        }
        let op = rest.first().copied().unwrap_or(0);
        let tag = rest.get(1).copied().unwrap_or(0);
        if self.wiping {
            self.reply(client, op, tag, LOCKED, &[], None);
            return Rx::Meshkeep;
        }
        if frame.len() < 3 {
            if let Some(s) = self.session(client) {
                s.transfer = None;
            }
            self.reply(client, op, tag, BAD_FRAME, &[], None);
            return Rx::Meshkeep;
        }
        if op == OP_HELLO {
            self.hello(client, tag, frame, backend);
            return Rx::Meshkeep;
        }
        let Some(s) = self.session(client) else {
            self.reply(client, op, tag, NO_SESSION, &[], None);
            return Rx::Meshkeep;
        };
        // A frame of another op discards a partial transfer: a chunked one
        // is a change of op, any other is handled as usual. A frame of the
        // same op is checked against the transfer in `chunk`.
        let had = s.transfer.as_ref().map(|t| t.op);
        let continuing = had == Some(op);
        if had.is_some() && !continuing {
            s.transfer = None;
            if is_chunked(op) {
                self.reply(client, op, tag, BAD_SEQUENCE, &[], None);
                return Rx::Meshkeep;
            }
        }
        let f = s.f;
        let status = match op {
            OP_STATUS => {
                if frame.len() != 3 {
                    Some(BAD_FRAME)
                } else {
                    let st = backend.status();
                    let mut b = Vec::with_capacity(40);
                    b.push(st.store_state);
                    b.extend_from_slice(&st.store_epoch.to_le_bytes());
                    b.extend_from_slice(&st.held_packets.to_le_bytes());
                    b.extend_from_slice(&st.oldest_held_s.to_le_bytes());
                    b.extend_from_slice(&st.outbox_messages.to_le_bytes());
                    b.extend_from_slice(&st.rx_taken.to_le_bytes());
                    b.extend_from_slice(&st.rx_ignored.to_le_bytes());
                    b.extend_from_slice(&st.heap_budget.to_le_bytes());
                    b.extend_from_slice(&st.heap_used.to_le_bytes());
                    b.extend_from_slice(&st.heap_peak.to_le_bytes());
                    b.extend_from_slice(&st.last_error.to_le_bytes());
                    b.push(st.faults | self.faults());
                    self.reply(client, OP_STATUS, tag, OK, &b, None);
                    None
                }
            }
            OP_SET_CLOCK => {
                if frame.len() != 7 {
                    Some(BAD_FRAME)
                } else {
                    let unix = u32::from_le_bytes([frame[3], frame[4], frame[5], frame[6]]);
                    if unix == 0 {
                        Some(BAD_FRAME)
                    } else {
                        let mono = i64::try_from(now.mono).unwrap_or(i64::MAX);
                        self.clock_offset_ms = Some((i64::from(unix) * 1000).saturating_sub(mono));
                        self.clock_pending = Some(unix);
                        backend.clock_changed(Now::new(now.mono, Some(unix)));
                        self.reply(client, OP_SET_CLOCK, tag, OK, &[], None);
                        None
                    }
                }
            }
            OP_DEPOT_INFO
            | OP_UNLOCK
            | OP_SET_PASSWORD
            | OP_DEPOT_CHANNEL
            | OP_DEPOT_RESET
            | OP_DEPOT_ANNOUNCEMENTS
            | OP_DEPOT_SETTINGS
                if !self.cfg.depot =>
            {
                Some(UNKNOWN_OP)
            }
            OP_DEPOT_INFO => {
                self.touch(client, now);
                if frame.len() > f {
                    Some(BAD_FRAME)
                } else {
                    self.depot_info(client, tag, transport, backend);
                    None
                }
            }
            OP_UNLOCK | OP_SET_PASSWORD => {
                self.touch(client, now);
                self.password_op(now, client, op, tag, transport, frame, f, continuing, rng)
            }
            OP_CONFIGURE => {
                self.configure(now, client, tag, transport, frame, f, continuing, backend)
            }
            OP_COMMAND => self.command(now, client, tag, frame, f, backend),
            OP_READ_EVENTS => self.read_events(client, tag, frame),
            OP_DEPOT_CHANNEL | OP_DEPOT_ANNOUNCEMENTS => {
                self.touch(client, now);
                if !self.unlocked(client, transport) {
                    Some(LOCKED)
                } else if frame.len() < 4 || frame.len() > f {
                    Some(BAD_FRAME)
                } else {
                    self.channel_read(client, op, tag, frame[3], backend);
                    None
                }
            }
            OP_DEPOT_SETTINGS => {
                self.touch(client, now);
                self.depot_settings(client, tag, transport, frame, f)
            }
            OP_DEPOT_RESET => {
                self.touch(client, now);
                if transport != Transport::Serial {
                    Some(NOT_ALLOWED)
                } else if &frame[3..] != WIPE {
                    Some(BAD_FRAME)
                } else {
                    self.wipe(client, tag);
                    None
                }
            }
            _ => Some(UNKNOWN_OP),
        };
        if let Some(st) = status {
            self.reply(client, op, tag, st, &[], None);
        }
        Rx::Meshkeep
    }

    fn hello<B: Backend>(&mut self, client: Peer, tag: u8, frame: &[u8], backend: &B) {
        // Any HELLO drops the unlock and a partial transfer.
        if let Some(s) = self.session(client) {
            s.unlocked = false;
            s.transfer = None;
        }
        let body = &frame[3..];
        let ok = frame.len() <= F_MAX
            && body.len() >= 5
            && body[0..2] == *b"MK"
            && body[2] >= 1
            && (F_MIN..=F_MAX).contains(&usize::from(body[4]));
        if !ok {
            self.reply(client, OP_HELLO, tag, BAD_FRAME, &[], None);
            return;
        }
        let f = usize::from(body[4]);
        match self.session(client) {
            Some(s) => s.f = f,
            None => self.sessions.push(Session {
                client,
                f,
                unlocked: false,
                last_depot_op: 0,
                transfer: None,
                stream: None,
                stale: false,
            }),
        }
        let h = backend.hello();
        let mut caps = h.capabilities;
        let mut roles = h.roles & 1;
        if self.cfg.depot {
            caps |= CAP_DEPOT;
            roles |= 2;
        }
        let mut b = Vec::with_capacity(40);
        b.extend_from_slice(b"MK");
        b.push(PROTOCOL_VERSION);
        b.extend_from_slice(&h.abi_version.to_le_bytes());
        for v in CORE_VERSION_NUMBERS {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&caps.to_le_bytes());
        b.push(h.command_version);
        b.push(h.event_version);
        b.extend_from_slice(&MAX_TRANSFER.to_le_bytes());
        b.push(roles);
        b.push(h.faults | self.faults());
        let clock = if self.clock_offset_ms.is_some() {
            2
        } else if self.saw_unix {
            1
        } else {
            0
        };
        b.push(clock);
        let (journal_id, first, next) = match &self.journal {
            Some(j) => {
                let i = j.info();
                (i.id, i.first, i.next)
            }
            None => (h.journal_id, h.first_sequence, h.next_sequence),
        };
        b.extend_from_slice(&journal_id.to_le_bytes());
        b.extend_from_slice(&first.to_le_bytes());
        b.extend_from_slice(&next.to_le_bytes());
        self.reply(client, OP_HELLO, tag, OK, &b, None);
    }

    fn read_events(&mut self, client: Peer, tag: u8, frame: &[u8]) -> Option<u8> {
        if let Some(j) = &self.journal
            && j.needs_restart()
        {
            let _ = j.restart();
        }
        let Some(info) = self.journal_info() else {
            return Some(UNKNOWN_OP);
        };
        if frame.len() != 11 {
            return Some(BAD_FRAME);
        }
        let id = u32::from_le_bytes([frame[3], frame[4], frame[5], frame[6]]);
        let cursor = u32::from_le_bytes([frame[7], frame[8], frame[9], frame[10]]);
        let ok = id == info.id && seq_in_window(cursor, info.first, info.next);
        let status = if ok { OK } else { GAP };
        let from = if ok { cursor } else { info.first };
        if self.push.as_ref().is_some_and(|p| p.peer == client) {
            self.push = None;
        }
        if let Some(s) = self.session(client) {
            s.stream = Some(from);
            s.stale = false;
        }
        let mut b = Vec::with_capacity(8);
        b.extend_from_slice(&info.first.to_le_bytes());
        b.extend_from_slice(&info.next.to_le_bytes());
        self.reply(client, OP_READ_EVENTS, tag, status, &b, None);
        None
    }

    /// A depot op from `client`: ends an unlock idle for 10 minutes, then
    /// restarts the idle time.
    fn touch(&mut self, client: Peer, now: Now) {
        if let Some(s) = self.session(client) {
            if s.unlocked && now.mono.saturating_sub(s.last_depot_op) >= UNLOCK_IDLE_MS {
                s.unlocked = false;
            }
            s.last_depot_op = now.mono;
        }
    }

    fn unlocked(&self, client: Peer, transport: Transport) -> bool {
        transport.trusted()
            && self
                .sessions
                .iter()
                .any(|s| s.client == client && s.unlocked)
    }

    fn password_set(&self) -> bool {
        !matches!(self.password, Password::None)
    }

    fn depot_info<B: Backend>(&mut self, client: Peer, tag: u8, transport: Transport, backend: &B) {
        let i = backend.depot_info();
        let st = self.settings();
        let mut b = Vec::with_capacity(21);
        b.push(u8::from(self.password_set()));
        b.push(u8::from(self.unlocked(client, transport)));
        b.push(transport as u8);
        b.push(i.channels);
        b.push(MAX_DEPOT_CHANNELS);
        b.push(i.store_state);
        b.extend_from_slice(&i.store_bytes.to_le_bytes());
        b.extend_from_slice(&i.store_used.to_le_bytes());
        b.extend_from_slice(&i.running_s.to_le_bytes());
        b.push(i.faults | self.faults());
        b.push(st.espnow);
        b.push(st.channel);
        self.reply(client, OP_DEPOT_INFO, tag, OK, &b, None);
    }

    /// One part of a chunked op, after its checks at part 0. `Ok(Some)` with
    /// the whole data at the last part; `Ok(None)` once `CONTINUE` is queued;
    /// `Err` with the status to answer.
    fn chunk(
        &mut self,
        client: Peer,
        frame: &[u8],
        f: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, u8> {
        let (op, tag) = (frame[1], frame[2]);
        let s = self
            .sessions
            .iter_mut()
            .find(|s| s.client == client)
            .ok_or(NO_SESSION)?;
        if frame.len() > f || frame.len() < 6 || frame[4] == 0 || frame[4] > MAX_PARTS {
            s.transfer = None;
            return Err(BAD_FRAME);
        }
        let (part, parts, data) = (frame[3], frame[4], &frame[5..]);
        match &mut s.transfer {
            None if part != 0 => return Err(BAD_SEQUENCE),
            None => {
                s.transfer = Some(Transfer {
                    op,
                    tag,
                    parts,
                    next: 0,
                    data: Zeroizing::new(Vec::with_capacity(TRANSFER_CAP)),
                });
            }
            Some(t) if t.op != op || t.tag != tag || t.parts != parts || t.next != part => {
                s.transfer = None;
                return Err(BAD_SEQUENCE);
            }
            Some(_) => {}
        }
        let Some(t) = s.transfer.as_mut() else {
            return Err(BAD_SEQUENCE);
        };
        if t.data.len() + data.len() > TRANSFER_CAP {
            s.transfer = None;
            return Err(BAD_FRAME);
        }
        t.data.extend_from_slice(data);
        t.next += 1;
        if t.next < t.parts {
            self.reply(client, op, tag, CONTINUE, &[part], None);
            return Ok(None);
        }
        Ok(s.transfer.take().map(|t| t.data))
    }

    #[allow(clippy::too_many_arguments)]
    fn password_op(
        &mut self,
        now: Now,
        client: Peer,
        op: u8,
        tag: u8,
        transport: Transport,
        frame: &[u8],
        f: usize,
        continuing: bool,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Option<u8> {
        if !continuing {
            // Checked at part 0, in the status order.
            if !transport.trusted() {
                return Some(NOT_ALLOWED);
            }
            if op == OP_SET_PASSWORD && self.password_set() && !self.unlocked(client, transport) {
                return Some(LOCKED);
            }
        }
        let data = match self.chunk(client, frame, f) {
            Err(st) => return Some(st),
            Ok(None) => return None,
            Ok(Some(d)) => d,
        };
        if op == OP_UNLOCK {
            self.unlock(now, client, tag, &data);
            None
        } else {
            self.set_password(client, tag, transport, &data, rng)
        }
    }

    fn held_off(&self, now: Now) -> bool {
        self.failures >= MAX_FAILURES
            && self
                .last_failure
                .is_some_and(|t| now.mono < t.saturating_add(HOLD_OFF_MS))
    }

    fn unlock(&mut self, now: Now, client: Peer, tag: u8, password: &[u8]) {
        let Password::Set { salt, verifier: v } = &self.password else {
            // No password, or one that cannot be read: nothing to guess.
            self.reply(client, OP_UNLOCK, tag, DENIED, &[], None);
            return;
        };
        let (salt, v) = (*salt, *v);
        if self.held_off(now) {
            self.reply(client, OP_UNLOCK, tag, DENIED, &[], None);
            return;
        }
        // Every checked guess counts before any answer goes out, right or
        // wrong, so cutting the power before the answer buys no guess.
        self.failures = self.failures.saturating_add(1);
        self.last_failure = Some(now.mono);
        let counted = self.write_password(true);
        let in_range = (PASSWORD_MIN..=PASSWORD_MAX).contains(&password.len());
        let right = in_range && {
            let got = verifier(password, &salt);
            self.pbkdf2_runs += 1;
            bool::from(got.ct_eq(&v))
        };
        if right {
            if let Some(s) = self.session(client) {
                s.unlocked = true;
                s.last_depot_op = now.mono;
            }
            self.failures = 0;
            self.last_failure = None;
            self.write_password(false);
            self.reply(client, OP_UNLOCK, tag, OK, &[], Some(counted));
        } else {
            self.reply(client, OP_UNLOCK, tag, DENIED, &[], Some(counted));
        }
    }

    fn set_password(
        &mut self,
        client: Peer,
        tag: u8,
        transport: Transport,
        password: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Option<u8> {
        // The session may have been locked while the parts came.
        if self.password_set() && !self.unlocked(client, transport) {
            return Some(LOCKED);
        }
        if !(PASSWORD_MIN..=PASSWORD_MAX).contains(&password.len())
            || core::str::from_utf8(password).is_err()
        {
            return Some(BAD_FRAME);
        }
        let mut salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut salt);
        self.pbkdf2_runs += 1;
        self.password = Password::Set {
            salt,
            verifier: verifier(password, &salt),
        };
        self.failures = 0;
        self.last_failure = None;
        // A new password ends every other unlock.
        for s in &mut self.sessions {
            s.unlocked = s.client == client;
        }
        let wait = self.write_password(false);
        self.reply(client, OP_SET_PASSWORD, tag, OK, &[], Some(wait));
        None
    }

    /// Queues the password record; `pinned` to have this very value
    /// written, not merged into a later change.
    fn write_password(&mut self, pinned: bool) -> u32 {
        let Password::Set { salt, verifier } = &self.password else {
            return 0;
        };
        let mut v = Vec::with_capacity(PASSWORD_RECORD_LEN);
        v.push(RECORD_VERSION);
        v.extend_from_slice(salt);
        v.extend_from_slice(verifier);
        v.push(self.failures);
        let k = key(CLASS_PASSWORD, [0; 4]);
        if pinned {
            self.writer.write_pinned(k, v)
        } else {
            self.writer.write(k, v)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn configure<B: Backend>(
        &mut self,
        now: Now,
        client: Peer,
        tag: u8,
        transport: Transport,
        frame: &[u8],
        f: usize,
        continuing: bool,
        backend: &mut B,
    ) -> Option<u8> {
        if !continuing && frame.get(3).is_some_and(|&p| p != 0) {
            // A later part with no transfer: the kind is unknown. Depot ops
            // need an unlocked session; member ops do not, so they fall
            // through to the sequence check.
            if !self.cfg.member {
                self.touch(client, now);
                if !self.unlocked(client, transport) {
                    return Some(LOCKED);
                }
            }
        } else if !continuing {
            // The kind is the first data byte of part 0.
            let Some(&kind) = frame.get(5) else {
                return Some(BAD_FRAME);
            };
            match kind {
                CFG_INVITE | CFG_REMOVE_CHANNEL if self.cfg.member => {}
                CFG_INVITE | CFG_REMOVE_CHANNEL => return Some(UNKNOWN_OP),
                CFG_DEPOT_CHANNEL | CFG_DEPOT_REMOVE if self.cfg.depot => {
                    self.touch(client, now);
                    if kind == CFG_DEPOT_CHANNEL && !transport.trusted() {
                        return Some(NOT_ALLOWED);
                    }
                    if !self.unlocked(client, transport) {
                        return Some(LOCKED);
                    }
                }
                _ => return Some(BAD_FRAME),
            }
        } else {
            self.touch(client, now);
        }
        let data = match self.chunk(client, frame, f) {
            Err(st) => return Some(st),
            Ok(None) => return None,
            Ok(Some(d)) => d,
        };
        let (kind, bytes) = (data[0], &data[1..]);
        if matches!(kind, CFG_INVITE | CFG_REMOVE_CHANNEL) {
            if !self.cfg.member {
                return Some(UNKNOWN_OP);
            }
            return match backend.configure_member(now, kind, bytes) {
                Err(c) => Some(core_status(c)),
                Ok(()) => {
                    self.reply_member(client, OP_CONFIGURE, tag, OK, &[]);
                    None
                }
            };
        }
        if !self.cfg.depot {
            return Some(BAD_FRAME);
        }
        if !self.unlocked(client, transport) {
            return Some(LOCKED);
        }
        let d = DepotId(match (kind, bytes) {
            (CFG_DEPOT_CHANNEL, [_, a, b, c, d, ..]) | (CFG_DEPOT_REMOVE, [a, b, c, d]) => {
                [*a, *b, *c, *d]
            }
            // Malformed: the node refuses it.
            _ => [0; 4],
        });
        if self.records_unreadable.contains(&d) {
            return Some(core_status(-6));
        }
        if let Err(c) = backend.configure(now, kind, bytes) {
            return Some(core_status(c));
        }
        let k = key(CLASS_DEPOT_RECORD, d.0);
        let held = self.records.iter().position(|(r, _)| *r == d);
        let wait = if kind == CFG_DEPOT_CHANNEL {
            match held {
                Some(i) if self.records[i].1 == bytes => self.writer.pending(&k),
                _ => {
                    match held {
                        Some(i) => self.records[i].1 = bytes.to_vec(),
                        None => self.records.push((d, bytes.to_vec())),
                    }
                    let mut v = Vec::with_capacity(1 + bytes.len());
                    v.push(RECORD_VERSION);
                    v.extend_from_slice(bytes);
                    Some(self.writer.write(k, v))
                }
            }
        } else {
            match held {
                Some(i) => {
                    self.records.remove(i);
                    Some(self.writer.write(k, Vec::new()))
                }
                None => self.writer.pending(&k),
            }
        };
        self.reply(client, OP_CONFIGURE, tag, OK, &[], wait);
        None
    }

    fn command<B: Backend>(
        &mut self,
        now: Now,
        client: Peer,
        tag: u8,
        frame: &[u8],
        f: usize,
        backend: &mut B,
    ) -> Option<u8> {
        if !self.cfg.member {
            return Some(UNKNOWN_OP);
        }
        let data = match self.chunk(client, frame, f) {
            Err(st) => return Some(st),
            Ok(None) => return None,
            Ok(Some(d)) => d,
        };
        // A transmitted command is the firmware's own report, never the
        // app's.
        if let Ok(Command::Transmitted { .. }) = Command::decode(&data) {
            return Some(core_status(-5));
        }
        if let Err(c) = backend.command(now, &data) {
            return Some(core_status(c));
        }
        self.reply_member(client, OP_COMMAND, tag, OK, &[]);
        None
    }

    fn channel_read<B: Backend>(&mut self, client: Peer, op: u8, tag: u8, index: u8, backend: &B) {
        let mut b = Vec::new();
        b.push(backend.depot_info().channels);
        if op == OP_DEPOT_CHANNEL {
            if let Some(c) = backend.depot_channel(index) {
                b.push(c.hash);
                b.extend_from_slice(&c.depot_id);
                b.extend_from_slice(&c.epoch.to_le_bytes());
                b.extend_from_slice(&c.held.to_le_bytes());
                b.extend_from_slice(&c.oldest_s.to_le_bytes());
                b.push(c.path_count);
                b.extend_from_slice(&c.digest);
            }
        } else {
            backend.depot_announcements(index, &mut b);
        }
        self.reply(client, op, tag, OK, &b, None);
    }

    fn depot_settings(
        &mut self,
        client: Peer,
        tag: u8,
        transport: Transport,
        frame: &[u8],
        f: usize,
    ) -> Option<u8> {
        if !self.unlocked(client, transport) {
            return Some(LOCKED);
        }
        let body = &frame[3..];
        if frame.len() > f || body.is_empty() || body.len() > 2 || !self.cfg.espnow {
            return Some(BAD_FRAME);
        }
        let mut new = self.settings;
        new.espnow = body[0];
        if let Some(&c) = body.get(1) {
            new.channel = c;
        }
        if new.espnow > 1 || !(1..=13).contains(&new.channel) {
            return Some(BAD_FRAME);
        }
        if self.settings_unreadable {
            return Some(core_status(-6));
        }
        let k = key(CLASS_SETTINGS, [0; 4]);
        let wait = if new == self.settings {
            self.writer.pending(&k)
        } else {
            self.settings = new;
            Some(
                self.writer
                    .write(k, alloc::vec![RECORD_VERSION, new.espnow, new.channel]),
            )
        };
        self.reply(client, OP_DEPOT_SETTINGS, tag, OK, &[], wait);
        None
    }

    fn wipe(&mut self, client: Peer, tag: u8) {
        // Replies still waiting for a write report something the wipe
        // undoes: they answer LOCKED instead, as every frame does from now.
        for q in &mut self.out {
            if q.wait.is_some_and(|g| !self.writer.settled(g)) {
                q.reply.frame.truncate(3);
                q.reply.frame.push(LOCKED);
                q.wait = None;
            }
        }
        // The host deletes every record; nothing queued may outlive that.
        self.writer.clear();
        self.password = Password::None;
        self.failures = 0;
        self.last_failure = None;
        self.settings = DEFAULT_SETTINGS;
        self.settings_unreadable = false;
        self.records.clear();
        self.records_unreadable.clear();
        for s in &mut self.sessions {
            s.unlocked = false;
            s.transfer = None;
            s.stream = None;
        }
        self.push = None;
        self.wiping = true;
        self.out.push_back(Queued {
            reply: Reply {
                transport: client.0,
                client: client.1,
                frame: alloc::vec![RESP_CODE_MESHKEEP, OP_DEPOT_RESET, tag, OK],
                wipe: true,
            },
            wait: None,
            member_wait: false,
        });
    }
}

//! Outbox: the sender's state machine, per message (meshkeep-spec
//! `docs/state-machines.md` section 1, with "Retries" and "Validity and
//! revocation" from `docs/wire-format.md`).
//!
//! One `Outbox` serves one channel. It is sans-IO: every call takes the
//! monotonic time, the wall clock (Unix seconds, 0 when unknown) and the
//! random source, and [`Outbox::next_deadline`] says when to call again. The
//! [`PathBook`] is shared with member sync, so it is passed in on every call.
//!
//! A message is flooded once, counting only a flood confirmed transmitted:
//! one restored without that confirmation floods again with the same bytes,
//! at most once, marked in its record before it goes.
//! Every later send goes along a path to a pinned depot, or zero-hop. Custody is tracked per piece as (depot, epoch,
//! attempt) records; the message is Stored only when every piece is held by
//! at least one pinned depot or marked evicted, and its copy is dropped only
//! once every recorded depot has answered a release check, in the recorded
//! epoch, that it no longer holds the piece.
//!
//! A message waiting with no path to ask along seeks a depot: one message
//! at a time is resent zero-hop with a new attempt value, at gaps doubling
//! from `SEEK0` to `ZERO_HOP_GAP`, until a depot in earshot announces it or
//! the message is Held (state machines, "Seeking a depot").
//!
//! Persistence follows the core interface: a [`OutboxOutput::Persist`] is
//! emitted when a message is created, before its first send, before each
//! new attempt value is sent (checks name only values persisted as sent),
//! when a resend to a depot is confirmed
//! (at most twice per depot), once when every piece is first confirmed
//! transmitted (heard repeated, listed by a depot or reported by the radio),
//! when it is Stored or its custody changes while
//! Stored, when it leaves Stored, and (with an empty value) when it is
//! retired or discarded. [`OutboxOutput::PersistStream`] carries the sender
//! stream before any transmit that uses its next sequence. No `Millis` value
//! is persisted.
//!
//! After a restart the host calls [`Outbox::new`] with the stream last
//! persisted and the invite it holds, [`Outbox::restore`] for each message
//! record, then [`Outbox::start`] with the epochs member sync has confirmed
//! (member sync persists them; the outbox does not). A record `restore`
//! refuses (newer version, damaged) is kept by the host and reported to the
//! user; the message is not in the outbox. The app sets the radio's clock
//! from the phone; with no wall clock the validity window is advisory.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rand_core::RngCore;

use crate::error::Error;
use crate::identity::{content_hash, transport_code};
use crate::keys::MemberKeys;
use crate::link::request::{MAX_CHECK_HASHES, MAX_REPLY_PATH};
use crate::link::{self, Announce, LinkKind, Op, Request, Status, StatusCode};
use crate::message::{MessageId, SenderStream, attempt};
use crate::paths::PathBook;
use crate::raw::{MAX_APP_TX, PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, Route};
use crate::record::{self, Content, RecordHeader};
use crate::sync::DepotTime;
use crate::time::{Millis, jitter, jitter_only};
use crate::types::{DepotId, PacketHash, Path, StoreEpoch};

/// Most messages the outbox holds at once (`OUTBOX_MAX`). Open parameter
/// (core interface, fixed capacities per build); a member may set a smaller
/// capacity with [`Outbox::set_capacity`].
pub const MAX_MESSAGES: usize = 32;
/// Most pinned depots: an invite names at most 8.
pub const MAX_PINNED: usize = 8;
/// A long message is at most 4 source symbols and one repair symbol.
const MAX_PIECES: usize = 5;
/// Attempt values per piece: 0 to 15.
const ATTEMPTS: u8 = 16;
/// A seeking resend takes a new attempt value only while fewer than this
/// many are used, so half are always left for resends along a path.
const SEEK_ATTEMPTS: u8 = ATTEMPTS / 2;
/// Confirmed epochs remembered per depot, newest last.
const MAX_EPOCHS: usize = 8;
/// Resends awaiting confirmation, per message.
const MAX_PENDING: usize = 16;
/// Longest text that fits one record (kind 1).
const MAX_SINGLE_TEXT: usize = 101;
#[cfg(feature = "raptorq")]
const MAX_TEXT: usize = crate::fec::coded::MAX_LONG_TEXT;
#[cfg(not(feature = "raptorq"))]
const MAX_TEXT: usize = MAX_SINGLE_TEXT;
/// Floods and zero-hop sends carry 2-byte path hashes (ADR 0009).
const HASH_SIZE: u8 = 2;
/// Version 3 adds flags bit 3 (flooded again after a restart). A record
/// without that bit is still written as version 2, so older code reads it.
const RECORD_VERSION: u8 = 3;
/// Oldest held age is in 10-minute units.
const AGE_UNIT_S: u64 = 600;
/// Inner record version and kinds (wire format section 3).
const INNER_VERSION: u8 = 1;
const KIND_TEXT: u8 = 1;
#[cfg(feature = "raptorq")]
const KIND_CODED: u8 = 2;

/// Timer values (state machines, "Shared timers"). A struct so a simulator
/// can vary them; [`Default`] gives the spec values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OutboxTimers {
    /// First check after sending.
    pub check0: Millis,
    /// Backoff ceiling, and the least gap between release checks of a depot.
    pub check_max: Millis,
    /// From a resend along a path to the next check, doubling per resend.
    pub deposit_wait: Millis,
    /// Longest wait for a depot before `Held`.
    pub no_depot_wait: Millis,
    /// Least gap between zero-hop resends of one message on a connect, and
    /// the ceiling of the gap between seeking resends.
    pub zero_hop_gap: Millis,
    /// `SEEK0`: gap after the first seeking resend, doubling per resend.
    pub seek0: Millis,
    /// From a check to giving up on its answer.
    pub req_wait: Millis,
    /// Longest a copy is kept.
    pub keep_max: Millis,
}

impl Default for OutboxTimers {
    fn default() -> Self {
        Self {
            check0: 180_000,
            check_max: 3_600_000,
            deposit_wait: 60_000,
            no_depot_wait: 1_800_000,
            zero_hop_gap: 600_000,
            seek0: 60_000,
            req_wait: 30_000,
            keep_max: 30 * 24 * 3_600_000,
        }
    }
}

/// A message's state as the user sees it. `Sent`, `Waiting` and `Checking`
/// are shown only once every piece was heard repeated, listed by a depot or
/// reported transmitted by Meshkeep firmware; until then the message shows
/// `Queued`, whatever the internal timers have moved it on to. No timer alone
/// ever claims a message went out (meshkeep-spec #138).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutboxState {
    Queued,
    Sent,
    Waiting,
    Checking,
    Held,
    /// The fewest pinned depots holding any piece not marked evicted.
    Stored(u8),
    /// Copy dropped. `expired` when every recorded depot evicted it first.
    Retired {
        expired: bool,
    },
    /// The user discarded it before it was Stored.
    Discarded,
}

/// What the outbox is told.
#[derive(Clone, Copy, Debug)]
pub enum OutboxInput<'a> {
    /// The user sends a text.
    Send { text: &'a str },
    /// Any raw packet the radio decoded: own echoes, first-hop pass-ons,
    /// announcements and statuses are used, the rest ignored.
    RawHeard { raw: &'a RawPacket },
    /// Meshkeep firmware reports that a `Transmit` went on air.
    Transmitted { handle: u32 },
    /// The companion connected or rebooted.
    CompanionConnected,
    /// The user taps "Try again" on a held message.
    UserRetry { message: MessageId },
    /// A new invite version.
    InviteChanged { terms: InviteTerms<'a> },
    /// The user discards a message that is not Stored. Never automatic.
    Discard { message: MessageId },
    /// Member sync confirmed an epoch for a depot.
    EpochConfirmed { depot: DepotId, epoch: StoreEpoch },
    /// A reply to member sync restored a path to a pinned depot that had
    /// none: as good as one learned from an announcement.
    PathLearned,
    /// A timer may be due.
    Tick,
}

/// What the outbox takes from the invite (wire format section 9).
#[derive(Clone, Copy, Debug)]
pub struct InviteTerms<'a> {
    /// Pinned depots; at most 8 are kept.
    pub depots: &'a [DepotId],
    /// Validity window, Unix seconds, both ends included.
    pub valid_from: u32,
    pub valid_until: u32,
    /// Region key for scoped floods; `None` floods unscoped.
    pub region: Option<[u8; 16]>,
}

impl InviteTerms<'_> {
    /// No window and no region.
    pub fn open(depots: &[DepotId]) -> InviteTerms<'_> {
        InviteTerms {
            depots,
            valid_from: 0,
            valid_until: u32::MAX,
            region: None,
        }
    }
}

/// Why a `Send` was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Longer than a message can carry.
    TooLong,
    /// The outbox is at its capacity ([`MAX_MESSAGES`] unless the member
    /// set a smaller one) with no Stored copy to give way.
    Full,
    /// The sender stream has no sequence numbers left; make a new stream.
    StreamSpent,
}

/// What the outbox asks of its host, in order.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum OutboxOutput {
    /// Put this raw packet on air. Meshkeep firmware answers with
    /// `Transmitted { handle }` once it is sent. Boxed so the enum stays
    /// small: a handle's outputs Vec then needs far less room at peak.
    Transmit {
        handle: u32,
        raw: Box<heapless::Vec<u8, 256>>,
    },
    /// A message changed state.
    State {
        message: MessageId,
        state: OutboxState,
    },
    /// Show "Depot D is not storing".
    DepotNotStoring { depot: DepotId },
    /// Withdraw "Depot D is not storing": it showed that it stores (an
    /// announcement or a held piece in its confirmed epoch), or it confirmed
    /// a new epoch.
    DepotStoring { depot: DepotId },
    /// Store this message record durably before the transmits after it; an
    /// empty value deletes the record.
    Persist { message: MessageId, value: Vec<u8> },
    /// A `Send` was refused.
    Refused { reason: Refusal },
    /// Store the sender stream durably before the transmits after it, so
    /// no sequence number is used twice.
    PersistStream { stream: SenderStream },
    /// A code 1 status answering one of this outbox's check tags confirmed
    /// a new epoch of a depot. Pass it to that depot's member sync as
    /// `SyncInput::EpochConfirmed`, which persists confirmed epochs.
    EpochConfirmed {
        depot: DepotId,
        epoch: StoreEpoch,
        depot_time: u32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Queued,
    Sent,
    Waiting,
    Checking,
    Held,
    Stored,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Custody {
    depot: DepotId,
    epoch: StoreEpoch,
    attempt: u8,
    evicted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Resend {
    handle: u32,
    hash: PacketHash,
    depot: DepotId,
    piece: u8,
    hops: u8,
}

#[derive(Clone, Debug)]
struct Piece {
    /// The record with attempt 0.
    record: heapless::Vec<u8, 125>,
    /// Content hash of each attempt value already sent: `hashes[a]` for
    /// attempt a.
    hashes: heapless::Vec<PacketHash, 16>,
    custody: heapless::Vec<Custody, MAX_PINNED>,
    /// Marked evicted by a recorded depot: never resent or re-supplied.
    evicted: bool,
    /// The flood was heard repeated, listed by a depot or reported
    /// transmitted.
    echoed: bool,
    flood_handle: Option<u32>,
    /// Attempt values still to reuse when re-supplying, newest first: the
    /// next is `reuse - 1`.
    reuse: u8,
    /// Resends confirmed sent, per depot. Persisted.
    confirmed: heapless::Vec<(DepotId, u8), MAX_PINNED>,
}

impl Piece {
    fn new(record: heapless::Vec<u8, 125>) -> Self {
        Self {
            record,
            hashes: heapless::Vec::new(),
            custody: heapless::Vec::new(),
            evicted: false,
            echoed: false,
            flood_handle: None,
            reuse: 0,
            confirmed: heapless::Vec::new(),
        }
    }

    fn sent(&self) -> u8 {
        self.hashes.len() as u8
    }

    fn held(&self) -> bool {
        self.custody.iter().any(|c| !c.evicted)
    }

    fn holders(&self) -> u8 {
        self.custody.iter().filter(|c| !c.evicted).count() as u8
    }

    fn unheld(&self) -> bool {
        !self.evicted && !self.held()
    }

    fn has_custody_at(&self, depot: DepotId) -> bool {
        self.custody.iter().any(|c| c.depot == depot)
    }

    fn confirmed_to(&self, depot: DepotId) -> u8 {
        self.confirmed
            .iter()
            .find(|(d, _)| *d == depot)
            .map_or(0, |(_, n)| *n)
    }

    /// Counts a confirmed resend. True when the count that the two-resend
    /// rule reads changed, so the record needs writing.
    fn add_confirmed(&mut self, depot: DepotId) -> bool {
        if let Some(e) = self.confirmed.iter_mut().find(|(d, _)| *d == depot) {
            if e.1 >= 2 {
                return false;
            }
            e.1 += 1;
            true
        } else {
            self.confirmed.push((depot, 1)).is_ok()
        }
    }
}

#[derive(Clone, Debug)]
struct Message {
    id: MessageId,
    /// The record timestamp: the wall clock when sent, 0 if unknown.
    timestamp: u32,
    text: String,
    pieces: Vec<Piece>,
    phase: Phase,
    flooded: bool,
    shown: Option<OutboxState>,
    /// Queued and Sent: `CHECK0`; Checking: the next check.
    timer: Option<Millis>,
    no_depot_at: Option<Millis>,
    backoff: Millis,
    /// Earliest next check the backoff allows, kept across Waiting.
    next_allowed: Option<Millis>,
    /// Resend rounds to `target`, for `DEPOSIT_WAIT` doubling.
    rounds: u8,
    target: Option<DepotId>,
    last_zero_hop: Option<Millis>,
    keep_at: Millis,
    armed_at: Millis,
    armed: bool,
    pending: heapless::Vec<Resend, MAX_PENDING>,
    retired: bool,
    /// Restored flooded but never confirmed transmitted: flood attempt 0
    /// once more, as if new.
    reflood: bool,
    /// That second flood has been handed out. Persisted, so a message floods
    /// at most twice however often it restarts.
    reflooded: bool,
}

impl Message {
    fn all_held(&self) -> bool {
        self.pieces.iter().all(|p| p.evicted || p.held())
    }

    fn retire_ready(&self) -> bool {
        self.pieces.iter().all(|p| p.evicted && !p.held())
    }

    fn stored_n(&self) -> u8 {
        let live = self
            .pieces
            .iter()
            .filter(|p| !p.evicted)
            .map(Piece::holders);
        match live.min() {
            Some(n) => n,
            None => self.pieces.iter().map(Piece::holders).min().unwrap_or(0),
        }
    }

    /// Every piece heard repeated, listed by a depot or reported
    /// transmitted. Persisted once true.
    fn transmitted(&self) -> bool {
        self.flooded && self.pieces.iter().all(|p| p.echoed)
    }

    fn state(&self) -> OutboxState {
        let shown_sent = self.transmitted();
        match self.phase {
            Phase::Queued => OutboxState::Queued,
            Phase::Sent | Phase::Waiting | Phase::Checking if !shown_sent => OutboxState::Queued,
            Phase::Sent => OutboxState::Sent,
            Phase::Waiting => OutboxState::Waiting,
            Phase::Checking => OutboxState::Checking,
            Phase::Held => OutboxState::Held,
            Phase::Stored => OutboxState::Stored(self.stored_n()),
        }
    }

    /// Age in seconds: the larger of wall-clock age and time since armed
    /// this boot, both lower bounds when the clocks are right.
    fn age_s(&self, now: Millis, wall: u32) -> u64 {
        let mono = now.saturating_sub(self.armed_at) / 1000;
        let by_wall = if wall != 0 && self.timestamp != 0 {
            u64::from(wall.saturating_sub(self.timestamp))
        } else {
            0
        };
        mono.max(by_wall)
    }

    fn keep_reached(&self, now: Millis, wall: u32, keep_max: Millis) -> bool {
        now >= self.keep_at || self.age_s(now, wall) * 1000 >= keep_max
    }
}

#[derive(Clone, Debug)]
struct DepotState {
    id: DepotId,
    /// Confirmed epochs, current last.
    epochs: heapless::Vec<StoreEpoch, MAX_EPOCHS>,
    /// Send counter of the last announcement accepted from (depot, current
    /// epoch).
    seen: Option<u32>,
    /// The largest depot time learned from (depot, current epoch), by the
    /// rule member sync keeps. RAM only.
    time: DepotTime,
    faulty: bool,
    /// When the mark was set, or first seen after a restart. RAM only.
    faulty_at: Option<Millis>,
    /// "Depot D is not storing" has been shown and not withdrawn. It outlives
    /// a mark that lapses, so trying the depot again neither withdraws the
    /// notice nor shows it twice.
    noticed: bool,
    /// The newest announcement heard in an epoch not yet confirmed, with its
    /// send counter. If that epoch is confirmed it is taken then, so a
    /// sender's first message does not wait for the depot's next
    /// announcement. RAM only.
    unconfirmed: Option<(StoreEpoch, u32, Announce)>,
    release_at: Option<Millis>,
}

impl DepotState {
    fn new(id: DepotId) -> Self {
        Self {
            id,
            epochs: heapless::Vec::new(),
            seen: None,
            time: DepotTime::default(),
            faulty: false,
            faulty_at: None,
            noticed: false,
            unconfirmed: None,
            release_at: None,
        }
    }

    fn current(&self) -> Option<StoreEpoch> {
        self.epochs.last().copied()
    }

    fn learn_time(&mut self, now: Millis, t: u32, refresh: bool) {
        self.time.learn(now, t, refresh);
    }

    fn stamp(&mut self, now: Millis) -> u32 {
        self.time.stamp(now)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Purpose {
    Custody(MessageId),
    Release,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Entry {
    message: MessageId,
    piece: u8,
    attempt: u8,
}

#[derive(Clone, Debug)]
struct Check {
    tag: [u8; 4],
    depot: DepotId,
    epoch: StoreEpoch,
    path: Path,
    deadline: Millis,
    purpose: Purpose,
    entries: heapless::Vec<Entry, MAX_CHECK_HASHES>,
    refreshed: bool,
    /// The handle of its packet.
    handle: u32,
    /// The host said its packet was handed to the radio.
    on_air: bool,
}

/// One outbox message as a host query sees it.
#[derive(Clone, Copy, Debug)]
pub struct OutboxMessage<'a> {
    pub id: MessageId,
    pub sender_ts: u32,
    pub text: &'a str,
    pub state: OutboxState,
}

/// What [`Outbox::restore_bounded`] did with one message record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RestoreBounded {
    /// Loaded into the outbox.
    pub kept: Option<MessageId>,
    /// Not loaded, and its record should be deleted.
    pub dropped: Option<MessageId>,
    /// An unstored message left on disk unloaded because every slot held an
    /// unstored message. Its record must not be deleted.
    pub left: Option<MessageId>,
}

/// The sender's outbox for one channel.
#[derive(Clone, Debug)]
pub struct Outbox {
    keys: MemberKeys,
    sender_prefix: [u8; 4],
    stream: SenderStream,
    depots: heapless::Vec<DepotState, MAX_PINNED>,
    timers: OutboxTimers,
    valid_from: u32,
    valid_until: u32,
    region: Option<[u8; 16]>,
    messages: Vec<Message>,
    /// Most messages held: [`MAX_MESSAGES`], or a smaller build capacity.
    capacity: usize,
    checks: Vec<Check>,
    next_handle: u32,
    window_at: Option<Millis>,
    /// Seeking a depot: the last seeking resend, the earliest time of the
    /// next, how often the gap has doubled, and the deadline while a
    /// message waits with nowhere to ask. RAM only.
    last_seek: Option<Millis>,
    seek_next: Option<Millis>,
    seek_step: u32,
    seek_at: Option<Millis>,
}

/// The pinned depots for an invite's list: duplicates removed, at most
/// [`MAX_PINNED`], each keeping its state from `old` when it was pinned before.
fn pin(depots: &[DepotId], old: &[DepotState]) -> heapless::Vec<DepotState, MAX_PINNED> {
    let mut pinned: heapless::Vec<DepotState, MAX_PINNED> = heapless::Vec::new();
    for d in depots {
        if pinned.iter().any(|s| s.id == *d) {
            continue;
        }
        let state = old
            .iter()
            .find(|s| s.id == *d)
            .cloned()
            .unwrap_or_else(|| DepotState::new(*d));
        if pinned.push(state).is_err() {
            break;
        }
    }
    pinned
}

/// Builds the pieces of a message and its digest.
fn build_pieces(
    keys: &MemberKeys,
    mut hdr: RecordHeader,
    text: &str,
) -> Result<(Vec<heapless::Vec<u8, 125>>, [u8; 8]), Error> {
    if text.len() <= MAX_SINGLE_TEXT {
        hdr.kind = KIND_TEXT;
        let mut s = heapless::String::<MAX_SINGLE_TEXT>::new();
        s.push_str(text).map_err(|_| Error::TooLong)?;
        let rec = record::build(keys, &hdr, &Content::Text(s))?;
        let mut digest = [0u8; 8];
        let tail = rec.len().checked_sub(8).ok_or(Error::BadLength)?;
        digest.copy_from_slice(&rec[tail..]);
        return Ok((alloc::vec![rec], digest));
    }
    #[cfg(feature = "raptorq")]
    {
        use crate::fec::coded;
        if text.len() > coded::MAX_LONG_TEXT {
            return Err(Error::TooLong);
        }
        hdr.kind = KIND_CODED;
        let recs = coded::encode_long(keys, &hdr, text)?;
        let mut object = Vec::with_capacity(text.len() + 1);
        object.push(1u8);
        object.extend_from_slice(text.as_bytes());
        let digest = coded::digest(
            keys,
            hdr.sender_prefix,
            hdr.sender_epoch,
            hdr.sequence,
            &object,
        );
        Ok((recs, digest))
    }
    #[cfg(not(feature = "raptorq"))]
    {
        Err(Error::TooLong)
    }
}

impl Outbox {
    /// A new outbox under the invite's terms. After a restart, give the
    /// stream last persisted and the invite now held.
    pub fn new(
        keys: MemberKeys,
        sender_prefix: [u8; 4],
        stream: SenderStream,
        terms: InviteTerms,
        timers: OutboxTimers,
    ) -> Self {
        Self {
            keys,
            sender_prefix,
            stream,
            depots: pin(terms.depots, &[]),
            timers,
            valid_from: terms.valid_from,
            valid_until: terms.valid_until,
            region: terms.region,
            messages: Vec::new(),
            capacity: MAX_MESSAGES,
            checks: Vec::new(),
            next_handle: 0,
            window_at: None,
            last_seek: None,
            seek_next: None,
            seek_step: 0,
            seek_at: None,
        }
    }

    /// Holds at most `capacity` messages (1 to [`MAX_MESSAGES`]), with room
    /// for them reserved now, so the outbox never allocates more for
    /// messages later (spec #343: a radio's heap budget must cover its worst
    /// case). Call before any restore or send.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.clamp(1, MAX_MESSAGES);
        self.messages
            .reserve_exact(self.capacity.saturating_sub(self.messages.len()));
    }

    /// Drops every message and the room kept for them. For a scratch outbox
    /// whose messages were restored into another.
    pub fn release_messages(&mut self) {
        self.messages = Vec::new();
        self.checks = Vec::new();
    }

    /// Most messages held.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The host is holding the check with this handle back from the radio
    /// (state machines, "Sharing the channel"): `REQ_WAIT` has not begun.
    pub fn request_held(&mut self, now: Millis, handle: u32) {
        if let Some(c) = self.checks.iter_mut().find(|c| c.handle == handle) {
            c.deadline = now.saturating_add(self.timers.req_wait);
        }
    }

    /// The host handed the check with this handle to the radio: `REQ_WAIT`
    /// runs from now.
    pub fn request_sent(&mut self, now: Millis, handle: u32) {
        if let Some(c) = self.checks.iter_mut().find(|c| c.handle == handle) {
            c.deadline = now.saturating_add(self.timers.req_wait);
            c.on_air = true;
        }
    }

    /// True while a message waits for a path to a depot.
    pub fn wants_path(&self) -> bool {
        self.messages
            .iter()
            .any(|m| !m.retired && m.phase == Phase::Waiting)
    }

    /// True while a check handed to the radio is unanswered.
    pub fn reply_due(&self) -> bool {
        self.checks.iter().any(|c| c.on_air)
    }

    /// The sender stream, for the host to persist.
    pub fn stream(&self) -> SenderStream {
        self.stream
    }

    /// Messages held.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// The state of a message held.
    pub fn state(&self, message: &MessageId) -> Option<OutboxState> {
        self.messages
            .iter()
            .find(|m| m.id == *message)
            .map(Message::state)
    }

    /// Messages held, oldest first, excluding retired ones.
    pub fn messages(&self) -> impl Iterator<Item = OutboxMessage<'_>> + '_ {
        self.messages
            .iter()
            .filter(|m| !m.retired)
            .map(|m| OutboxMessage {
                id: m.id,
                sender_ts: m.timestamp,
                text: m.text.as_str(),
                state: m.state(),
            })
    }

    /// True while "Depot D is not storing" is showing for a pinned depot.
    pub fn depot_not_storing(&self, depot: DepotId) -> bool {
        self.depot_index(depot)
            .is_some_and(|i| self.depots[i].noticed)
    }

    /// The internal phase, which can be ahead of the state shown.
    #[cfg(test)]
    fn phase_of(&self, message: &MessageId) -> Option<Phase> {
        self.messages
            .iter()
            .find(|m| m.id == *message)
            .map(|m| m.phase)
    }

    /// Feeds one input and runs every timer that is due.
    pub fn handle(
        &mut self,
        now: Millis,
        wall: u32,
        input: OutboxInput,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
    ) -> Vec<OutboxOutput> {
        let mut out = Vec::new();
        let mut learned = false;
        match input {
            OutboxInput::Send { text } => self.on_send(now, wall, text, &mut out),
            OutboxInput::RawHeard { raw } => {
                learned = self.on_raw(now, wall, raw, paths, rng, &mut out);
            }
            OutboxInput::Transmitted { handle } => self.on_transmitted(now, handle, &mut out),
            OutboxInput::CompanionConnected => self.on_connected(now, wall, &mut out),
            OutboxInput::UserRetry { message } => self.on_retry(now, wall, message, &mut out),
            OutboxInput::InviteChanged { terms } => self.on_invite(now, terms, &mut out),
            OutboxInput::Discard { message } => self.on_discard(message, &mut out),
            OutboxInput::EpochConfirmed { depot, epoch } => {
                if self.depot_index(depot).is_some() {
                    self.apply_epoch(now, depot, epoch, &mut out);
                    self.take_unconfirmed(now, wall, depot, paths, rng, &mut out);
                    learned = true;
                }
            }
            OutboxInput::PathLearned => learned = true,
            OutboxInput::Tick => {}
        }
        learned |= self.lapse_faulty(now, &mut out);
        self.run(now, wall, learned, paths, rng, &mut out);
        out
    }

    /// The earliest time a timer needs a call, if any.
    pub fn next_deadline(&self) -> Option<Millis> {
        let mut best: Option<Millis> = self.window_at;
        let mut take = |t: Option<Millis>| {
            if let Some(t) = t {
                best = Some(best.map_or(t, |b| b.min(t)));
            }
        };
        take(self.seek_at);
        for c in &self.checks {
            take(Some(c.deadline));
        }
        for d in &self.depots {
            if d.faulty {
                // The mark lapses; one restored without its time is given
                // one at the next call.
                take(Some(
                    d.faulty_at
                        .map_or(0, |t| t.saturating_add(self.timers.check_max)),
                ));
            }
        }
        for m in &self.messages {
            if !m.armed {
                continue;
            }
            match m.phase {
                Phase::Queued | Phase::Sent => take(m.timer),
                Phase::Checking => {
                    take(m.timer);
                    take(Some(m.keep_at));
                }
                Phase::Waiting => take(m.no_depot_at),
                Phase::Stored => take(Some(m.keep_at)),
                Phase::Held => {}
            }
        }
        best
    }

    // ---- inputs ----

    fn on_send(&mut self, now: Millis, wall: u32, text: &str, out: &mut Vec<OutboxOutput>) {
        // Clear retired slots before counting room or pushing, so the
        // messages Vec never grows past its capacity.
        self.messages.retain(|m| !m.retired);
        if text.len() > MAX_TEXT {
            out.push(OutboxOutput::Refused {
                reason: Refusal::TooLong,
            });
            return;
        }
        if self.stream.next_sequence == u32::MAX {
            out.push(OutboxOutput::Refused {
                reason: Refusal::StreamSpent,
            });
            return;
        }
        let live = self.messages.iter().filter(|m| !m.retired).count();
        if live >= self.capacity {
            // A Stored copy is kept only to supply a depot again if it loses
            // its store, so it gives way to a new message, oldest first. A
            // message not yet Stored is never dropped for room.
            let oldest = self
                .messages
                .iter()
                .enumerate()
                .filter(|(_, m)| !m.retired && m.phase == Phase::Stored)
                .min_by_key(|(_, m)| (m.timestamp, m.id.sender_epoch, m.id.sequence))
                .map(|(i, _)| i);
            match oldest {
                Some(i) => {
                    self.retire(i, false, out);
                    // Drop it now, so the new message takes its room.
                    self.messages.remove(i);
                }
                None => {
                    out.push(OutboxOutput::Refused {
                        reason: Refusal::Full,
                    });
                    return;
                }
            }
        }
        let sequence = self.stream.next();
        let hdr = RecordHeader {
            version: INNER_VERSION,
            kind: KIND_TEXT,
            attempt: 0,
            sender_prefix: self.sender_prefix,
            sender_epoch: self.stream.epoch,
            sequence,
            timestamp: wall,
        };
        let Ok((records, digest)) = build_pieces(&self.keys, hdr, text) else {
            out.push(OutboxOutput::Refused {
                reason: Refusal::TooLong,
            });
            return;
        };
        let id = MessageId::from_header(&hdr, digest);
        let mut m = Message {
            id,
            timestamp: wall,
            text: String::from(text),
            pieces: records.into_iter().map(Piece::new).collect(),
            phase: Phase::Queued,
            flooded: false,
            shown: None,
            timer: None,
            no_depot_at: None,
            backoff: self.timers.check0,
            next_allowed: None,
            rounds: 0,
            target: None,
            last_zero_hop: None,
            keep_at: now.saturating_add(self.timers.keep_max),
            armed_at: now,
            armed: true,
            pending: heapless::Vec::new(),
            retired: false,
            reflood: false,
            reflooded: false,
        };
        emit_state(&mut m, out);
        out.push(OutboxOutput::PersistStream {
            stream: self.stream,
        });
        if !self.in_window(wall) {
            // Outside the window the flood waits; the record is written now.
            persist(&m, out);
        }
        self.messages.push(m);
    }

    /// Returns true when an announcement from a pinned depot was heard.
    fn on_raw(
        &mut self,
        now: Millis,
        wall: u32,
        raw: &RawPacket,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) -> bool {
        match raw.payload_type {
            PT_GRP_DATA => {
                self.on_grp_data(now, raw, out);
                false
            }
            PT_RAW_CUSTOM => self.on_link(now, wall, raw, paths, rng, out),
            _ => false,
        }
    }

    /// The sent echo and "confirmed sent" match by content hash: a copy
    /// with other MAC bytes can only follow the sender's own transmission,
    /// so it counts the same (state machines, "Sent means transmitted").
    fn on_grp_data(&mut self, now: Millis, raw: &RawPacket, out: &mut Vec<OutboxOutput>) {
        let hash = content_hash(&raw.payload);
        let flood = matches!(raw.route, Route::Flood | Route::ScopedFlood { .. });
        let hops = raw.path.hops();
        for m in &mut self.messages {
            let mut touched = false;
            let mut confirmed = false;
            let was = m.transmitted();
            if flood && hops >= 1 {
                for p in &mut m.pieces {
                    if p.hashes.first() == Some(&hash) && !p.echoed {
                        p.echoed = true;
                        touched = true;
                    }
                }
            }
            if raw.route == Route::Direct {
                let mut k = 0;
                while k < m.pending.len() {
                    let r = m.pending[k];
                    if r.hash == hash && hops < usize::from(r.hops) {
                        if let Some(p) = m.pieces.get_mut(usize::from(r.piece))
                            && p.add_confirmed(r.depot)
                        {
                            confirmed = true;
                        }
                        m.pending.swap_remove(k);
                    } else {
                        k += 1;
                    }
                }
            }
            if confirmed {
                // The two-resend rule must survive a restart.
                persist(m, out);
            }
            if touched {
                echo_check(m, was, now, self.timers.check0, out);
            }
        }
    }

    fn on_transmitted(&mut self, now: Millis, handle: u32, out: &mut Vec<OutboxOutput>) {
        for m in &mut self.messages {
            let mut touched = false;
            let was = m.transmitted();
            for p in &mut m.pieces {
                if p.flood_handle == Some(handle) {
                    p.flood_handle = None;
                    p.echoed = true;
                    touched = true;
                }
            }
            // A resend with no hops has no first hop to hear; the radio's
            // report is the only confirmation.
            if let Some(k) = m
                .pending
                .iter()
                .position(|r| r.handle == handle && r.hops == 0)
            {
                let r = m.pending.swap_remove(k);
                if let Some(p) = m.pieces.get_mut(usize::from(r.piece))
                    && p.add_confirmed(r.depot)
                {
                    persist(m, out);
                }
            }
            if touched {
                echo_check(m, was, now, self.timers.check0, out);
            }
        }
    }

    fn on_connected(&mut self, now: Millis, wall: u32, out: &mut Vec<OutboxOutput>) {
        if !self.in_window(wall) {
            return;
        }
        for i in 0..self.messages.len() {
            let m = &self.messages[i];
            if m.phase != Phase::Waiting {
                continue;
            }
            let due = m
                .last_zero_hop
                .is_none_or(|t| now.saturating_sub(t) >= self.timers.zero_hop_gap);
            if due {
                self.zero_hop(i, now, out);
            }
        }
    }

    fn on_retry(&mut self, now: Millis, wall: u32, id: MessageId, out: &mut Vec<OutboxOutput>) {
        let Some(i) = self.index(&id) else { return };
        if self.messages[i].phase != Phase::Held {
            return;
        }
        let m = &self.messages[i];
        if !m.flooded || (m.reflood && !m.transmitted()) {
            // Never flooded, or due its second flood: governed only by the
            // send window. The Held step requeues it when the window has
            // not ended, and run arms the window-open timer if it is before
            // the start.
            return;
        }
        self.enter_waiting(i, now, true, out);
        if self.in_window(wall) {
            self.zero_hop(i, now, out);
        }
    }

    fn on_discard(&mut self, id: MessageId, out: &mut Vec<OutboxOutput>) {
        let Some(i) = self.index(&id) else { return };
        if self.messages[i].phase == Phase::Stored {
            return;
        }
        self.checks.retain(|c| c.purpose != Purpose::Custody(id));
        self.messages[i].retired = true;
        out.push(OutboxOutput::State {
            message: id,
            state: OutboxState::Discarded,
        });
        out.push(OutboxOutput::Persist {
            message: id,
            value: Vec::new(),
        });
    }

    fn on_invite(&mut self, now: Millis, terms: InviteTerms, out: &mut Vec<OutboxOutput>) {
        self.valid_from = terms.valid_from;
        self.valid_until = terms.valid_until;
        self.region = terms.region;
        let next = pin(terms.depots, &self.depots);
        let removed: heapless::Vec<DepotId, MAX_PINNED> = self
            .depots
            .iter()
            .filter(|s| !next.iter().any(|n| n.id == s.id))
            .map(|s| s.id)
            .collect();
        self.depots = next;
        for d in removed {
            self.drop_checks_to(now, d);
        }
        self.drop_unpinned(now, out);
    }

    /// Drops custody at every depot that is not pinned, wherever it came
    /// from: an earlier invite or a restored record.
    fn drop_unpinned(&mut self, now: Millis, out: &mut Vec<OutboxOutput>) {
        let mut gone: Vec<DepotId> = Vec::new();
        for m in &self.messages {
            for p in &m.pieces {
                for c in &p.custody {
                    if self.depot_index(c.depot).is_none() && !gone.contains(&c.depot) {
                        gone.push(c.depot);
                    }
                }
            }
        }
        for d in gone {
            self.drop_custody(now, d, None, true, out);
        }
    }

    fn on_link(
        &mut self,
        now: Millis,
        wall: u32,
        raw: &RawPacket,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) -> bool {
        let Ok(hdr) = link::peek(&raw.payload) else {
            return false;
        };
        if self.depot_index(hdr.depot).is_none() {
            return false;
        }
        let keys = self.keys.link(hdr.depot);
        match hdr.kind {
            LinkKind::Announce => {
                let Ok((hdr, body)) = link::open(&keys, &raw.payload, 0, true) else {
                    return false;
                };
                let Ok(ann) = Announce::decode_body(&body) else {
                    return false;
                };
                paths.learn_from_announce(now, hdr.depot, &ann.via, &raw.path);
                let counter = u32::from_le_bytes(hdr.n);
                self.on_announce(
                    now, wall, hdr.depot, hdr.epoch, counter, &ann, paths, rng, out,
                );
                true
            }
            LinkKind::Status => {
                let Ok((hdr, body)) = link::open(&keys, &raw.payload, 0, true) else {
                    return false;
                };
                let Ok(status) = Status::decode_body(&body) else {
                    return false;
                };
                self.on_status(now, wall, hdr, status, paths, rng, out);
                false
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_announce(
        &mut self,
        now: Millis,
        wall: u32,
        depot: DepotId,
        epoch: StoreEpoch,
        counter: u32,
        ann: &Announce,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) {
        let Some(di) = self.depot_index(depot) else {
            return;
        };
        let ds = &mut self.depots[di];
        if ds.current() != Some(epoch) {
            if !ds.epochs.contains(&epoch)
                && ds
                    .unconfirmed
                    .as_ref()
                    .is_none_or(|(e, c, _)| *e != epoch || counter > *c)
            {
                // Its MAC verified, but an announcement confirms no epoch.
                ds.unconfirmed = Some((epoch, counter, ann.clone()));
            }
            return;
        }
        // Depot time counts from any announcement in the current confirmed
        // epoch whose MAC verifies, replayed or not: only the larger value
        // is kept.
        ds.learn_time(now, ann.depot_time, false);
        if ds.seen.is_some_and(|s| counter <= s) {
            return;
        }
        ds.seen = Some(counter);
        // A depot that cannot store announces nothing, so a fresh
        // announcement in its confirmed epoch is evidence that it stores.
        self.clear_faulty(di, true, out);

        for i in 0..self.messages.len() {
            let m = &mut self.messages[i];
            let was = m.transmitted();
            let mut changed = false;
            for p in &mut m.pieces {
                if p.evicted || p.has_custody_at(depot) {
                    continue;
                }
                let found = p
                    .hashes
                    .iter()
                    .position(|h| ann.prefixes.contains(&h.prefix()));
                if let Some(a) = found {
                    let _ = p.custody.push(Custody {
                        depot,
                        epoch,
                        attempt: a as u8,
                        evicted: false,
                    });
                    // A depot listing it means it went out.
                    p.echoed = true;
                    changed = true;
                }
            }
            if !changed {
                continue;
            }
            if m.transmitted() {
                // Confirmed transmitted: never due a second flood again.
                m.reflood = false;
            }
            if m.phase == Phase::Queued && m.flooded {
                m.phase = Phase::Sent;
                if m.timer.is_none() {
                    m.timer = Some(now.saturating_add(self.timers.check0));
                }
                emit_state(m, out);
            }
            if m.phase == Phase::Stored {
                emit_state(m, out);
                persist(m, out);
            } else if m.flooded && m.all_held() {
                self.enter_stored(i, out);
            } else {
                emit_state(m, out);
                if !was && m.transmitted() {
                    persist(m, out);
                }
            }
        }

        // Release check: the depot's oldest packet is younger than a
        // message it was recorded holding.
        let oldest_s = u64::from(ann.oldest_age) * AGE_UNIT_S;
        let mut entries: heapless::Vec<Entry, MAX_CHECK_HASHES> = heapless::Vec::new();
        'msgs: for m in &self.messages {
            if m.phase != Phase::Stored || oldest_s >= m.age_s(now, wall) {
                continue;
            }
            for (j, p) in m.pieces.iter().enumerate() {
                for c in &p.custody {
                    if c.depot == depot && c.epoch == epoch && !c.evicted {
                        let e = Entry {
                            message: m.id,
                            piece: j as u8,
                            attempt: c.attempt,
                        };
                        if entries.push(e).is_err() {
                            break 'msgs;
                        }
                    }
                }
            }
        }
        if entries.is_empty() {
            return;
        }
        let ds = &self.depots[di];
        let recent = ds
            .release_at
            .is_some_and(|t| now.saturating_sub(t) < self.timers.check_max);
        let in_flight = self
            .checks
            .iter()
            .any(|c| c.depot == depot && c.purpose == Purpose::Release);
        if recent || in_flight {
            return;
        }
        let Some(path) = paths.best(depot) else {
            return;
        };
        if path.bytes().len() > MAX_REPLY_PATH {
            return;
        }
        self.depots[di].release_at = Some(now);
        self.send_check(
            now,
            rng,
            depot,
            epoch,
            path,
            Purpose::Release,
            entries,
            false,
            out,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_status(
        &mut self,
        now: Millis,
        wall: u32,
        hdr: link::LinkHeader,
        status: Status,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) {
        let Some(ci) = self
            .checks
            .iter()
            .position(|c| c.tag == hdr.n && c.depot == hdr.depot)
        else {
            return;
        };
        let check = self.checks.remove(ci);
        let depot = check.depot;
        paths.confirmed(now, depot, &check.path);
        if let Purpose::Custody(id) = check.purpose
            && let Some(i) = self.index(&id)
        {
            // A depot answered along the path: it is in reach.
            self.messages[i].no_depot_at = None;
        }
        let Some(di) = self.depot_index(depot) else {
            return;
        };
        if self.depots[di].current() == Some(hdr.epoch) {
            self.depots[di].learn_time(now, status.depot_time, true);
        }

        match status.code {
            StatusCode::Stale => {
                if hdr.epoch != check.epoch {
                    if self.depots[di].epochs.contains(&hdr.epoch) {
                        // An epoch replaced earlier: never go back.
                        self.custody_backoff(now, &check, rng);
                        return;
                    }
                    // A MACed answer to a fresh tag names a new epoch.
                    self.apply_epoch(now, depot, hdr.epoch, out);
                    self.take_unconfirmed(now, wall, depot, paths, rng, out);
                    // A new log may restart lower: take the reply's time.
                    self.depots[di].time.replace(now, status.depot_time);
                    // One record of confirmed epochs: member sync keeps it.
                    out.push(OutboxOutput::EpochConfirmed {
                        depot,
                        epoch: hdr.epoch,
                        depot_time: status.depot_time,
                    });
                    if let Purpose::Custody(id) = check.purpose
                        && let Some(i) = self.index(&id)
                        && self.messages[i].phase == Phase::Checking
                    {
                        self.messages[i].timer = Some(now);
                    }
                    return;
                }
                if check.refreshed {
                    self.custody_backoff(now, &check, rng);
                } else {
                    let path = check.path.clone();
                    self.send_check(
                        now,
                        rng,
                        depot,
                        check.epoch,
                        path,
                        check.purpose,
                        check.entries,
                        true,
                        out,
                    );
                    if let Purpose::Custody(id) = check.purpose
                        && let Some(i) = self.index(&id)
                    {
                        self.messages[i].timer = None;
                    }
                }
            }
            StatusCode::OverLimit => self.custody_backoff(now, &check, rng),
            StatusCode::NotStoring => {
                self.mark_faulty(now, depot, out);
                if let Purpose::Custody(id) = check.purpose
                    && let Some(i) = self.index(&id)
                    && self.messages[i].phase == Phase::Checking
                {
                    self.carry_on(i, now, wall, paths, out);
                }
            }
            StatusCode::Done => {
                if hdr.epoch != check.epoch || self.depots[di].current() != Some(hdr.epoch) {
                    self.custody_backoff(now, &check, rng);
                    return;
                }
                match check.purpose {
                    Purpose::Custody(id) => {
                        if let Some(i) = self.index(&id) {
                            self.custody_answer(i, now, wall, &check, status, paths, out);
                        }
                    }
                    Purpose::Release => self.release_answer(&check, status, out),
                }
            }
        }
    }

    // ---- answers ----

    #[allow(clippy::too_many_arguments)]
    fn custody_answer(
        &mut self,
        i: usize,
        now: Millis,
        wall: u32,
        check: &Check,
        status: Status,
        paths: &mut PathBook,
        out: &mut Vec<OutboxOutput>,
    ) {
        let depot = check.depot;
        if self.messages[i].phase != Phase::Checking {
            return;
        }
        let backoff_before = self.messages[i].backoff;
        let was = self.messages[i].transmitted();
        let holds = (0..check.entries.len())
            .any(|k| k < usize::from(status.n) && status.bitmap & (1 << k) != 0);
        if holds && let Some(di) = self.depot_index(depot) {
            // It holds a piece: it stores.
            self.clear_faulty(di, true, out);
        }
        {
            let m = &mut self.messages[i];
            m.backoff = self.timers.check0;
            m.next_allowed = None;
            for (k, e) in check.entries.iter().enumerate() {
                if k >= usize::from(status.n) || status.bitmap & (1 << k) == 0 {
                    continue;
                }
                if let Some(p) = m.pieces.get_mut(usize::from(e.piece))
                    && !p.has_custody_at(depot)
                    && !p.evicted
                {
                    let _ = p.custody.push(Custody {
                        depot,
                        epoch: check.epoch,
                        attempt: e.attempt,
                        evicted: false,
                    });
                    // A depot listing it means it went out.
                    p.echoed = true;
                }
            }
        }
        if self.messages[i].all_held() {
            self.enter_stored(i, out);
            return;
        }
        if !was && self.messages[i].transmitted() {
            let m = &mut self.messages[i];
            emit_state(m, out);
            persist(m, out);
        }
        let faulty = self.messages[i]
            .pieces
            .iter()
            .any(|p| p.unheld() && p.confirmed_to(depot) >= 2);
        if faulty {
            self.mark_faulty(now, depot, out);
            self.carry_on(i, now, wall, paths, out);
            return;
        }
        if self.window_ended(wall) {
            self.enter_held(i, out);
            return;
        }
        // Resend each piece not held along the path, with a new attempt
        // value, or one already used when re-supplying a new store.
        let used_up = self.messages[i]
            .pieces
            .iter()
            .any(|p| p.unheld() && !(p.reuse > 0 && p.reuse <= p.sent()) && p.sent() >= ATTEMPTS);
        // A resend that cannot fit along this path is never sent, so no
        // attempt value is spent on it.
        let too_long = self.messages[i].pieces.iter().any(|p| {
            p.unheld()
                && attempt(&self.keys, &p.record, 0).map_or(true, |(pl, _)| {
                    2 + check.path.bytes().len() + pl.len() > MAX_APP_TX
                })
        });
        if used_up || too_long {
            // Nothing left to send: keep backing off, so announcements bring
            // at most one check per `CHECK_MAX`.
            let check_max = self.timers.check_max;
            let m = &mut self.messages[i];
            m.next_allowed = Some(now.saturating_add(backoff_before));
            m.backoff = backoff_before.saturating_mul(2).min(check_max);
            self.enter_held(i, out);
            return;
        }
        let mut sends: heapless::Vec<(u8, u8), MAX_PIECES> = heapless::Vec::new();
        let mut spent = false;
        let mut reused = false;
        {
            let m = &mut self.messages[i];
            for (j, p) in m.pieces.iter_mut().enumerate() {
                if !p.unheld() {
                    continue;
                }
                let value = if p.reuse > 0 && p.reuse <= p.sent() {
                    p.reuse -= 1;
                    reused = true;
                    p.reuse
                } else {
                    let a = p.sent();
                    match attempt(&self.keys, &p.record, a) {
                        Ok((_, h)) => {
                            let _ = p.hashes.push(h);
                        }
                        Err(_) => continue,
                    }
                    spent = true;
                    a
                };
                let _ = sends.push((j as u8, value));
            }
            if spent || reused {
                // Every new attempt value is durable before it is sent, and
                // so is what is left to reuse.
                persist(m, out);
            }
        }
        for (j, a) in sends {
            self.resend_along(i, j, a, depot, &check.path, out);
        }
        let m = &mut self.messages[i];
        m.rounds = m.rounds.saturating_add(1);
        let shift = u32::from(m.rounds - 1).min(16);
        let wait = self
            .timers
            .deposit_wait
            .saturating_mul(1u64 << shift)
            .min(self.timers.check_max);
        m.timer = Some(now.saturating_add(wait));
    }

    fn release_answer(&mut self, check: &Check, status: Status, out: &mut Vec<OutboxOutput>) {
        let mut changed: heapless::Vec<MessageId, MAX_CHECK_HASHES> = heapless::Vec::new();
        for (k, e) in check.entries.iter().enumerate() {
            if k >= usize::from(status.n) || status.bitmap & (1 << k) != 0 {
                continue;
            }
            let Some(i) = self.index(&e.message) else {
                continue;
            };
            let m = &mut self.messages[i];
            if m.phase != Phase::Stored {
                continue;
            }
            let Some(p) = m.pieces.get_mut(usize::from(e.piece)) else {
                continue;
            };
            if let Some(c) = p.custody.iter_mut().find(|c| {
                c.depot == check.depot
                    && c.epoch == check.epoch
                    && c.attempt == e.attempt
                    && !c.evicted
            }) {
                c.evicted = true;
                p.evicted = true;
                if !changed.contains(&m.id) {
                    let _ = changed.push(m.id);
                }
            }
        }
        for id in changed {
            let Some(i) = self.index(&id) else { continue };
            if self.messages[i].retire_ready() {
                self.retire(i, true, out);
            } else {
                let m = &mut self.messages[i];
                emit_state(m, out);
                persist(m, out);
            }
        }
    }

    // ---- timers ----

    fn run(
        &mut self,
        now: Millis,
        wall: u32,
        learned: bool,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) {
        self.expire_checks(now, paths, rng, out);
        for _ in 0..4 {
            let mut changed = false;
            for i in 0..self.messages.len() {
                changed |= self.step(i, now, wall, learned, paths, rng, out);
            }
            if !changed {
                break;
            }
        }
        self.messages.retain(|m| !m.retired);
        self.seek(now, wall, paths, rng, out);
        self.window_at = None;
        if wall != 0 && wall < self.valid_from {
            let waiting = self
                .messages
                .iter()
                .any(|m| m.phase == Phase::Queued && (!m.flooded || m.reflood));
            if waiting {
                let s = u64::from(self.valid_from - wall);
                self.window_at = Some(now.saturating_add(s * 1000));
            }
        }
    }

    /// Seeking a depot (state machines, "Seeking a depot"). While a message
    /// is `Waiting`, a depot is pinned and none has a path to ask along, not
    /// even one dropped as stale, one piece of the oldest such message is
    /// resent zero-hop with a new attempt value: first at once, then after `SEEK0`, doubling per
    /// resend to `ZERO_HOP_GAP`, with jitter, one message at a time for the
    /// whole outbox, and never within `SEEK0` of another zero-hop resend of
    /// that message. A depot in earshot stores and announces it, whether or
    /// not it holds an earlier attempt, and the announcement brings the
    /// path. Nothing passes a zero-hop packet on, so it costs no repeater
    /// anything, and it ends when the message is `Held`. The gap starts
    /// again once a path is known or `NO_DEPOT_WAIT` passes with no seeking
    /// resend.
    fn seek(
        &mut self,
        now: Millis,
        wall: u32,
        paths: &PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) {
        self.seek_at = None;
        // With no depot pinned there is none to find.
        if self.depots.is_empty() {
            return;
        }
        if self
            .depots
            .iter()
            .any(|d| paths.best_or_last(d.id).is_some())
        {
            self.seek_next = None;
            self.seek_step = 0;
            return;
        }
        if !self.in_window(wall) {
            return;
        }
        let Some(i) = self.messages.iter().position(|m| {
            m.armed
                && m.phase == Phase::Waiting
                && m.pieces.iter().any(|p| p.unheld() && p.sent() > 0)
        }) else {
            return;
        };
        if self
            .last_seek
            .is_some_and(|t| now.saturating_sub(t) >= self.timers.no_depot_wait)
        {
            self.seek_next = None;
            self.seek_step = 0;
        }
        // Never within `SEEK0` of another zero-hop resend of the message (a
        // connect, or the user's "Try again").
        let floor = self.messages[i]
            .last_zero_hop
            .map_or(0, |t| t.saturating_add(self.timers.seek0));
        let due = self.seek_next.unwrap_or(0).max(floor);
        if due <= now {
            self.zero_hop_new(i, now, out);
            let gap = self
                .timers
                .seek0
                .saturating_mul(1 << self.seek_step.min(16))
                .min(self.timers.zero_hop_gap);
            self.last_seek = Some(now);
            self.seek_next = Some(now.saturating_add(jitter(rng, gap)));
            self.seek_step = self.seek_step.saturating_add(1);
        }
        self.seek_at = Some(self.seek_next.unwrap_or(0).max(floor));
    }

    fn expire_checks(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) {
        let mut k = 0;
        while k < self.checks.len() {
            if self.checks[k].deadline > now {
                k += 1;
                continue;
            }
            let check = self.checks.remove(k);
            paths.unanswered(check.depot, &check.path);
            self.custody_backoff(now, &check, rng);
            if let Purpose::Custody(id) = check.purpose
                && let Some(i) = self.index(&id)
                && self.messages[i].phase == Phase::Checking
                && self.pick_depot(paths).is_none()
            {
                // PATH_STALE on every known path.
                self.enter_waiting(i, now, false, out);
            }
        }
    }

    /// No answer, or an answer that cannot be used: back off.
    fn custody_backoff(&mut self, now: Millis, check: &Check, rng: &mut impl RngCore) {
        let Purpose::Custody(id) = check.purpose else {
            return;
        };
        let Some(i) = self.index(&id) else { return };
        let check_max = self.timers.check_max;
        let m = &mut self.messages[i];
        if m.phase != Phase::Checking {
            return;
        }
        let at = now.saturating_add(jitter(rng, m.backoff));
        m.timer = Some(at);
        m.next_allowed = Some(at);
        m.backoff = m.backoff.saturating_mul(2).min(check_max);
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        i: usize,
        now: Millis,
        wall: u32,
        learned: bool,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) -> bool {
        let m = &self.messages[i];
        if m.retired || !m.armed {
            return false;
        }
        let due = m.timer.is_some_and(|t| t <= now);
        match m.phase {
            Phase::Queued => {
                if !m.flooded || m.reflood {
                    if self.window_ended(wall) {
                        self.enter_held(i, out);
                        return true;
                    }
                    if self.in_window(wall) {
                        self.flood(i, now, out);
                        return true;
                    }
                    false
                } else if due {
                    let m = &mut self.messages[i];
                    m.phase = Phase::Sent;
                    emit_state(m, out);
                    self.sent_expired(i, now, paths, out);
                    true
                } else {
                    false
                }
            }
            Phase::Sent => {
                if due {
                    self.sent_expired(i, now, paths, out);
                    true
                } else {
                    false
                }
            }
            Phase::Waiting => {
                if m.no_depot_at.is_some_and(|t| t <= now) {
                    self.enter_held(i, out);
                    true
                } else if self.pick_depot(paths).is_some() {
                    let at = now
                        .saturating_add(jitter_only(rng, self.timers.req_wait))
                        .max(m.next_allowed.unwrap_or(0));
                    self.enter_checking(i, at, out);
                    true
                } else {
                    false
                }
            }
            Phase::Held => {
                if !m.flooded && !self.window_ended(wall) {
                    self.requeue(i, now, wall, out);
                    return true;
                }
                if m.flooded && m.reflood && !m.transmitted() && !self.window_ended(wall) {
                    self.requeue(i, now, wall, out);
                    return true;
                }
                if learned
                    && !self.window_ended(wall)
                    && !m.keep_reached(now, wall, self.timers.keep_max)
                    && self.pick_depot(paths).is_some()
                {
                    let at = now
                        .saturating_add(jitter_only(rng, self.timers.req_wait))
                        .max(m.next_allowed.unwrap_or(0));
                    self.enter_checking(i, at, out);
                    true
                } else {
                    false
                }
            }
            Phase::Checking => {
                if m.keep_reached(now, wall, self.timers.keep_max) || self.window_ended(wall) {
                    self.enter_held(i, out);
                    true
                } else if due {
                    self.custody_check(i, now, rng, paths, out);
                    true
                } else {
                    false
                }
            }
            Phase::Stored => {
                if m.keep_reached(now, wall, self.timers.keep_max) {
                    self.retire(i, false, out);
                    true
                } else {
                    false
                }
            }
        }
    }

    fn sent_expired(
        &mut self,
        i: usize,
        now: Millis,
        paths: &mut PathBook,
        out: &mut Vec<OutboxOutput>,
    ) {
        if self.pick_depot(paths).is_some() {
            self.enter_checking(i, now, out);
        } else {
            self.enter_waiting(i, now, false, out);
        }
    }

    // ---- actions ----

    fn flood(&mut self, i: usize, now: Millis, out: &mut Vec<OutboxOutput>) {
        let mut payloads: Vec<(usize, heapless::Vec<u8, 184>)> = Vec::new();
        {
            let m = &mut self.messages[i];
            m.flooded = true;
            if m.reflood {
                m.reflooded = true;
            }
            m.reflood = false;
            for (j, p) in m.pieces.iter_mut().enumerate() {
                if let Ok((payload, hash)) = attempt(&self.keys, &p.record, 0) {
                    if p.hashes.is_empty() {
                        let _ = p.hashes.push(hash);
                    }
                    payloads.push((j, payload));
                }
            }
            m.timer = Some(now.saturating_add(self.timers.check0));
            persist(m, out);
        }
        for (j, payload) in payloads {
            let route = match &self.region {
                Some(key) => Route::ScopedFlood {
                    codes: [transport_code(key, PT_GRP_DATA, &payload), 0],
                },
                None => Route::Flood,
            };
            let raw = RawPacket {
                route,
                payload_type: PT_GRP_DATA,
                path: Path::empty(HASH_SIZE),
                payload,
            };
            if let Some(h) = self.transmit(&raw, out)
                && let Some(p) = self.messages[i].pieces.get_mut(j)
            {
                p.flood_handle = Some(h);
            }
        }
    }

    /// Zero-hop resend of each piece not held, reusing the newest attempt
    /// value already sent. Does not count against any depot.
    fn zero_hop(&mut self, i: usize, now: Millis, out: &mut Vec<OutboxOutput>) {
        let mut payloads: Vec<heapless::Vec<u8, 184>> = Vec::new();
        {
            let m = &mut self.messages[i];
            m.last_zero_hop = Some(now);
            for p in &m.pieces {
                if !p.unheld() || p.sent() == 0 {
                    continue;
                }
                if let Ok((payload, _)) = attempt(&self.keys, &p.record, p.sent() - 1) {
                    payloads.push(payload);
                }
            }
        }
        for payload in payloads {
            let raw = RawPacket {
                route: Route::Direct,
                payload_type: PT_GRP_DATA,
                path: Path::empty(HASH_SIZE),
                payload,
            };
            self.transmit(&raw, out);
        }
    }

    /// Zero-hop resend of the first piece not held with a new attempt value,
    /// written to the record first. One piece is enough: its announcement
    /// brings the path, and checks along it supply the rest. A depot ignores
    /// a packet it holds, so only a new value makes one that holds an
    /// earlier attempt announce again. A piece with [`SEEK_ATTEMPTS`] values
    /// used, or with values to reuse for a new store, sends its newest again
    /// instead.
    fn zero_hop_new(&mut self, i: usize, now: Millis, out: &mut Vec<OutboxOutput>) {
        let mut payloads: Vec<heapless::Vec<u8, 184>> = Vec::new();
        {
            let m = &mut self.messages[i];
            m.last_zero_hop = Some(now);
            let mut spent = false;
            for p in m.pieces.iter_mut() {
                if !p.unheld() || p.sent() == 0 {
                    continue;
                }
                let fresh = p.sent() < SEEK_ATTEMPTS && p.reuse == 0;
                let value = if fresh { p.sent() } else { p.sent() - 1 };
                let Ok((payload, hash)) = attempt(&self.keys, &p.record, value) else {
                    continue;
                };
                if fresh {
                    let _ = p.hashes.push(hash);
                    spent = true;
                }
                payloads.push(payload);
                break;
            }
            if spent {
                persist(m, out);
            }
        }
        for payload in payloads {
            let raw = RawPacket {
                route: Route::Direct,
                payload_type: PT_GRP_DATA,
                path: Path::empty(HASH_SIZE),
                payload,
            };
            self.transmit(&raw, out);
        }
    }

    fn resend_along(
        &mut self,
        i: usize,
        piece: u8,
        value: u8,
        depot: DepotId,
        path: &Path,
        out: &mut Vec<OutboxOutput>,
    ) {
        let Some(p) = self.messages[i].pieces.get(usize::from(piece)) else {
            return;
        };
        let Ok((payload, hash)) = attempt(&self.keys, &p.record, value) else {
            return;
        };
        let raw = RawPacket {
            route: Route::Direct,
            payload_type: PT_GRP_DATA,
            path: path.clone(),
            payload,
        };
        let Some(handle) = self.transmit(&raw, out) else {
            return;
        };
        let m = &mut self.messages[i];
        if m.pending.is_full() {
            m.pending.remove(0);
        }
        let _ = m.pending.push(Resend {
            handle,
            hash,
            depot,
            piece,
            hops: path.hops() as u8,
        });
    }

    fn custody_check(
        &mut self,
        i: usize,
        now: Millis,
        rng: &mut impl RngCore,
        paths: &mut PathBook,
        out: &mut Vec<OutboxOutput>,
    ) {
        let Some((depot, epoch, path)) = self.pick_depot(paths) else {
            self.enter_waiting(i, now, false, out);
            return;
        };
        let m = &mut self.messages[i];
        m.timer = None;
        if m.target != Some(depot) {
            m.target = Some(depot);
            m.rounds = 0;
        }
        // The newest attempt hashes of the pieces not yet held, newest
        // first across pieces, 8 at most.
        let mut entries: heapless::Vec<Entry, MAX_CHECK_HASHES> = heapless::Vec::new();
        'fill: for depth in 0..ATTEMPTS {
            let mut any = false;
            for (j, p) in m.pieces.iter().enumerate() {
                if !p.unheld() || p.sent() <= depth {
                    continue;
                }
                any = true;
                let e = Entry {
                    message: m.id,
                    piece: j as u8,
                    attempt: p.sent() - 1 - depth,
                };
                if entries.push(e).is_err() {
                    break 'fill;
                }
            }
            if !any {
                break;
            }
        }
        if entries.is_empty() {
            if m.all_held() {
                self.enter_stored(i, out);
            } else {
                self.enter_held(i, out);
            }
            return;
        }
        let id = m.id;
        let sent = self.send_check(
            now,
            rng,
            depot,
            epoch,
            path,
            Purpose::Custody(id),
            entries,
            false,
            out,
        );
        if !sent {
            // Never left without a timer.
            let m = &mut self.messages[i];
            m.timer = Some(now.saturating_add(jitter(rng, m.backoff)));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_check(
        &mut self,
        now: Millis,
        rng: &mut impl RngCore,
        depot: DepotId,
        epoch: StoreEpoch,
        path: Path,
        purpose: Purpose,
        entries: heapless::Vec<Entry, MAX_CHECK_HASHES>,
        refreshed: bool,
        out: &mut Vec<OutboxOutput>,
    ) -> bool {
        let mut hashes: heapless::Vec<PacketHash, MAX_CHECK_HASHES> = heapless::Vec::new();
        for e in &entries {
            let h = self
                .index(&e.message)
                .and_then(|i| self.messages[i].pieces.get(usize::from(e.piece)))
                .and_then(|p| p.hashes.get(usize::from(e.attempt)));
            match h {
                Some(h) => {
                    let _ = hashes.push(*h);
                }
                None => return false,
            }
        }
        let mut tag = [0u8; 4];
        rng.fill_bytes(&mut tag);
        let stamp = self
            .depot_index(depot)
            .map_or(0, |di| self.depots[di].stamp(now));
        let req = Request {
            tag,
            depot_time: stamp,
            reply_path: path.clone(),
            op: Op::Check { hashes },
        };
        let Ok(payload) = req.seal(&self.keys.link(depot), depot, epoch) else {
            return false;
        };
        let raw = RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: path.clone(),
            payload,
        };
        let Some(handle) = self.transmit(&raw, out) else {
            return false;
        };
        if let Purpose::Custody(id) = purpose {
            self.checks.retain(|c| c.purpose != Purpose::Custody(id));
        }
        self.checks.push(Check {
            tag,
            depot,
            epoch,
            path,
            deadline: now.saturating_add(self.timers.req_wait),
            purpose,
            entries,
            refreshed,
            handle,
            on_air: false,
        });
        true
    }

    fn transmit(&mut self, raw: &RawPacket, out: &mut Vec<OutboxOutput>) -> Option<u32> {
        let bytes = raw.encode().ok()?;
        if bytes.len() > MAX_APP_TX {
            return None;
        }
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        out.push(OutboxOutput::Transmit {
            handle,
            raw: Box::new(bytes),
        });
        Some(handle)
    }

    /// After a depot is found faulty: another pinned depot, else `Held`.
    fn carry_on(
        &mut self,
        i: usize,
        now: Millis,
        wall: u32,
        paths: &mut PathBook,
        out: &mut Vec<OutboxOutput>,
    ) {
        if !self.window_ended(wall) && self.pick_depot(paths).is_some() {
            self.enter_checking(i, now, out);
        } else {
            self.enter_held(i, out);
        }
    }

    fn mark_faulty(&mut self, now: Millis, depot: DepotId, out: &mut Vec<OutboxOutput>) {
        if let Some(di) = self.depot_index(depot)
            && !self.depots[di].faulty
        {
            let ds = &mut self.depots[di];
            ds.faulty = true;
            ds.faulty_at = Some(now);
            if !ds.noticed {
                ds.noticed = true;
                out.push(OutboxOutput::DepotNotStoring { depot });
            }
        }
    }

    /// Lifts the mark, so the depot is checked and resent to again, with
    /// resends to it counted afresh. With `evidence` (the depot announced,
    /// or holds a piece, in its confirmed epoch) the notice is withdrawn
    /// too; when the mark only lapsed the notice stays until there is some.
    /// True if the depot was marked.
    fn clear_faulty(&mut self, di: usize, evidence: bool, out: &mut Vec<OutboxOutput>) -> bool {
        let ds = &mut self.depots[di];
        let depot = ds.id;
        if evidence && ds.noticed {
            ds.noticed = false;
            out.push(OutboxOutput::DepotStoring { depot });
        }
        if !ds.faulty {
            return false;
        }
        ds.faulty = false;
        ds.faulty_at = None;
        for m in &mut self.messages {
            let mut changed = false;
            for p in &mut m.pieces {
                let before = p.confirmed.len();
                p.confirmed.retain(|(d, _)| *d != depot);
                changed |= p.confirmed.len() != before;
            }
            if changed && !m.retired {
                persist(m, out);
            }
        }
        true
    }

    /// Marks older than `CHECK_MAX` lapse. A mark restored without its time
    /// counts from now. True if any lapsed.
    fn lapse_faulty(&mut self, now: Millis, out: &mut Vec<OutboxOutput>) -> bool {
        let mut any = false;
        for di in 0..self.depots.len() {
            let ds = &mut self.depots[di];
            if !ds.faulty {
                continue;
            }
            let at = *ds.faulty_at.get_or_insert(now);
            if now >= at.saturating_add(self.timers.check_max) {
                any |= self.clear_faulty(di, false, out);
            }
        }
        any
    }

    /// The epoch of an announcement heard earlier has just been confirmed:
    /// take what it listed.
    fn take_unconfirmed(
        &mut self,
        now: Millis,
        wall: u32,
        depot: DepotId,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<OutboxOutput>,
    ) {
        let Some(di) = self.depot_index(depot) else {
            return;
        };
        let current = self.depots[di].current();
        if let Some((epoch, counter, ann)) = self.depots[di].unconfirmed.take()
            && current == Some(epoch)
        {
            self.on_announce(now, wall, depot, epoch, counter, &ann, paths, rng, out);
        }
    }

    fn apply_epoch(
        &mut self,
        now: Millis,
        depot: DepotId,
        epoch: StoreEpoch,
        out: &mut Vec<OutboxOutput>,
    ) {
        let Some(di) = self.depot_index(depot) else {
            return;
        };
        let ds = &mut self.depots[di];
        if ds.epochs.contains(&epoch) {
            // Current already, or replaced earlier: never go back.
            return;
        }
        if ds.epochs.is_full() {
            ds.epochs.remove(0);
        }
        let _ = ds.epochs.push(epoch);
        ds.seen = None;
        ds.time.clear();
        ds.faulty = false;
        ds.faulty_at = None;
        if core::mem::take(&mut ds.noticed) {
            // A new store: whatever the old one did, the notice is void.
            out.push(OutboxOutput::DepotStoring { depot });
        }
        ds.release_at = None;
        self.drop_checks_to(now, depot);
        self.drop_custody(now, depot, Some(epoch), true, out);
    }

    fn drop_checks_to(&mut self, now: Millis, depot: DepotId) {
        let mut k = 0;
        while k < self.checks.len() {
            if self.checks[k].depot != depot {
                k += 1;
                continue;
            }
            let c = self.checks.remove(k);
            if let Purpose::Custody(id) = c.purpose
                && let Some(i) = self.index(&id)
                && self.messages[i].phase == Phase::Checking
            {
                self.messages[i].timer = Some(now);
            }
        }
    }

    /// Drops custody records at `depot` (all, or those outside `keep`).
    /// Pieces left unheld are re-supplied with attempt values already used.
    /// `reset` also clears the confirmed resend counts for the depot: a new
    /// store, or a depot no longer pinned.
    fn drop_custody(
        &mut self,
        now: Millis,
        depot: DepotId,
        keep: Option<StoreEpoch>,
        reset: bool,
        out: &mut Vec<OutboxOutput>,
    ) {
        for i in 0..self.messages.len() {
            let m = &mut self.messages[i];
            let mut changed = false;
            for p in &mut m.pieces {
                let before = p.custody.len();
                p.custody
                    .retain(|c| c.depot != depot || Some(c.epoch) == keep);
                if reset {
                    p.confirmed.retain(|(d, _)| *d != depot);
                }
                if p.custody.len() != before {
                    changed = true;
                    if p.unheld() {
                        p.reuse = p.sent();
                    }
                }
            }
            if !changed || m.phase != Phase::Stored {
                continue;
            }
            if m.retire_ready() {
                self.retire(i, true, out);
            } else if m.all_held() {
                emit_state(m, out);
                persist(m, out);
            } else {
                self.enter_checking(i, now, out);
                persist(&self.messages[i], out);
            }
        }
    }

    // ---- transitions ----

    /// Backoff and the `NO_DEPOT_WAIT` deadline carry over: only an answer
    /// from a depot resets them, so a path relearned on a one-way link does
    /// not restart either.
    fn enter_checking(&mut self, i: usize, at: Millis, out: &mut Vec<OutboxOutput>) {
        let m = &mut self.messages[i];
        m.phase = Phase::Checking;
        m.timer = Some(at);
        m.rounds = 0;
        m.target = None;
        emit_state(m, out);
    }

    /// `restart` sets a new `NO_DEPOT_WAIT`; otherwise one already running
    /// since the last answer is kept.
    fn enter_waiting(&mut self, i: usize, now: Millis, restart: bool, out: &mut Vec<OutboxOutput>) {
        let wait = self.timers.no_depot_wait;
        let id = self.messages[i].id;
        self.checks.retain(|c| c.purpose != Purpose::Custody(id));
        let m = &mut self.messages[i];
        m.phase = Phase::Waiting;
        m.timer = None;
        if restart || m.no_depot_at.is_none() {
            m.no_depot_at = Some(now.saturating_add(wait));
        }
        emit_state(m, out);
    }

    fn enter_held(&mut self, i: usize, out: &mut Vec<OutboxOutput>) {
        let id = self.messages[i].id;
        self.checks.retain(|c| c.purpose != Purpose::Custody(id));
        let m = &mut self.messages[i];
        m.phase = Phase::Held;
        m.timer = None;
        emit_state(m, out);
    }

    /// A held message that never flooded goes back to Queued; it floods
    /// now if the clock is inside the window, else the window-open timer
    /// (armed in `run`) floods it when the window opens.
    fn requeue(&mut self, i: usize, now: Millis, wall: u32, out: &mut Vec<OutboxOutput>) {
        if self.in_window(wall) {
            self.requeue_and_flood(i, now, out);
        } else {
            self.messages[i].phase = Phase::Queued;
            emit_state(&mut self.messages[i], out);
        }
    }

    /// A held message that still owes its flood goes back to Queued and
    /// floods as a new message would.
    fn requeue_and_flood(&mut self, i: usize, now: Millis, out: &mut Vec<OutboxOutput>) {
        self.messages[i].phase = Phase::Queued;
        emit_state(&mut self.messages[i], out);
        self.flood(i, now, out);
    }

    fn enter_stored(&mut self, i: usize, out: &mut Vec<OutboxOutput>) {
        let id = self.messages[i].id;
        self.checks.retain(|c| c.purpose != Purpose::Custody(id));
        let m = &mut self.messages[i];
        m.phase = Phase::Stored;
        m.timer = None;
        m.no_depot_at = None;
        m.next_allowed = None;
        m.backoff = self.timers.check0;
        m.pending.clear();
        emit_state(m, out);
        persist(m, out);
    }

    fn retire(&mut self, i: usize, expired: bool, out: &mut Vec<OutboxOutput>) {
        let id = self.messages[i].id;
        self.checks.retain(|c| c.purpose != Purpose::Custody(id));
        let m = &mut self.messages[i];
        m.retired = true;
        out.push(OutboxOutput::State {
            message: id,
            state: OutboxState::Retired { expired },
        });
        out.push(OutboxOutput::Persist {
            message: id,
            value: Vec::new(),
        });
    }

    // ---- lookups ----

    fn index(&self, id: &MessageId) -> Option<usize> {
        self.messages.iter().position(|m| m.id == *id && !m.retired)
    }

    fn depot_index(&self, depot: DepotId) -> Option<usize> {
        self.depots.iter().position(|d| d.id == depot)
    }

    /// The first pinned depot, in invite order, that is not faulty, has a
    /// confirmed epoch and a path short enough to name in a request.
    fn pick_depot(&self, paths: &PathBook) -> Option<(DepotId, StoreEpoch, Path)> {
        self.depots.iter().find_map(|d| {
            if d.faulty {
                return None;
            }
            let epoch = d.current()?;
            let path = paths.best(d.id)?;
            if path.bytes().len() > MAX_REPLY_PATH {
                return None;
            }
            Some((d.id, epoch, path))
        })
    }

    fn in_window(&self, wall: u32) -> bool {
        wall == 0 || (self.valid_from <= wall && wall <= self.valid_until)
    }

    fn window_ended(&self, wall: u32) -> bool {
        wall != 0 && wall > self.valid_until
    }

    // ---- persistence ----

    /// Rebuilds a message from its record. Call for every stored record
    /// before [`Outbox::start`]. See [`Outbox::restore_bounded`] for records
    /// beyond the capacity.
    ///
    /// Errors: `UnknownVersion` for a newer format, `Truncated` or `Invalid`
    /// for a damaged record, `Invalid` when the outbox is full.
    pub fn restore(&mut self, value: &[u8]) -> Result<MessageId, Error> {
        let m = self.decode(value)?;
        self.push_restored(m)
    }

    fn decode(&self, value: &[u8]) -> Result<Message, Error> {
        let mut r = Reader::new(value);
        let m = decode_record(&self.keys, &mut r)?;
        r.end()?;
        Ok(m)
    }

    fn push_restored(&mut self, m: Message) -> Result<MessageId, Error> {
        if self.index(&m.id).is_some() {
            return Err(Error::Invalid("message restored twice"));
        }
        if self.messages.len() >= self.capacity {
            return Err(Error::Invalid("outbox full"));
        }
        let id = m.id;
        if id.sender_epoch == self.stream.epoch && id.sequence >= self.stream.next_sequence {
            self.stream.next_sequence = id.sequence.saturating_add(1);
        }
        self.messages.push(m);
        Ok(id)
    }

    /// As [`Outbox::restore`], but at capacity a Stored copy gives way, as
    /// for a new message (ADR 0037): an unstored record takes the room of
    /// the oldest Stored message restored so far, and a Stored record is
    /// dropped. Returns what became of the record: the message restored, if
    /// any, the one dropped (the record's own, or the one it replaced),
    /// whose record the host deletes, and an unstored record left unloaded
    /// and untouched on disk when every held message is unstored. Only a
    /// board whose capacity shrank holds more records than it can restore,
    /// so an unstored message is never deleted to make room on restart.
    pub fn restore_bounded(&mut self, value: &[u8]) -> Result<RestoreBounded, Error> {
        let m = self.decode(value)?;
        if self.messages.len() < self.capacity || self.index(&m.id).is_some() {
            return self.push_restored(m).map(|id| RestoreBounded {
                kept: Some(id),
                dropped: None,
                left: None,
            });
        }
        if m.phase == Phase::Stored {
            return Ok(RestoreBounded {
                kept: None,
                dropped: Some(m.id),
                left: None,
            });
        }
        let oldest = self
            .messages
            .iter()
            .enumerate()
            .filter(|(_, o)| o.phase == Phase::Stored)
            .min_by_key(|(_, o)| o.timestamp)
            .map(|(i, _)| i);
        match oldest {
            Some(i) => {
                let gone = self.messages.swap_remove(i).id;
                let id = self.push_restored(m)?;
                Ok(RestoreBounded {
                    kept: Some(id),
                    dropped: Some(gone),
                    left: None,
                })
            }
            None => Ok(RestoreBounded {
                kept: None,
                dropped: None,
                left: Some(m.id),
            }),
        }
    }

    /// Arms the timers of restored messages from `now` and reports their
    /// states. A restored message whose flood was confirmed transmitted is
    /// never flooded again: it waits `CHECK0` and checks. One flooded but
    /// never confirmed floods attempt 0 once more, inside the window, and
    /// the record marks it first, so that happens at most once.
    ///
    /// `epochs` are the epochs member sync has confirmed, per depot, oldest
    /// first. The outbox does not persist them: the host keeps them with
    /// member sync's state and passes them here after every restart. Custody
    /// at a depot no longer pinned, or in an epoch that is not the depot's
    /// newest, is dropped and the piece supplied again.
    pub fn start(
        &mut self,
        now: Millis,
        wall: u32,
        epochs: &[(DepotId, StoreEpoch)],
        paths: &mut PathBook,
        rng: &mut impl RngCore,
    ) -> Vec<OutboxOutput> {
        let mut out = Vec::new();
        for (d, e) in epochs {
            if let Some(di) = self.depot_index(*d) {
                let ds = &mut self.depots[di];
                if !ds.epochs.contains(e) {
                    if ds.epochs.is_full() {
                        ds.epochs.remove(0);
                    }
                    let _ = ds.epochs.push(*e);
                }
            }
        }
        let t = self.timers;
        let mut fresh: Vec<MessageId> = Vec::new();
        for m in &mut self.messages {
            if m.armed {
                continue;
            }
            fresh.push(m.id);
            m.armed = true;
            m.armed_at = now;
            let wall_age_ms = if wall != 0 && m.timestamp != 0 {
                u64::from(wall.saturating_sub(m.timestamp)) * 1000
            } else {
                0
            };
            m.keep_at = now.saturating_add(t.keep_max.saturating_sub(wall_age_ms));
            m.backoff = t.check0;
            if m.phase == Phase::Sent {
                m.timer = Some(now.saturating_add(t.check0));
            }
        }
        self.drop_unpinned(now, &mut out);
        for di in 0..self.depots.len() {
            let d = self.depots[di].id;
            let current = self.depots[di].current();
            self.drop_custody(now, d, current, false, &mut out);
        }
        for id in fresh {
            if let Some(i) = self.index(&id) {
                emit_state(&mut self.messages[i], &mut out);
            }
        }
        self.run(now, wall, false, paths, rng, &mut out);
        out
    }
}

/// Called after a piece was marked echoed, with `was` the message's
/// `transmitted()` before. Queued and every flood heard repeated or reported
/// sent: `Sent`, and `CHECK0` starts again. Whatever the phase, the first
/// time every piece is confirmed the record is persisted and the shown state
/// moves on from Queued.
fn echo_check(
    m: &mut Message,
    was: bool,
    now: Millis,
    check0: Millis,
    out: &mut Vec<OutboxOutput>,
) {
    if !m.transmitted() {
        return;
    }
    // Confirmed transmitted: never due a second flood again, whatever the
    // phase it was confirmed in.
    m.reflood = false;
    if m.phase == Phase::Queued {
        m.phase = Phase::Sent;
        m.timer = Some(now.saturating_add(check0));
    }
    emit_state(m, out);
    if !was {
        persist(m, out);
    }
}

fn emit_state(m: &mut Message, out: &mut Vec<OutboxOutput>) {
    let s = m.state();
    if m.shown != Some(s) {
        m.shown = Some(s);
        out.push(OutboxOutput::State {
            message: m.id,
            state: s,
        });
    }
}

fn persist(m: &Message, out: &mut Vec<OutboxOutput>) {
    out.push(OutboxOutput::Persist {
        message: m.id,
        value: encode_record(m),
    });
}

// ---- codec ----
//
// Record: version (1) || flags (1: bit 0 flooded, bit 1 stored, bit 2
// transmitted, bit 3 flooded again after a restart, version 3 only) ||
// message ID (18) || timestamp (4) || text length (2) || text ||
// pieces (1) || per piece: attempts sent (1) || evicted (1) || custody
// count (1) || per record: depot (4) || epoch (2) || attempt (1) ||
// evicted (1). Little-endian. No time values.

fn put_u16(w: &mut Vec<u8>, v: u16) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_id(w: &mut Vec<u8>, id: &MessageId) {
    w.extend_from_slice(&id.sender_prefix);
    put_u16(w, id.sender_epoch);
    put_u32(w, id.sequence);
    w.extend_from_slice(&id.digest);
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Truncated);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.arr4()?))
    }
    fn arr4(&mut self) -> Result<[u8; 4], Error> {
        let s = self.take(4)?;
        Ok([s[0], s[1], s[2], s[3]])
    }
    fn end(&self) -> Result<(), Error> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::BadLength)
        }
    }
}

fn get_id(r: &mut Reader) -> Result<MessageId, Error> {
    let sender_prefix = r.arr4()?;
    let sender_epoch = r.u16()?;
    let sequence = r.u32()?;
    let d = r.take(8)?;
    let mut digest = [0u8; 8];
    digest.copy_from_slice(d);
    Ok(MessageId {
        sender_prefix,
        sender_epoch,
        sequence,
        digest,
    })
}

fn encode_record(m: &Message) -> Vec<u8> {
    let mut w = Vec::new();
    w.push(if m.reflooded { RECORD_VERSION } else { 2 });
    let flags = u8::from(m.flooded)
        | (u8::from(m.phase == Phase::Stored) << 1)
        | (u8::from(m.transmitted()) << 2)
        | (u8::from(m.reflooded) << 3);
    w.push(flags);
    put_id(&mut w, &m.id);
    put_u32(&mut w, m.timestamp);
    put_u16(&mut w, m.text.len() as u16);
    w.extend_from_slice(m.text.as_bytes());
    w.push(m.pieces.len() as u8);
    for p in &m.pieces {
        w.push(p.sent());
        w.push(u8::from(p.evicted));
        w.push(p.reuse);
        w.push(p.confirmed.len() as u8);
        for (d, n) in &p.confirmed {
            w.extend_from_slice(&d.0);
            w.push(*n);
        }
        w.push(p.custody.len() as u8);
        for c in &p.custody {
            w.extend_from_slice(&c.depot.0);
            put_u16(&mut w, c.epoch.0);
            w.push(c.attempt);
            w.push(u8::from(c.evicted));
        }
    }
    w
}

fn decode_record(keys: &MemberKeys, r: &mut Reader) -> Result<Message, Error> {
    let version = r.u8()?;
    if version == 0 {
        return Err(Error::Invalid("record version"));
    }
    if version > RECORD_VERSION {
        return Err(Error::UnknownVersion);
    }
    let flags = r.u8()?;
    let known = if version >= 3 { 15 } else { 7 };
    if flags & !known != 0 || (flags & 12 != 0 && flags & 1 == 0) {
        return Err(Error::Invalid("record flags"));
    }
    let id = get_id(r)?;
    let timestamp = r.u32()?;
    let text_len = usize::from(r.u16()?);
    if text_len > MAX_TEXT {
        return Err(Error::TooLong);
    }
    let text =
        core::str::from_utf8(r.take(text_len)?).map_err(|_| Error::Invalid("text is not UTF-8"))?;
    let hdr = RecordHeader {
        version: INNER_VERSION,
        kind: KIND_TEXT,
        attempt: 0,
        sender_prefix: id.sender_prefix,
        sender_epoch: id.sender_epoch,
        sequence: id.sequence,
        timestamp,
    };
    let (records, digest) = build_pieces(keys, hdr, text)?;
    if digest != id.digest {
        return Err(Error::Invalid("record does not match its message"));
    }
    let np = usize::from(r.u8()?);
    if np != records.len() {
        return Err(Error::Invalid("piece count"));
    }
    let mut pieces = Vec::with_capacity(np);
    for rec in records {
        let mut p = Piece::new(rec);
        // Attempt values sent: each is persisted before it goes out, so the
        // next new value after a restart is this count.
        let sent = r.u8()?;
        if sent > ATTEMPTS || (flags & 1 == 0 && sent != 0) {
            return Err(Error::Invalid("attempts"));
        }
        for a in 0..sent {
            let (_, h) = attempt(keys, &p.record, a)?;
            let _ = p.hashes.push(h);
        }
        p.evicted = r.u8()? != 0;
        // Version 1 records have no reuse count: nothing left to reuse.
        if version >= 2 {
            p.reuse = r.u8()?;
            if p.reuse > sent {
                return Err(Error::Invalid("reuse"));
            }
        }
        let nconf = r.u8()?;
        for _ in 0..nconf {
            let d = DepotId(r.arr4()?);
            let n = r.u8()?;
            p.confirmed
                .push((d, n))
                .map_err(|_| Error::Invalid("confirmed"))?;
        }
        let nc = r.u8()?;
        for _ in 0..nc {
            let c = Custody {
                depot: DepotId(r.arr4()?),
                epoch: StoreEpoch(r.u16()?),
                attempt: r.u8()?,
                evicted: r.u8()? != 0,
            };
            if c.attempt >= sent {
                return Err(Error::Invalid("attempt"));
            }
            p.custody.push(c).map_err(|_| Error::Invalid("custody"))?;
        }
        pieces.push(p);
    }
    let flooded = flags & 1 != 0;
    let stored = flags & 2 != 0;
    let transmitted = flags & 4 != 0;
    let reflooded = flags & 8 != 0;
    let mut m = Message {
        id,
        timestamp,
        text: String::from(text),
        pieces,
        phase: Phase::Queued,
        flooded,
        shown: None,
        timer: None,
        no_depot_at: None,
        backoff: 0,
        next_allowed: None,
        rounds: 0,
        target: None,
        last_zero_hop: None,
        keep_at: 0,
        armed_at: 0,
        armed: false,
        pending: heapless::Vec::new(),
        retired: false,
        reflood: false,
        reflooded,
    };
    if flooded {
        for p in &mut m.pieces {
            if p.hashes.is_empty() {
                return Err(Error::Invalid("flooded without attempt 0"));
            }
            // Only a persisted confirmation counts: a message flooded but
            // never confirmed shows Queued again after a restart.
            p.echoed = transmitted || !p.custody.is_empty();
        }
        m.phase = if stored && m.all_held() {
            Phase::Stored
        } else if m.transmitted() || m.reflooded {
            // Confirmed, or already flooded again once: it waits `CHECK0`
            // and checks, as any flooded message.
            Phase::Sent
        } else {
            // The flood may never have left the radio: only a confirmed
            // flood counts as the one flood. The same bytes go again, so a
            // copy that did go out is dropped as a duplicate.
            m.reflood = true;
            Phase::Queued
        };
    }
    Ok(m)
}

#[cfg(test)]
mod tests;

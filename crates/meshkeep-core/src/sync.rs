//! Member sync: one member's sync with one pinned depot (meshkeep-spec
//! `docs/state-machines.md` section 2, with "Depot identity and the store
//! epoch", "Announce", "Request freshness" and "Order and feedback" from
//! `docs/wire-format.md`).
//!
//! One [`MemberSync`] runs per pinned depot. It is sans-IO: every call takes
//! the monotonic time and the random source, and [`MemberSync::next_deadline`]
//! says when to call again. The [`PathBook`] is shared with the outbox and the
//! other depots' machines, so it is passed in on every call.
//!
//! What it holds per depot: confirmed epochs (current last), the send counter
//! of the last accepted announcement, the largest depot time learned
//! ([`DepotTime`], RAM only), the list cursor, the prefixes it knows it holds
//! and those it lacks. Paths live in the [`PathBook`].
//!
//! **Epochs.** An announcement never confirms an epoch. One from an epoch not
//! yet confirmed triggers a list with a fresh tag, at most once per 10
//! minutes, stamped with that announcement's depot time; only a MACed list or
//! status answering one of this member's own tags confirms a new epoch. An
//! epoch confirmed earlier and since replaced is ignored. The outbox follows
//! the same rule for a code 1 status answering one of its check tags and
//! reports the epoch with `OutboxOutput::EpochConfirmed`, which the host
//! passes here as [`SyncInput::EpochConfirmed`], so the epochs this machine
//! persists stay the one record of what the member has confirmed.
//!
//! **Depot time.** Requests are stamped with exactly the largest depot time
//! learned from MAC-verified announcements in the current confirmed epoch and
//! from statuses answering this member's tags, or 0 when none is held or it
//! was learned over 23 hours ago by the local clock. A confirmed new epoch
//! replaces the value with the reply's. A list carries no depot time, so a
//! list that confirms an epoch replaces it with the time the confirming list
//! was stamped with, which that depot reported and has now answered.
//!
//! **Persistence.** [`SyncOutput::Persist`] carries the record (confirmed
//! epochs, cursor, last accepted send counter) when an epoch is confirmed
//! and when a sync ends in `Idle` with something changed. Never per packet or
//! timer. [`MemberSync::restore`] starts from it in `Unknown`, with no depot
//! time, so the first request is stamped 0.
//!
//! **Sharing the channel** (state machines, "Sharing the channel"). A list
//! prompted by an announcement waits `FETCH_BACKOFF`. One request is in
//! flight at a time, and it stays in flight while its reply is arriving:
//! `REQ_WAIT` runs from the request or the last packet of its reply heard, and
//! a status that says replays are to follow does not end it. An unanswered
//! request, a confirming list included, is asked again on this machine's own
//! `RETRY` timer, along the last path dropped as stale if no other is known,
//! so being behind never waits for the depot's next announcement.
//!
//! **Bounds.** At most [`MAX_EPOCHS`] confirmed epochs, and the limits in
//! [`SyncLimits`] (defaults [`MAX_KNOWN`] held packets, [`MAX_ATTEMPTS`]
//! attempt prefixes and [`MAX_LACKING`] lacking prefixes; oldest forgotten
//! first). A list page is asked for only when a whole page fits. One request
//! is in flight, and with `feature = "raptorq"` one push batch at a time and a
//! small cache of recent payloads to pre-fill its source symbols.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use rand_core::RngCore;

use crate::channel;
use crate::error::Error;
#[cfg(any(feature = "raptorq", test))]
use crate::identity::canonicalize;
use crate::identity::content_hash;
use crate::keys::{LinkKeys, MemberKeys};
use crate::link::request::{MAX_GET_PREFIXES, MAX_LIST_ENTRIES, MAX_REPLY_PATH, SINCE_ALIGN};
use crate::link::{self, Announce, LinkHeader, LinkKind, List, Op, Request, Status, StatusCode};
use crate::message::attempt_prefixes;
use crate::observe::Observed;
use crate::paths::{PATH_STALE, PathBook};
use crate::raw::{PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, Route};
use crate::record;
use crate::time::{Millis, jitter};
use crate::types::{DepotId, PacketHash, Path, Prefix, StoreEpoch};

/// A depot time learned longer ago than this, by the local clock, is not
/// used: requests are stamped 0 (wire format, Request freshness). Under 24 h
/// because a depot drops a stamp over 24 h old without a status. The depot's
/// own view of a stamp's age can exceed the member's: each depot start adds
/// up to 32 minutes of running time, and a member clock may stop in sleep. So
/// a held value over [`DEPOT_TIME_FRESH`] old is tried once and, unanswered,
/// followed by stamps of 0 (see [`DepotTime::stamp`]); a same-epoch reply
/// with a lower time re-arms the try. A depot answers a stamp of 0, or one
/// 2 to 24 hours old, with a code 1 status, and one ahead of its clock shows
/// the depot went back.
pub const DEPOT_TIME_TTL: Millis = 23 * 3_600_000;
/// A held depot time this young is always stamped: the depot answers it.
pub const DEPOT_TIME_FRESH: Millis = 2 * 3_600_000;
/// Confirmed epochs remembered per depot, current last.
pub const MAX_EPOCHS: usize = 8;
/// Held packet prefixes remembered (the packet heard and its attempt 0).
/// The oldest is forgotten first.
pub const MAX_KNOWN: usize = 1024;
/// Prefixes of attempts 1 to 15 of recently held packets, so a resend of a
/// held message is not taken as lacking: 64 packets' worth. Resends follow
/// a message soon, so only recent ones matter. The oldest is forgotten first.
pub const MAX_ATTEMPTS: usize = 1024;
/// Most prefixes lacking at once. A list page (32) is asked for only when it
/// fits.
pub const MAX_LACKING: usize = 128;
/// More than this many lacking: ask for an area push instead of gets.
pub const PUSH_ABOVE: usize = 8;

/// Per-sync memory limits. [`Default`] gives today's constants.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SyncLimits {
    /// Held packet prefixes remembered, FIFO in this member's hearing order.
    /// A held packet in a depot's newest `CATCHUP_LORA` stays known for at
    /// least `known - 2 * CATCHUP_LORA` further prefixes; see
    /// [`MemberSync::with_limits`].
    pub known: usize,
    /// Attempt prefix slots remembered.
    pub attempts: usize,
    /// Most prefixes lacking at once.
    pub lacking: usize,
}

impl Default for SyncLimits {
    fn default() -> Self {
        Self {
            known: MAX_KNOWN,
            attempts: MAX_ATTEMPTS,
            lacking: MAX_LACKING,
        }
    }
}
/// Gets of one prefix answered without it before it is given up.
const MAX_GET_TRIES: u8 = 3;
/// Rounds of an area push before falling back to gets.
#[cfg(feature = "raptorq")]
const MAX_ROUNDS: u8 = 3;
/// Push decodes per call into the sync; more wait for the next tick, so no
/// call blocks for long on a slow listener.
#[cfg(feature = "raptorq")]
const DECODES_PER_CALL: usize = 2;
/// Decoders kept without the batch packet, one per batch ID, K and T heard,
/// so a forged first symbol cannot pin them.
#[cfg(feature = "raptorq")]
const MAX_GUESSES: usize = 4;
#[cfg(feature = "raptorq")]
use crate::fec::push::MAX_DECODES;
/// Recent payloads kept to pre-fill a push batch's source symbols.
#[cfg(feature = "raptorq")]
const PAYLOAD_CACHE: usize = 32;
const RECORD_VERSION: u8 = 2;
/// Version (1), depot (4), epoch count (1), cursor (4), counter flag (1),
/// counter (4) and the "earlier messages on the depot" flag (1), plus 2 bytes
/// per epoch. Version 1 had no flag byte (one byte shorter).
const RECORD_FIXED: usize = 16;

/// Timer values (state machines, "Shared timers"). A struct so a simulator
/// can vary them; [`Default`] gives the spec values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SyncTimers {
    /// `REQ_WAIT`: from a request to giving up on its replies.
    pub req_wait: Millis,
    /// `FETCH_BACKOFF`: random wait before a get, lower and upper bound.
    pub fetch_backoff_min: Millis,
    pub fetch_backoff_max: Millis,
    /// Random wait before a list prompted by an announcement, lower and
    /// upper bound: `FETCH_BACKOFF` again, so the members that heard it do
    /// not all ask at once.
    pub react_min: Millis,
    pub react_max: Millis,
    /// `RECONNECT_WAIT`: after a reconnect, wait this long for an
    /// announcement before listing.
    pub reconnect_wait: Millis,
    /// `CATCHUP_LORA`: most packets a late joiner lists over LoRa unasked.
    pub catchup_lora: u32,
    /// `RETRY`: wait before asking again after a request went unanswered,
    /// and its ceiling `RETRY_MAX`.
    pub retry_min: Millis,
    pub retry_max: Millis,
    /// Backoff after a code 2 status or a refused push: first value and
    /// ceiling.
    pub backoff_min: Millis,
    pub backoff_max: Millis,
    /// Least gap between two confirming lists to one depot.
    pub confirm_gap: Millis,
    /// Connected this long with no announcement from the depot: list.
    pub quiet: Millis,
    /// `PUSH_QUIET`: a push round is over when nothing of its batch has
    /// been heard for this long.
    pub push_quiet: Millis,
    /// Random wait before a need once the round is over, lower and upper
    /// bound.
    pub need_min: Millis,
    pub need_max: Millis,
    /// After an epoch change with the newest index unknown, wait this long
    /// for an announcement before scanning the new store by lists.
    pub announce_wait: Millis,
}

impl Default for SyncTimers {
    fn default() -> Self {
        Self {
            req_wait: 30_000,
            fetch_backoff_min: 2_000,
            fetch_backoff_max: 10_000,
            react_min: 2_000,
            react_max: 10_000,
            reconnect_wait: 120_000,
            catchup_lora: 64,
            retry_min: 10_000,
            retry_max: 600_000,
            backoff_min: 120_000,
            backoff_max: 1_800_000,
            confirm_gap: 600_000,
            quiet: 1_800_000,
            push_quiet: 20_000,
            need_min: 2_000,
            need_max: 10_000,
            announce_wait: 1_800_000,
        }
    }
}

/// The largest depot time learned from one depot in its current confirmed
/// epoch, and when it was learned by the local clock. RAM only.
///
/// Shared by member sync and the outbox, so both stamp requests the same way
/// (wire format, Request freshness).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct DepotTime {
    /// Value, whether a request was already stamped with it while over
    /// [`DEPOT_TIME_FRESH`] old (the next one is stamped 0), and when it was
    /// learned. Packed so the Option takes the bool's niche.
    value: Option<(u32, bool, Millis)>,
}

impl DepotTime {
    /// Keeps the larger of the value held and `t`. `refresh` also restarts
    /// the value's age when `t` equals it: a status answering our own fresh
    /// tag is current, a replayed announcement may not be. A reply with a
    /// lower nonzero time in the same epoch proves the depot went back, so it
    /// re-arms the one held-stamp try.
    pub fn learn(&mut self, now: Millis, t: u32, refresh: bool) {
        match self.value {
            Some((v, tried, at)) if t < v => {
                if refresh && tried && t != 0 {
                    self.value = Some((v, false, at));
                }
            }
            Some((v, _, _)) if t == v && !refresh => {}
            _ => self.value = Some((t, false, now)),
        }
    }

    /// Takes `t` whatever is held: a new epoch's log may restart lower.
    pub fn replace(&mut self, now: Millis, t: u32) {
        self.value = Some((t, false, now));
    }

    /// Forgets the value.
    pub fn clear(&mut self) {
        self.value = None;
    }

    /// What the next request would be stamped with, without taking it.
    pub fn peek(&self, now: Millis) -> u32 {
        match self.value {
            Some((v, tried, at)) => {
                let age = now.saturating_sub(at);
                if age <= DEPOT_TIME_FRESH || (age <= DEPOT_TIME_TTL && !tried) {
                    v
                } else {
                    0
                }
            }
            None => 0,
        }
    }

    /// What to stamp a request with, and note it was used: exactly the value
    /// held, never extrapolated. A value over 2 hours old is tried once; if
    /// nothing is learned from the depot afterwards, requests are stamped 0
    /// (they are answered with a status, which a stamp the depot finds over
    /// 24 hours old is not) until a fresh time is learned or a same-epoch
    /// reply below it re-arms the try. 0 too if there is none or it was
    /// learned over 23 hours ago.
    pub fn stamp(&mut self, now: Millis) -> u32 {
        let v = self.peek(now);
        if let Some((_, tried, at)) = &mut self.value
            && v != 0
            && now.saturating_sub(*at) > DEPOT_TIME_FRESH
        {
            *tried = true;
        }
        v
    }
}

/// What member sync is told.
#[derive(Clone, Copy, Debug)]
pub enum SyncInput<'a> {
    /// Any raw packet the radio decoded. Announcements, statuses, lists,
    /// replays, push traffic and other members' needs from this depot are
    /// used, and channel packets mark what the member holds.
    RawHeard { raw: &'a RawPacket },
    /// The companion connected or rebooted.
    CompanionConnected,
    /// The member holds this packet (from anywhere the host knows of),
    /// named by its content hash.
    PacketHeld { hash: PacketHash },
    /// A sequence gap within 32 in a stream.
    SequenceGap { stream: ([u8; 4], u16) },
    /// The outbox has a message waiting for a depot and every path to this
    /// one has gone stale: list now, on this machine's retry timer, rather
    /// than at the next quiet list. An answer restores the path.
    PathWanted,
    /// The user asks for older history from this depot.
    FetchOlder { depot: DepotId },
    /// The outbox confirmed an epoch of this depot from a code 1 status
    /// answering one of its tags, with that status's depot time.
    EpochConfirmed { epoch: StoreEpoch, depot_time: u32 },
    /// A timer may be due.
    Tick,
}

/// What member sync asks of its host, in order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SyncOutput {
    /// Put this raw packet on air. Boxed, like Deliver, so the enum stays
    /// small in a handle's outputs Vec.
    Transmit { raw: Box<heapless::Vec<u8, 256>> },
    /// A channel packet payload recovered from a replay or a push, its outer
    /// MAC, trailer and inner tag checked. Handle it as a received packet.
    Deliver {
        payload: Box<heapless::Vec<u8, 184>>,
    },
    /// A new epoch is confirmed for the depot: tell the outbox.
    EpochConfirmed { depot: DepotId, epoch: StoreEpoch },
    /// Up to date with the depot as of `now`.
    CheckedAt { depot: DepotId, now: Millis },
    /// An accepted announcement and the prefixes it lists.
    Announcement {
        depot: DepotId,
        prefixes: Vec<Prefix>,
    },
    /// Store this record durably, replacing the last.
    Persist { value: Vec<u8> },
    /// Catch-up skipped older entries on the depot (`earlier`), or a fetch
    /// of older history listed back to the start (`!earlier`). Sent on a
    /// change only.
    EarlierOnDepot { depot: DepotId, earlier: bool },
}

/// The machine's state as in the spec's table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SyncState {
    Unknown,
    Idle,
    Reconnecting,
    Listing,
    Fetching,
    Pushing,
    Backoff,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Resume {
    Listing,
    Fetching,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Unknown,
    Idle,
    Reconnecting {
        until: Millis,
    },
    Listing,
    Fetching,
    /// Only with `feature = "raptorq"`; without it lacking packets are got.
    #[cfg_attr(not(feature = "raptorq"), allow(dead_code))]
    Pushing,
    Backoff {
        until: Millis,
        resume: Resume,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Purpose {
    /// A list sent to confirm an epoch heard in an announcement.
    Confirm,
    List,
    Get,
    #[cfg(feature = "raptorq")]
    Push,
}

#[derive(Clone, Debug)]
struct Pending {
    tag: [u8; 4],
    epoch: StoreEpoch,
    path: Path,
    purpose: Purpose,
    op: Op,
    /// When it was sent, or when the last packet of its reply was heard:
    /// `REQ_WAIT` runs from here.
    wait_from: Millis,
    stamp: u32,
    /// Already resent once after a code 1 status.
    refreshed: bool,
    /// Some reply (a replay, or a status with replays to follow) came back
    /// for it.
    answered: bool,
    /// A status marked every prefix of the get as held. A depot sends a
    /// status to a get only when something asked for is not replayed, so
    /// this one means a replay does not fit the path.
    omitted: bool,
    /// The phase when it was sent. A confirming list that changes nothing
    /// returns to it, deadline and all.
    prior: Phase,
}

/// A confirming list waiting to be sent, or sent again.
#[derive(Clone, Debug)]
struct Confirm {
    epoch: StoreEpoch,
    op: Op,
    stamp: u32,
    /// Not sent before this.
    at: Millis,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Lack {
    prefix: Prefix,
    /// Arrival index, when a list named it.
    index: Option<u32>,
    /// `FETCH_BACKOFF`: no get before this.
    due: Millis,
    /// Gets for it alone that the depot answered with a status saying it
    /// holds it, and no replay.
    tries: u8,
    /// A get with it was answered that way: ask for it alone.
    alone: bool,
}

#[cfg(feature = "raptorq")]
struct PushRound {
    /// With the batch packet, its decoder alone. Without it, one per batch
    /// ID, K and T heard, at most [`MAX_GUESSES`].
    decoders: Vec<crate::fec::push::BatchDecoder>,
    /// Decoding is left over: tick again at this time.
    busy_at: Option<Millis>,
    /// Decodes run this round, by every decoder it has had: at most
    /// [`MAX_DECODES`](crate::fec::push::MAX_DECODES).
    decodes: u16,
    /// Needs sent or suppressed.
    rounds: u8,
    /// When to decide on the next need.
    need_at: Option<Millis>,
    /// A need for this batch with a count at least ours was heard.
    suppressed: bool,
    /// Give up waiting for symbols after a need.
    wait_until: Option<Millis>,
}

#[cfg(feature = "raptorq")]
impl PushRound {
    /// The decoder a need speaks for: the batch packet's, or else the guess
    /// with the most symbols.
    fn lead(&self) -> Option<&crate::fec::push::BatchDecoder> {
        self.decoders
            .iter()
            .find(|d| d.has_batch())
            .or_else(|| self.decoders.iter().max_by_key(|d| d.heard()))
    }
}

/// One member's sync with one pinned depot.
pub struct MemberSync {
    keys: MemberKeys,
    link: LinkKeys,
    depot: DepotId,
    timers: SyncTimers,
    limits: SyncLimits,
    phase: Phase,
    epochs: heapless::Vec<StoreEpoch, MAX_EPOCHS>,
    seen: Option<u32>,
    time: DepotTime,
    cursor: u32,
    /// Newest index of the last MAC-verified announcement, with its epoch.
    newest: Option<(StoreEpoch, u32)>,
    /// The newest index announced in an epoch not confirmed yet.
    newest_next: Option<(StoreEpoch, u32)>,
    confirm_at: Option<Millis>,
    /// Start of the quiet period: the last accepted announcement, or the
    /// last list it triggered.
    quiet_from: Option<Millis>,
    pending: Option<Pending>,
    /// A confirming list to send once `at` is reached and nothing is in
    /// flight.
    confirm: Option<Confirm>,
    /// A list prompted by an announcement goes at this time.
    list_at: Option<Millis>,
    backoff: Millis,
    /// Requests unanswered in a row.
    retry: u32,
    known: VecDeque<Prefix>,
    attempts: VecDeque<Prefix>,
    lacking: Vec<Lack>,
    /// When the last lacking prefix was learned, and its backoff.
    lack_due: Option<(Millis, Millis)>,
    /// The next list starts here (exclusive).
    list_pos: u32,
    /// Pages remain after the last list reply.
    list_more: bool,
    /// Listing older history: stop once `through` reaches this.
    older_stop: Option<u32>,
    /// A catch-up from cursor 0 (late joiner, or a new epoch): list entries
    /// at or below this index are older than the newest `CATCHUP_LORA` and
    /// are neither fetched nor listed for. It only ever rises.
    catchup_floor: Option<u32>,
    /// Since when the member has waited for an announcement to learn the
    /// newest index of the current epoch.
    newest_wait: Option<Millis>,
    /// A list-only scan from the epoch's first index (no announcement came):
    /// the floor follows the highest index listed, so only the newest
    /// `CATCHUP_LORA` lacking are kept.
    scan: bool,
    /// An area push failed in this fetch; use gets until nothing lacks.
    push_failed: bool,
    /// Last told `EarlierOnDepot`. Persisted in the record.
    earlier: bool,
    persisted: Vec<u8>,
    /// What was last heard from the depot, for the dashboard. RAM only.
    observed: Observed,
    /// Unix seconds at the current input, set by the host-facing member.
    wall: Option<u32>,
    #[cfg(feature = "raptorq")]
    push: Option<PushRound>,
    #[cfg(feature = "raptorq")]
    cache: VecDeque<heapless::Vec<u8, 184>>,
}

/// See [`MemberSync::verify_payload`].
fn verify_payload(keys: &MemberKeys, payload: &[u8]) -> Option<(Prefix, [Prefix; 16])> {
    let rec = channel::open(keys, payload).ok()?;
    record::open(keys, &rec).ok()?;
    let attempts = attempt_prefixes(keys, &rec).ok()?;
    Some((content_hash(payload).prefix(), attempts))
}

/// The trailer and inner tag of a payload check out: [`verify_payload`]
/// without the attempt prefixes.
#[cfg(feature = "raptorq")]
fn opens(keys: &MemberKeys, payload: &[u8]) -> bool {
    channel::open(keys, payload)
        .ok()
        .is_some_and(|rec| record::open(keys, &rec).is_ok())
}

/// Adds `p` to a bounded FIFO set, forgetting the oldest when full.
fn remember(set: &mut VecDeque<Prefix>, p: Prefix, cap: usize) {
    if !set.contains(&p) {
        if set.len() >= cap {
            set.pop_front();
        }
        set.push_back(p);
    }
}

fn round_since(i: u32) -> u32 {
    i - i % SINCE_ALIGN
}

/// True if an overheard need (`count`, `missing`) for our batch will also
/// serve us, so ours can be cancelled (wire format section 6, Order and
/// feedback). The depot answers a need with a bitmap with only the source
/// symbols it names, so only an empty bitmap with a count at least ours, or
/// a bitmap naming every source symbol we miss, serves us.
#[cfg(feature = "raptorq")]
fn need_serves(count: u8, missing: u32, our_count: u8, our_missing: u32) -> bool {
    if missing == 0 {
        count >= our_count
    } else {
        our_missing != 0 && missing & our_missing == our_missing
    }
}

fn between(rng: &mut impl RngCore, lo: Millis, hi: Millis) -> Millis {
    if hi <= lo {
        lo
    } else {
        lo + rng.next_u64() % (hi - lo + 1)
    }
}

impl MemberSync {
    pub fn new(keys: MemberKeys, depot: DepotId, timers: SyncTimers) -> Self {
        Self::with_limits(keys, depot, timers, SyncLimits::default())
    }

    /// A sync with explicit memory limits.
    ///
    /// The `known` capacity is never smaller than two entries per packet in
    /// the newest `CATCHUP_LORA` (`2 * timers.catchup_lora`), so one full
    /// catch-up window always fits without evicting itself: a held packet can
    /// take two entries (its content hash and its attempt 0 prefix). `known`
    /// is FIFO in this member's hearing order, not depot index order, so a
    /// held packet stays known while fewer than
    /// `known - 2 * CATCHUP_LORA` further prefixes have been noted since. With
    /// the radio profile (known 256, CATCHUP_LORA 64) that is 128 further
    /// prefixes. Packets a depot never stored still count as noted prefixes
    /// and can push the window out after that, after which sync may fetch a
    /// held packet again.
    pub fn with_limits(
        keys: MemberKeys,
        depot: DepotId,
        timers: SyncTimers,
        limits: SyncLimits,
    ) -> Self {
        let link = keys.link(depot);
        let mut limits = limits;
        let catchup_entries = (timers.catchup_lora as usize).saturating_mul(2);
        limits.known = limits.known.max(catchup_entries);
        Self {
            keys,
            link,
            depot,
            timers,
            limits,
            phase: Phase::Unknown,
            epochs: heapless::Vec::new(),
            seen: None,
            time: DepotTime::default(),
            cursor: 0,
            newest: None,
            newest_next: None,
            confirm_at: None,
            quiet_from: None,
            pending: None,
            confirm: None,
            list_at: None,
            backoff: 0,
            retry: 0,
            known: VecDeque::new(),
            attempts: VecDeque::new(),
            lacking: Vec::new(),
            lack_due: None,
            list_pos: 0,
            list_more: false,
            older_stop: None,
            catchup_floor: None,
            newest_wait: None,
            scan: false,
            push_failed: false,
            earlier: false,
            persisted: Vec::new(),
            observed: Observed::default(),
            wall: None,
            #[cfg(feature = "raptorq")]
            push: None,
            #[cfg(feature = "raptorq")]
            cache: VecDeque::new(),
        }
    }

    /// Starts from a record [`SyncOutput::Persist`] carried. The state is
    /// `Unknown` until an announcement is accepted; no depot time is held.
    ///
    /// A newer format is [`Error::UnknownVersion`]; a record for another
    /// depot or a damaged one is [`Error::Invalid`] or a length error.
    pub fn restore(
        keys: MemberKeys,
        depot: DepotId,
        timers: SyncTimers,
        value: &[u8],
    ) -> Result<Self, Error> {
        Self::restore_with_limits(keys, depot, timers, SyncLimits::default(), value)
    }

    /// [`MemberSync::restore`] with explicit memory limits.
    pub fn restore_with_limits(
        keys: MemberKeys,
        depot: DepotId,
        timers: SyncTimers,
        limits: SyncLimits,
        value: &[u8],
    ) -> Result<Self, Error> {
        let (&version, rest) = value.split_first().ok_or(Error::Truncated)?;
        if version > RECORD_VERSION {
            return Err(Error::UnknownVersion);
        }
        if version == 0 {
            return Err(Error::Invalid("record version"));
        }
        // Version 1 records end after the counter, with no earlier flag.
        let fixed = if version == 1 {
            RECORD_FIXED - 2
        } else {
            RECORD_FIXED - 1
        };
        if rest.len() < fixed {
            return Err(Error::Truncated);
        }
        if rest[..4] != depot.0 {
            return Err(Error::Invalid("record names another depot"));
        }
        let n = usize::from(rest[4]);
        if n > MAX_EPOCHS {
            return Err(Error::Invalid("epoch count"));
        }
        if rest.len() != fixed + 2 * n {
            return Err(Error::BadLength);
        }
        let mut s = Self::with_limits(keys, depot, timers, limits);
        let mut at = 5;
        for _ in 0..n {
            let e = StoreEpoch(u16::from_le_bytes([rest[at], rest[at + 1]]));
            at += 2;
            if s.epochs.contains(&e) {
                return Err(Error::Invalid("epoch repeated"));
            }
            // n is at most MAX_EPOCHS.
            let _ = s.epochs.push(e);
        }
        s.cursor = u32::from_le_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
        at += 4;
        let counter = u32::from_le_bytes([rest[at + 1], rest[at + 2], rest[at + 3], rest[at + 4]]);
        s.seen = match rest[at] {
            0 => None,
            1 => Some(counter),
            _ => return Err(Error::Invalid("counter flag")),
        };
        if version >= 2 {
            s.earlier = match rest[at + 5] {
                0 => false,
                1 => true,
                _ => return Err(Error::Invalid("earlier flag")),
            };
        }
        s.list_pos = s.cursor;
        s.persisted = value.to_vec();
        Ok(s)
    }

    /// The record: format version, depot, confirmed epochs (current last),
    /// cursor, and the last accepted send counter.
    pub fn record(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(RECORD_FIXED + 2 * self.epochs.len());
        w.push(RECORD_VERSION);
        w.extend_from_slice(&self.depot.0);
        w.push(self.epochs.len() as u8);
        for e in &self.epochs {
            w.extend_from_slice(&e.0.to_le_bytes());
        }
        w.extend_from_slice(&self.cursor.to_le_bytes());
        w.push(u8::from(self.seen.is_some()));
        w.extend_from_slice(&self.seen.unwrap_or(0).to_le_bytes());
        w.push(u8::from(self.earlier));
        w
    }

    /// Whether older history sits on the depot, not pulled. Restored from the
    /// record; the member tells the host at start.
    pub fn earlier_on_depot(&self) -> bool {
        self.earlier
    }

    pub fn depot(&self) -> DepotId {
        self.depot
    }

    /// Confirmed epochs, oldest first; the last is current. The outbox
    /// starts from these.
    pub fn epochs(&self) -> &[StoreEpoch] {
        &self.epochs
    }

    pub fn cursor(&self) -> u32 {
        self.cursor
    }

    /// What a request sent now would be stamped with.
    pub fn stamp(&self, now: Millis) -> u32 {
        self.time.peek(now)
    }

    pub fn state(&self) -> SyncState {
        match self.phase {
            Phase::Unknown => SyncState::Unknown,
            Phase::Idle => SyncState::Idle,
            Phase::Reconnecting { .. } => SyncState::Reconnecting,
            Phase::Listing => SyncState::Listing,
            Phase::Fetching => SyncState::Fetching,
            Phase::Pushing => SyncState::Pushing,
            Phase::Backoff { .. } => SyncState::Backoff,
        }
    }

    /// Prefixes still lacking.
    /// True while a reply to one of this machine's requests is due or still
    /// arriving: the member sends this depot nothing else meanwhile (state
    /// machines, "Sharing the channel").
    pub fn reply_due(&self) -> bool {
        if self.pending.is_some() {
            return true;
        }
        #[cfg(feature = "raptorq")]
        if let Some(r) = &self.push {
            return r.need_at.is_some() || r.wait_until.is_some();
        }
        false
    }

    /// The host is holding this machine's request back from the radio, or
    /// hands it over now: `REQ_WAIT` runs from here.
    pub fn request_held(&mut self, now: Millis) {
        if let Some(p) = &mut self.pending
            && !p.answered
        {
            p.wait_from = now;
        }
    }

    pub fn lacking(&self) -> impl Iterator<Item = Prefix> + '_ {
        self.lacking.iter().map(|l| l.prefix)
    }

    #[cfg(test)]
    pub(crate) fn test_counts(&self) -> (usize, usize, usize) {
        (self.known.len(), self.attempts.len(), self.lacking.len())
    }

    #[cfg(test)]
    pub(crate) fn test_limits(&self) -> SyncLimits {
        self.limits
    }

    /// What was last heard from the depot.
    pub(crate) fn observed(&self) -> &Observed {
        &self.observed
    }

    /// Sets the wall clock for the next input; `None` when unknown.
    pub(crate) fn set_wall(&mut self, unix: Option<u32>) {
        self.wall = unix;
    }

    pub fn handle(
        &mut self,
        now: Millis,
        input: SyncInput,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
    ) -> Vec<SyncOutput> {
        let mut out = Vec::new();
        if self.quiet_from.is_none() {
            self.quiet_from = Some(now);
        }
        match input {
            SyncInput::RawHeard { raw } => self.on_raw(now, raw, paths, rng, &mut out),
            SyncInput::CompanionConnected => {
                if self.phase == Phase::Idle {
                    self.phase = Phase::Reconnecting {
                        until: now.saturating_add(self.timers.reconnect_wait),
                    };
                }
            }
            SyncInput::PacketHeld { hash } => {
                self.note_held(&[hash.prefix()]);
            }
            SyncInput::SequenceGap { .. } | SyncInput::PathWanted => {
                if self.phase == Phase::Idle {
                    self.start_list(now, paths, rng, &mut out);
                }
            }
            SyncInput::FetchOlder { depot } => {
                if depot == self.depot
                    && matches!(self.phase, Phase::Idle | Phase::Unknown)
                    && self.current().is_some()
                {
                    self.older_stop = Some(self.cursor);
                    self.catchup_floor = None;
                    self.list_pos = 0;
                    self.list_page(now, paths, rng, &mut out);
                }
            }
            SyncInput::EpochConfirmed { epoch, depot_time } => {
                if !self.epochs.contains(&epoch) {
                    self.confirm_epoch(now, epoch, depot_time, false, &mut out);
                    self.pending = None;
                    self.start_list(now, paths, rng, &mut out);
                }
            }
            SyncInput::Tick => {}
        }
        self.run(now, paths, rng, &mut out);
        out
    }

    pub fn next_deadline(&self) -> Option<Millis> {
        let mut next: Option<Millis> = None;
        let mut take = |t: Millis| next = Some(next.map_or(t, |n| n.min(t)));
        if let Some(p) = &self.pending {
            take(p.wait_from.saturating_add(self.timers.req_wait));
        } else if let Some(c) = &self.confirm
            && !matches!(self.phase, Phase::Backoff { .. })
        {
            take(c.at);
        }
        match self.phase {
            Phase::Listing if self.pending.is_none() => {
                if let Some(t) = self.list_at {
                    take(t);
                }
            }
            Phase::Reconnecting { until } | Phase::Backoff { until, .. } => take(until),
            Phase::Idle => {
                if self.current().is_some()
                    && let Some(q) = self.quiet_from
                {
                    take(q.saturating_add(self.timers.quiet));
                }
                if self.cursor == 0
                    && let Some(w) = self.newest_wait
                {
                    take(w.saturating_add(self.timers.announce_wait));
                }
            }
            Phase::Fetching if self.pending.is_none() => {
                if let Some(d) = self.lacking.iter().map(|l| l.due).min() {
                    take(d);
                }
            }
            #[cfg(feature = "raptorq")]
            Phase::Pushing => {
                if let Some(p) = &self.push {
                    if let Some(t) = p.busy_at {
                        take(t);
                    }
                    if let Some(t) = p.need_at {
                        take(t);
                    }
                    if let Some(t) = p.wait_until {
                        take(t);
                    }
                }
            }
            _ => {}
        }
        next
    }

    // ---- timers ----

    fn run(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if let Some(p) = &self.pending
            && now >= p.wait_from.saturating_add(self.timers.req_wait)
        {
            let p = self.pending.take();
            if let Some(p) = p {
                self.request_expired(now, p, paths, rng, out);
            }
        }
        if self.pending.is_none()
            && !matches!(self.phase, Phase::Backoff { .. })
            && self.confirm.as_ref().is_some_and(|c| now >= c.at)
        {
            self.send_confirm(now, paths, rng, out);
        }
        match self.phase {
            Phase::Listing if self.pending.is_none() && self.list_at.is_some_and(|t| now >= t) => {
                self.start_list(now, paths, rng, out)
            }
            Phase::Reconnecting { until } if now >= until => self.start_list(now, paths, rng, out),
            Phase::Backoff { until, resume } if now >= until => {
                self.resume(now, resume, paths, rng, out)
            }
            Phase::Idle => {
                let quiet = self
                    .quiet_from
                    .is_some_and(|q| now >= q.saturating_add(self.timers.quiet));
                let waited = self.cursor == 0
                    && self
                        .newest_wait
                        .is_some_and(|w| now >= w.saturating_add(self.timers.announce_wait));
                if self.current().is_some() && (quiet || waited) {
                    self.start_list(now, paths, rng, out);
                }
            }
            Phase::Fetching if self.pending.is_none() => self.fetch_step(now, paths, rng, out),
            #[cfg(feature = "raptorq")]
            Phase::Pushing => self.push_timers(now, paths, rng, out),
            _ => {}
        }
    }

    fn request_expired(
        &mut self,
        now: Millis,
        p: Pending,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if p.answered {
            // Some replays came: the path works. What did not arrive is
            // lacking again, after a fresh backoff.
            // The depot held everything asked and still sent a status: some
            // replay does not fit the path. Which one is known only for a get
            // of one prefix, so what still lacks is asked for alone from now
            // on, and a get for it alone answered that way counts towards
            // `MAX_GET_TRIES`. A replay lost on air is never counted: a get
            // for one packet that fits is answered by the replay with no
            // status.
            if let (true, Op::Get { prefixes }) = (p.omitted, &p.op) {
                let single = prefixes.len() == 1;
                for l in &mut self.lacking {
                    if prefixes.contains(&l.prefix) {
                        if single {
                            l.tries = l.tries.saturating_add(1);
                        } else {
                            l.alone = true;
                        }
                    }
                }
            }
            self.requeue(now, &p, rng);
            self.settle(now, paths, rng, out);
            return;
        }
        paths.unanswered(self.depot, &p.path);
        if p.purpose == Purpose::Confirm {
            // Asked again on this machine's own timer, not at the depot's
            // next announcement.
            let wait = self.next_retry(rng);
            if let Some(c) = &mut self.confirm {
                c.at = now.saturating_add(wait);
            }
            self.confirm_unchanged(now, p.prior, paths, rng, out);
            return;
        }
        let resume = match p.purpose {
            Purpose::Confirm | Purpose::List => Resume::Listing,
            Purpose::Get => {
                self.requeue(now, &p, rng);
                Resume::Fetching
            }
            #[cfg(feature = "raptorq")]
            Purpose::Push => {
                // A failed push falls back to gets.
                self.push = None;
                self.push_failed = true;
                Resume::Fetching
            }
        };
        let wait = self.next_retry(rng);
        self.phase = Phase::Backoff {
            until: now.saturating_add(wait),
            resume,
        };
    }

    /// The wait before asking again after an unanswered request: a random
    /// time from `RETRY` to twice it. `RETRY` holds for the first
    /// `PATH_STALE` requests unanswered in a row, since a few lost packets
    /// say little, then doubles per request to `RETRY_MAX`. The wide
    /// draw keeps two members whose requests collided from colliding again.
    fn next_retry(&mut self, rng: &mut impl RngCore) -> Millis {
        self.retry = self.retry.saturating_add(1);
        let doublings = self.retry.saturating_sub(u32::from(PATH_STALE)).min(20);
        let base = self
            .timers
            .retry_min
            .saturating_mul(1 << doublings)
            .min(self.timers.retry_max);
        between(rng, base, base.saturating_mul(2)).min(self.timers.retry_max)
    }

    /// Sends the waiting confirming list.
    fn send_confirm(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        let Some(c) = self.confirm.take() else {
            return;
        };
        if self.epochs.contains(&c.epoch) {
            return;
        }
        let (epoch, op, stamp) = (c.epoch, c.op.clone(), c.stamp);
        if self.send(
            now,
            epoch,
            op,
            Purpose::Confirm,
            stamp,
            false,
            paths,
            rng,
            out,
        ) {
            self.confirm = Some(c);
        } else {
            // No path: never sent, so the next announcement from the epoch
            // may ask again at once.
            self.confirm_at = None;
        }
    }

    /// A list prompted by an announcement waits `FETCH_BACKOFF`, so the
    /// members that heard it do not all ask at once.
    fn list_soon(&mut self, now: Millis, rng: &mut impl RngCore) {
        self.phase = Phase::Listing;
        if self.list_at.is_none() {
            self.list_at = Some(now.saturating_add(between(
                rng,
                self.timers.react_min,
                self.timers.react_max,
            )));
        }
    }

    /// Prefixes a get asked for and did not receive get a new backoff, the
    /// same for all, so one get asks for them together.
    fn requeue(&mut self, now: Millis, p: &Pending, rng: &mut impl RngCore) {
        if let Op::Get { prefixes } = &p.op {
            let due = now.saturating_add(between(
                rng,
                self.timers.fetch_backoff_min,
                self.timers.fetch_backoff_max,
            ));
            for l in &mut self.lacking {
                if prefixes.contains(&l.prefix) {
                    l.due = due;
                }
            }
        }
    }

    fn enter_backoff(&mut self, now: Millis, resume: Resume, rng: &mut impl RngCore) {
        self.backoff = if self.backoff == 0 {
            self.timers.backoff_min
        } else {
            self.backoff.saturating_mul(2).min(self.timers.backoff_max)
        };
        self.phase = Phase::Backoff {
            until: now.saturating_add(jitter(rng, self.backoff)),
            resume,
        };
    }

    fn resume(
        &mut self,
        now: Millis,
        resume: Resume,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.current().is_none() {
            self.phase = Phase::Unknown;
            return;
        }
        match resume {
            Resume::Listing => self.start_list(now, paths, rng, out),
            Resume::Fetching => {
                self.phase = Phase::Fetching;
                for l in &mut self.lacking {
                    l.due = l.due.min(now);
                }
                self.fetch_step(now, paths, rng, out);
            }
        }
    }

    // ---- requests ----

    fn current(&self) -> Option<StoreEpoch> {
        self.epochs.last().copied()
    }

    /// Seals and transmits a request along the best path. `None` when no
    /// path to the depot is known or it is too long to name.
    fn transmit_request(
        &mut self,
        epoch: StoreEpoch,
        op: &Op,
        stamp: u32,
        paths: &PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) -> Option<([u8; 4], Path)> {
        let path = paths.best_or_last(self.depot)?;
        if path.bytes().len() > MAX_REPLY_PATH {
            return None;
        }
        let mut tag = [0u8; 4];
        rng.fill_bytes(&mut tag);
        let req = Request {
            tag,
            depot_time: stamp,
            reply_path: path.clone(),
            op: op.clone(),
        };
        let payload = req.seal(&self.link, self.depot, epoch).ok()?;
        let raw = RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: path.clone(),
            payload: payload.iter().copied().collect(),
        };
        let raw = raw.encode().ok()?;
        out.push(SyncOutput::Transmit { raw: Box::new(raw) });
        Some((tag, path))
    }

    #[allow(clippy::too_many_arguments)]
    fn send(
        &mut self,
        now: Millis,
        epoch: StoreEpoch,
        op: Op,
        purpose: Purpose,
        stamp: u32,
        refreshed: bool,
        paths: &PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) -> bool {
        let Some((tag, path)) = self.transmit_request(epoch, &op, stamp, paths, rng, out) else {
            return false;
        };
        self.pending = Some(Pending {
            tag,
            epoch,
            path,
            purpose,
            op,
            wait_from: now,
            stamp,
            refreshed,
            answered: false,
            omitted: false,
            prior: self.phase,
        });
        true
    }

    /// Where a list from cursor 0 starts: `CATCHUP_LORA` below the newest
    /// index, saturating, rounded down to 16.
    /// `newest - CATCHUP_LORA` for the current epoch, if its newest index
    /// is known: entries above it are the newest `CATCHUP_LORA`.
    fn newest_floor(&self) -> Option<u32> {
        match (self.newest, self.current()) {
            (Some((e, n)), Some(c)) if e == c => Some(n.saturating_sub(self.timers.catchup_lora)),
            _ => None,
        }
    }

    fn catchup_since(&self, newest: u32) -> u32 {
        round_since(newest.saturating_sub(self.timers.catchup_lora))
    }

    fn start_list(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        self.older_stop = None;
        self.list_at = None;
        if self.cursor == 0 {
            if let Some(floor) = self.newest_floor() {
                self.newest_wait = None;
                // A lost page resumes inside the window; it never widens.
                let floor = self.catchup_floor.map_or(floor, |f| f.max(floor));
                self.catchup_floor = Some(floor);
                self.list_pos = floor;
            } else if self.scan {
                // A scan whose first page was lost starts again.
                self.list_pos = 0;
            } else {
                // Newest index unknown (an epoch learned from a code 1
                // status): wait for an announcement in the epoch, which
                // gives it. Nothing was checked.
                let since = *self.newest_wait.get_or_insert(now);
                if now < since.saturating_add(self.timers.announce_wait) {
                    self.quiet_from = Some(now);
                    self.phase = Phase::Idle;
                    return;
                }
                // None came: scan by lists from the first index (statuses
                // carry no newest index), keeping the newest 64 lacking.
                self.scan = true;
                self.catchup_floor = None;
                self.list_pos = 0;
            }
        } else {
            // Mid catch-up the floor stays; the cursor is inside it.
            self.list_pos = self.cursor.max(self.catchup_floor.unwrap_or(0));
        }
        self.list_page(now, paths, rng, out);
    }

    fn list_page(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        self.quiet_from = Some(now);
        self.list_at = None;
        let Some(epoch) = self.current() else {
            self.phase = Phase::Unknown;
            return;
        };
        if self.pending.is_some() {
            // List once the request in flight is answered.
            self.list_more = true;
            self.phase = Phase::Listing;
            return;
        }
        let op = Op::List {
            since: round_since(self.list_pos),
            max: MAX_LIST_ENTRIES,
        };
        let stamp = self.time.stamp(now);
        if self.send(now, epoch, op, Purpose::List, stamp, false, paths, rng, out) {
            self.phase = Phase::Listing;
        } else {
            // No path: wait for an announcement to learn one.
            self.phase = Phase::Unknown;
        }
    }

    fn fetch_step(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.pending.is_some() {
            return;
        }
        if self.lacking.is_empty() {
            self.settle(now, paths, rng, out);
            return;
        }
        if !self.lacking.iter().any(|l| l.due <= now) {
            return;
        }
        let Some(epoch) = self.current() else {
            self.phase = Phase::Unknown;
            return;
        };
        #[cfg(feature = "raptorq")]
        if self.lacking.len() > PUSH_ABOVE && !self.push_failed {
            let first = self.lacking.iter().map(|l| l.index).min().flatten();
            let all_indexed = self.lacking.iter().all(|l| l.index.is_some());
            if let (true, Some(first)) = (all_indexed, first) {
                let op = Op::Push {
                    since: round_since(first.saturating_sub(1)),
                    lacking: u8::try_from(self.lacking.len()).unwrap_or(u8::MAX),
                };
                let stamp = self.time.stamp(now);
                if self.send(now, epoch, op, Purpose::Push, stamp, false, paths, rng, out) {
                    self.phase = Phase::Pushing;
                    self.push = Some(PushRound {
                        decoders: Vec::new(),
                        busy_at: None,
                        decodes: 0,
                        rounds: 0,
                        need_at: None,
                        suppressed: false,
                        wait_until: None,
                    });
                } else {
                    self.phase = Phase::Unknown;
                }
                return;
            }
        }
        self.lacking.retain(|l| l.tries < MAX_GET_TRIES);
        let mut prefixes: heapless::Vec<Prefix, MAX_GET_PREFIXES> = heapless::Vec::new();
        // Once a get is due it asks for everything lacking that fits: the
        // request costs the same. Packets whose replay may not fit the path
        // wait for the rest, then go one to a get.
        for l in self.lacking.iter().filter(|l| !l.alone) {
            if prefixes.push(l.prefix).is_err() {
                break;
            }
        }
        if prefixes.is_empty()
            && let Some(l) = self.lacking.first()
        {
            let _ = prefixes.push(l.prefix);
        }
        if prefixes.is_empty() {
            self.settle(now, paths, rng, out);
            return;
        }
        let stamp = self.time.stamp(now);
        let op = Op::Get { prefixes };
        if self.send(now, epoch, op, Purpose::Get, stamp, false, paths, rng, out) {
            self.phase = Phase::Fetching;
        } else {
            self.phase = Phase::Unknown;
        }
    }

    /// Nothing in flight: fetch what lacks, list on, or rest in `Idle`.
    fn settle(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.pending.is_some() {
            return;
        }
        if !self.lacking.is_empty() {
            self.phase = Phase::Fetching;
            self.fetch_step(now, paths, rng, out);
        } else if self.list_more {
            self.list_more = false;
            self.phase = Phase::Listing;
            self.list_page(now, paths, rng, out);
        } else {
            self.push_failed = false;
            self.enter_idle(now, out);
        }
    }

    fn enter_idle(&mut self, now: Millis, out: &mut Vec<SyncOutput>) {
        self.phase = Phase::Idle;
        self.older_stop = None;
        self.catchup_floor = None;
        self.scan = false;
        out.push(SyncOutput::CheckedAt {
            depot: self.depot,
            now,
        });
        self.persist(out);
    }

    fn tell_earlier(&mut self, earlier: bool, out: &mut Vec<SyncOutput>) {
        if self.earlier != earlier {
            self.earlier = earlier;
            out.push(SyncOutput::EarlierOnDepot {
                depot: self.depot,
                earlier,
            });
        }
    }

    fn persist(&mut self, out: &mut Vec<SyncOutput>) {
        let value = self.record();
        if value != self.persisted {
            self.persisted = value.clone();
            out.push(SyncOutput::Persist { value });
        }
    }

    fn confirm_epoch(
        &mut self,
        now: Millis,
        epoch: StoreEpoch,
        depot_time: u32,
        tell: bool,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.epochs.is_full() {
            self.epochs.remove(0);
        }
        // Room was made above.
        let _ = self.epochs.push(epoch);
        self.seen = None;
        if let Some((e, n)) = self.newest_next
            && e == epoch
        {
            self.newest = Some((e, n));
            self.newest_next = None;
        }
        self.tell_earlier(false, out);
        self.time.replace(now, depot_time);
        self.cursor = 0;
        self.list_pos = 0;
        self.list_more = false;
        self.older_stop = None;
        self.catchup_floor = None;
        self.scan = false;
        self.newest_wait = None;
        self.lacking.clear();
        self.confirm = None;
        self.push_failed = false;
        self.backoff = 0;
        self.retry = 0;
        #[cfg(feature = "raptorq")]
        {
            self.push = None;
        }
        if tell {
            out.push(SyncOutput::EpochConfirmed {
                depot: self.depot,
                epoch,
            });
        }
        self.persist(out);
    }

    // ---- held and lacking ----

    fn is_known(&self, p: &Prefix) -> bool {
        self.known.contains(p) || self.attempts.contains(p)
    }

    fn note_held(&mut self, prefixes: &[Prefix]) {
        let cap = self.limits.known;
        for p in prefixes {
            remember(&mut self.known, *p, cap);
        }
        self.lacking.retain(|l| !prefixes.contains(&l.prefix));
    }

    /// Notes a prefix the member may lack. False only when it lacks it and
    /// there is no room: the caller must not move its cursor past it. A
    /// late-joiner entry older than the newest `CATCHUP_LORA` listed is
    /// skipped on purpose and counts as taken.
    fn add_lack(
        &mut self,
        now: Millis,
        p: Prefix,
        index: Option<u32>,
        rng: &mut impl RngCore,
    ) -> bool {
        if self.is_known(&p) {
            return true;
        }
        if let Some(l) = self.lacking.iter_mut().find(|l| l.prefix == p) {
            l.index = l.index.or(index);
            return true;
        }
        if let (true, Some(ix)) = (self.scan && self.older_stop.is_none(), index) {
            // The floor follows the highest index listed; lacks that fall
            // below it are dropped.
            let floor = ix.saturating_sub(self.timers.catchup_lora);
            if self.catchup_floor.is_none_or(|f| floor > f) {
                self.catchup_floor = Some(floor);
                self.lacking.retain(|l| l.index.is_none_or(|i| i > floor));
            }
        }
        if let (Some(floor), Some(ix)) = (self.catchup_floor, index)
            && self.older_stop.is_none()
            && ix <= floor
        {
            // Older than the newest `CATCHUP_LORA`: skipped on purpose.
            return true;
        }
        if self.lacking.len() >= self.limits.lacking {
            return false;
        }
        // Prefixes learned together share one backoff, so one get asks for
        // them all.
        let due = match self.lack_due {
            Some((at, due)) if at == now => due,
            _ => {
                let due = now.saturating_add(between(
                    rng,
                    self.timers.fetch_backoff_min,
                    self.timers.fetch_backoff_max,
                ));
                self.lack_due = Some((now, due));
                due
            }
        };
        self.lacking.push(Lack {
            prefix: p,
            index,
            due,
            tries: 0,
            alone: false,
        });
        true
    }

    /// Opens a channel packet payload: trailer, then inner tag (a record of
    /// an unknown version, whose tag cannot be checked, still passes on its
    /// trailer). The outer MAC is not a test: any copy is the same packet. Returns its content hash prefix and the content hash
    /// prefixes of all 16 attempts, or `None` if it is not ours.
    fn verify_payload(&self, payload: &[u8]) -> Option<(Prefix, [Prefix; 16])> {
        verify_payload(&self.keys, payload)
    }

    /// A verified payload is held: note it and every attempt of it.
    fn hold_payload(&mut self, payload: &[u8], own: Prefix, attempts: &[Prefix; 16]) {
        self.note_held(&[own, attempts[0]]);
        let cap = self.limits.attempts;
        for a in &attempts[1..] {
            if *a != own {
                remember(&mut self.attempts, *a, cap);
            }
        }
        self.lacking.retain(|l| !attempts.contains(&l.prefix));
        #[cfg(feature = "raptorq")]
        {
            if self.cache.len() >= PAYLOAD_CACHE {
                self.cache.pop_front();
            }
            // Push source symbols are built from the canonical form, so a
            // copy heard with its MAC feeds the decoder the same bytes.
            let mut canonical: heapless::Vec<u8, 184> = payload.iter().copied().collect();
            canonicalize(&mut canonical);
            self.cache.push_back(canonical);
        }
        #[cfg(not(feature = "raptorq"))]
        let _ = payload;
    }

    /// A recovered payload: deliver it if it was lacking.
    fn recovered(&mut self, payload: &[u8], out: &mut Vec<SyncOutput>) -> bool {
        let Some((own, attempts)) = self.verify_payload(payload) else {
            return false;
        };
        let wanted = self.lacking.iter().any(|l| l.prefix == own);
        if !wanted {
            return false;
        }
        self.hold_payload(payload, own, &attempts);
        out.push(SyncOutput::Deliver {
            payload: Box::new(payload.iter().copied().collect()),
        });
        true
    }

    // ---- received packets ----

    fn on_raw(
        &mut self,
        now: Millis,
        raw: &RawPacket,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if raw.payload_type == PT_GRP_DATA {
            if let Some((own, attempts)) = self.verify_payload(&raw.payload) {
                self.hold_payload(&raw.payload, own, &attempts);
            }
            return;
        }
        if raw.payload_type != PT_RAW_CUSTOM {
            return;
        }
        let Ok(hdr) = link::peek(&raw.payload) else {
            return;
        };
        if hdr.depot != self.depot {
            return;
        }
        match hdr.kind {
            LinkKind::Announce => {
                let Ok((hdr, body)) = link::open(&self.link, &raw.payload, 0, true) else {
                    return;
                };
                let Ok(ann) = Announce::decode_body(&body) else {
                    return;
                };
                self.on_announce(now, hdr, &ann, &raw.path, paths, rng, out);
            }
            LinkKind::Status => {
                let Ok((hdr, body)) = link::open(&self.link, &raw.payload, 0, true) else {
                    return;
                };
                let Ok(status) = Status::decode_body(&body) else {
                    return;
                };
                self.on_status(now, hdr, status, paths, rng, out);
            }
            LinkKind::List => {
                let Ok((hdr, body)) = link::open(&self.link, &raw.payload, 0, true) else {
                    return;
                };
                let Ok(list) = List::decode_body(&body) else {
                    return;
                };
                self.on_list(now, hdr, &list, paths, rng, out);
            }
            LinkKind::Replay => self.on_replay(now, hdr, &raw.payload, paths, rng, out),
            #[cfg(feature = "raptorq")]
            LinkKind::Batch => {
                let Ok((hdr, batch)) = link::open_batch(&self.link, &raw.payload) else {
                    return;
                };
                self.on_batch(now, hdr, &batch, paths, rng, out);
            }
            #[cfg(feature = "raptorq")]
            LinkKind::PushSymbol => {
                let Ok((hdr, sym)) = link::open_push_symbol(&self.link, &raw.payload) else {
                    return;
                };
                self.on_symbol(now, hdr, &sym, paths, rng, out);
            }
            #[cfg(feature = "raptorq")]
            LinkKind::Request => {
                let Ok((hdr, req)) = Request::open(&self.link, &raw.payload) else {
                    return;
                };
                self.on_request_heard(hdr, &req);
            }
            #[cfg(not(feature = "raptorq"))]
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_announce(
        &mut self,
        now: Millis,
        hdr: LinkHeader,
        ann: &Announce,
        remaining: &Path,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        paths.learn_from_announce(now, self.depot, &ann.via, remaining);
        let epoch = hdr.epoch;
        if self.epochs.contains(&epoch) && self.current() != Some(epoch) {
            // Replaced earlier: never go back.
            return;
        }
        // A replay cannot lower it: keep the largest per epoch. An epoch not
        // yet confirmed keeps its own, taken up if it is confirmed, so a
        // replayed old announcement never replaces the current epoch's.
        let slot = if self.current() == Some(epoch) {
            &mut self.newest
        } else {
            &mut self.newest_next
        };
        *slot = match *slot {
            Some((e, n)) if e == epoch => Some((e, n.max(ann.newest_index))),
            _ => Some((epoch, ann.newest_index)),
        };
        if self.current() != Some(epoch) {
            self.confirm_from(now, epoch, ann, rng);
            return;
        }
        // Depot time counts from any announcement in the current confirmed
        // epoch whose MAC verifies, replayed or not: only the larger value
        // is kept.
        self.time.learn(now, ann.depot_time, false);
        let counter = u32::from_le_bytes(hdr.n);
        if self.seen.is_some_and(|s| counter <= s) {
            return;
        }
        self.seen = Some(counter);
        // Only an accepted announce: confirmed epoch, counter above the last.
        self.observed
            .announce(now, self.wall, epoch, ann.oldest_age, ann.via.hops() == 0);
        self.quiet_from = Some(now);
        out.push(SyncOutput::Announcement {
            depot: self.depot,
            prefixes: ann.prefixes.iter().copied().collect(),
        });
        for p in &ann.prefixes {
            // With no room it is found again by the next list.
            let _ = self.add_lack(now, *p, None, rng);
        }
        let above = ann.newest_index > self.cursor;
        match self.phase {
            Phase::Unknown | Phase::Idle => {
                if above {
                    self.list_soon(now, rng);
                } else if !self.lacking.is_empty() {
                    self.phase = Phase::Fetching;
                } else {
                    self.phase = Phase::Idle;
                    // The accepted counter is durable, as on every way
                    // into Idle.
                    self.persist(out);
                }
            }
            Phase::Reconnecting { .. } => {
                if above {
                    self.list_soon(now, rng);
                } else if !self.lacking.is_empty() {
                    self.phase = Phase::Fetching;
                } else {
                    self.enter_idle(now, out);
                }
            }
            Phase::Listing | Phase::Fetching | Phase::Pushing | Phase::Backoff { .. } => {
                if above {
                    self.list_more = true;
                }
            }
        }
    }

    /// An announcement from an epoch not confirmed: list with a fresh tag, at
    /// most once per depot per `confirm_gap`, stamped with its depot time.
    /// Nothing else changes until the reply.
    fn confirm_from(
        &mut self,
        now: Millis,
        epoch: StoreEpoch,
        ann: &Announce,
        rng: &mut impl RngCore,
    ) {
        if self.pending.is_some()
            || self.confirm.as_ref().is_some_and(|c| c.epoch == epoch)
            || matches!(self.phase, Phase::Backoff { .. })
            || self
                .confirm_at
                .is_some_and(|t| now.saturating_sub(t) < self.timers.confirm_gap)
        {
            return;
        }
        // After `FETCH_BACKOFF`, so the members that heard the announcement
        // do not all ask at once.
        self.confirm = Some(Confirm {
            epoch,
            op: Op::List {
                since: self.catchup_since(ann.newest_index),
                max: MAX_LIST_ENTRIES,
            },
            stamp: ann.depot_time,
            at: now.saturating_add(between(rng, self.timers.react_min, self.timers.react_max)),
        });
        self.confirm_at = Some(now);
    }

    /// How a MACed reply to our tag names its epoch. `Some(true)` for a new
    /// epoch (now confirmed), `Some(false)` for the current one, `None` for
    /// one replaced earlier, which is ignored.
    fn reply_epoch(
        &mut self,
        now: Millis,
        epoch: StoreEpoch,
        depot_time: u32,
        out: &mut Vec<SyncOutput>,
    ) -> Option<bool> {
        if self.current() == Some(epoch) {
            return Some(false);
        }
        if self.epochs.contains(&epoch) {
            return None;
        }
        self.confirm_epoch(now, epoch, depot_time, true, out);
        Some(true)
    }

    /// Takes the request in flight when a MACed reply answers it.
    fn take_pending(&mut self, tag: [u8; 4]) -> Option<Pending> {
        match &self.pending {
            Some(p) if p.tag == tag => {
                if p.purpose == Purpose::Confirm {
                    self.confirm = None;
                }
                self.pending.take()
            }
            _ => None,
        }
    }

    fn on_status(
        &mut self,
        now: Millis,
        hdr: LinkHeader,
        status: Status,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.pending.as_ref().is_none_or(|p| p.tag != hdr.n) {
            return;
        }
        let Some(fresh) = self.reply_epoch(now, hdr.epoch, status.depot_time, out) else {
            return;
        };
        let Some(p) = self.take_pending(hdr.n) else {
            return;
        };
        self.observed.reply(now, self.wall);
        paths.confirmed(now, self.depot, &p.path);
        if fresh {
            self.start_list(now, paths, rng, out);
            return;
        }
        self.time.learn(now, status.depot_time, true);
        if p.purpose == Purpose::Confirm {
            // The epoch we hold is current: nothing to confirm, and nothing
            // was checked.
            self.confirm_unchanged(now, p.prior, paths, rng, out);
            return;
        }
        #[cfg(feature = "raptorq")]
        if p.purpose == Purpose::Push
            && matches!(status.code, StatusCode::Done | StatusCode::NotStoring)
        {
            // A push answered without a batch: back off, then gets.
            self.push = None;
            self.push_failed = true;
            self.enter_backoff(now, Resume::Fetching, rng);
            return;
        }
        match status.code {
            StatusCode::Stale => {
                if !p.refreshed {
                    let purpose = p.purpose;
                    if !self.send(
                        now,
                        p.epoch,
                        p.op,
                        purpose,
                        status.depot_time,
                        true,
                        paths,
                        rng,
                        out,
                    ) {
                        self.phase = Phase::Unknown;
                    }
                } else {
                    let resume = self.resume_for(p.purpose);
                    self.enter_backoff(now, resume, rng);
                }
            }
            StatusCode::OverLimit => {
                if p.purpose == Purpose::Get {
                    self.requeue(now, &p, rng);
                }
                let resume = self.resume_for(p.purpose);
                self.enter_backoff(now, resume, rng);
            }
            StatusCode::Done | StatusCode::NotStoring => {
                // Only a real answer ends the backoff run; codes 1 and 2
                // keep doubling it.
                self.backoff = 0;
                self.retry = 0;
                let mut due = false;
                let mut all_held = false;
                if let Op::Get { prefixes } = &p.op {
                    all_held = (0..prefixes.len())
                        .all(|i| i < usize::from(status.n) && status.bitmap & (1 << i) != 0);
                    for (i, pre) in prefixes.iter().enumerate() {
                        let held = i < usize::from(status.n) && status.bitmap & (1 << i) != 0;
                        if !held {
                            // The depot does not hold it: nothing to fetch.
                            self.lacking.retain(|l| l.prefix != *pre);
                        }
                    }
                    due = prefixes
                        .iter()
                        .any(|pre| self.lacking.iter().any(|l| l.prefix == *pre));
                }
                if due {
                    // Replays for the rest are still to come: the reply is
                    // not over, and nothing else is asked meanwhile.
                    let mut p = p;
                    p.answered = true;
                    p.omitted = all_held;
                    p.wait_from = now;
                    self.pending = Some(p);
                    return;
                }
                self.settle(now, paths, rng, out);
            }
        }
    }

    fn resume_for(&self, purpose: Purpose) -> Resume {
        match purpose {
            Purpose::Confirm | Purpose::List => Resume::Listing,
            _ => Resume::Fetching,
        }
    }

    /// A confirming list that changed nothing (answered in the current
    /// epoch, or not at all): return to the phase it interrupted, with its
    /// deadline, unless a list was asked for meanwhile. No `CheckedAt`.
    fn confirm_unchanged(
        &mut self,
        now: Millis,
        prior: Phase,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.current().is_none() {
            self.phase = Phase::Unknown;
        } else if self.list_more {
            self.list_more = false;
            self.list_page(now, paths, rng, out);
        } else {
            self.phase = prior;
        }
    }

    fn on_list(
        &mut self,
        now: Millis,
        hdr: LinkHeader,
        list: &List,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        let Some(stamp) = self
            .pending
            .as_ref()
            .filter(|p| p.tag == hdr.n && matches!(p.purpose, Purpose::List | Purpose::Confirm))
            .map(|p| p.stamp)
        else {
            return;
        };
        // A list has no depot time: a confirming one takes the time the
        // request was stamped with, which the depot just answered.
        if self.reply_epoch(now, hdr.epoch, stamp, out).is_none() {
            return;
        }
        let Some(p) = self.take_pending(hdr.n) else {
            return;
        };
        self.observed.reply(now, self.wall);
        paths.confirmed(now, self.depot, &p.path);
        self.backoff = 0;
        self.retry = 0;

        if self.cursor == 0
            && self.older_stop.is_none()
            && let Some(f) = self.newest_floor()
        {
            self.catchup_floor = Some(self.catchup_floor.map_or(f, |c| c.max(f)));
        }
        // Take entries in order while there is room. The cursor moves only
        // past entries taken, so nothing dropped for room is skipped: the
        // rest of the page is asked for again once the fetch makes room.
        let n = list.prefixes.len() as u32;
        let mut reached = Some(list.through);
        let mut taken = None;
        for (i, pre) in list.prefixes.iter().enumerate() {
            let index = list.through.checked_sub(n - 1 - i as u32);
            if !self.add_lack(now, *pre, index, rng) {
                reached = taken;
                break;
            }
            taken = index.or(taken);
        }
        let stopped = reached != Some(list.through);
        let mut more = list.more || stopped;
        if self.older_stop.is_none() && self.catchup_floor.is_some_and(|f| f > 0) {
            self.tell_earlier(true, out);
        }
        if let Some(r) = reached {
            if let Some(stop) = self.older_stop {
                self.list_pos = r.max(self.list_pos);
                if r >= stop && !stopped {
                    more = false;
                    self.older_stop = None;
                    self.tell_earlier(false, out);
                }
            } else {
                self.cursor = self.cursor.max(r);
                self.list_pos = self.cursor;
            }
        }
        if more && self.lacking.len() + usize::from(MAX_LIST_ENTRIES) <= self.limits.lacking {
            self.phase = Phase::Listing;
            self.list_page(now, paths, rng, out);
            return;
        }
        self.list_more = more;
        self.settle(now, paths, rng, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_replay(
        &mut self,
        now: Millis,
        hdr: LinkHeader,
        bytes: &[u8],
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        // What the get in flight asked for: its replay answers it even when
        // the packet arrived another way first.
        let asked: Vec<Prefix> = match &self.pending {
            Some(Pending {
                tag,
                op: Op::Get { prefixes },
                ..
            }) if *tag == hdr.n => prefixes.iter().copied().collect(),
            _ => Vec::new(),
        };
        if self.lacking.is_empty() && asked.is_empty() {
            return;
        }
        let mut wanted: Vec<Prefix> = self.lacking.iter().map(|l| l.prefix).collect();
        wanted.extend(asked.iter().copied());
        let Ok(payload) = link::open_replay(&self.link, bytes, &wanted) else {
            return;
        };
        let answers = asked.contains(&content_hash(&payload).prefix());
        if !self.recovered(&payload, out) && !answers {
            return;
        }
        let ours = self.pending.as_ref().is_some_and(|p| p.tag == hdr.n);
        if !ours {
            return;
        }
        let mut done = false;
        if let Some(p) = &mut self.pending {
            p.wait_from = now;
            if !p.answered {
                p.answered = true;
                paths.confirmed(now, self.depot, &p.path);
                self.backoff = 0;
                self.retry = 0;
            }
            if let Op::Get { prefixes } = &p.op {
                done = !prefixes
                    .iter()
                    .any(|pre| self.lacking.iter().any(|l| l.prefix == *pre));
            }
        }
        if done {
            self.pending = None;
            self.settle(now, paths, rng, out);
        }
    }

    // ---- area push ----

    #[cfg(feature = "raptorq")]
    fn on_batch(
        &mut self,
        now: Millis,
        hdr: LinkHeader,
        batch: &crate::link::Batch,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        use crate::fec::push::BatchDecoder;
        if self.current() != Some(hdr.epoch) {
            return;
        }
        let relevant = batch
            .prefixes
            .iter()
            .any(|p| self.lacking.iter().any(|l| l.prefix == *p));
        if !relevant {
            return;
        }
        if let Some(p) = &self.push
            && p.decoders
                .iter()
                .any(|d| d.has_batch() && d.batch_id() == batch.batch_id)
        {
            return;
        }
        let cache = &self.cache;
        let held = |pre: &Prefix| {
            cache
                .iter()
                .find(|c| content_hash(c).prefix() == *pre)
                .map(|c| c.to_vec())
        };
        if let Some(round) = &mut self.push
            && round
                .decoders
                .iter()
                .any(|d| d.batch_id() == batch.batch_id)
        {
            // Symbols came first: the batch packet replaces every guess, and
            // takes the symbols of the one that matches it.
            let mut dec = BatchDecoder::with_batch(batch, held);
            for g in &round.decoders {
                if g.batch_id() == batch.batch_id && g.k_t() == (batch.k, batch.t) {
                    for (esi, sym) in g.heard_symbols() {
                        dec.add_symbol(esi, sym);
                    }
                }
            }
            round.decoders = alloc::vec![dec];
            self.try_decode(now, paths, rng, out);
            return;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.purpose == Purpose::Push)
        {
            if let Some(p) = self.pending.take() {
                paths.confirmed(now, self.depot, &p.path);
            }
            self.backoff = 0;
            self.retry = 0;
        } else if self.pending.is_some() {
            // A get or list is in flight; carry on with it.
            return;
        }
        let decoder = BatchDecoder::with_batch(batch, held);
        self.phase = Phase::Pushing;
        self.push = Some(PushRound {
            decoders: alloc::vec![decoder],
            busy_at: None,
            decodes: 0,
            rounds: 0,
            need_at: Some(
                now.saturating_add(self.timers.push_quiet)
                    .saturating_add(between(rng, self.timers.need_min, self.timers.need_max)),
            ),
            suppressed: false,
            wait_until: None,
        });
        self.try_decode(now, paths, rng, out);
    }

    #[cfg(feature = "raptorq")]
    fn on_symbol(
        &mut self,
        now: Millis,
        hdr: LinkHeader,
        sym: &crate::link::PushSymbol,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        use crate::fec::push::BatchDecoder;
        if self.current() != Some(hdr.epoch) || self.phase != Phase::Pushing {
            return;
        }
        let Some(round) = &mut self.push else {
            return;
        };
        let key = (sym.batch_id, (sym.k, sym.t));
        let found = round
            .decoders
            .iter()
            .position(|d| (d.batch_id(), d.k_t()) == key);
        let batched = round.decoders.iter().any(|d| d.has_batch());
        let heard: usize = round.decoders.iter().map(|d| d.heard()).sum();
        let had_need = round.need_at.is_some();
        match found {
            Some(i) => round.decoders[i].add_symbol(sym.esi, &sym.symbol),
            // With the batch packet, a symbol of another batch, K or T is
            // not ours.
            None if batched => return,
            None if heard >= crate::fec::push::MAX_HEARD => return,
            None => {
                if round.decoders.len() >= MAX_GUESSES {
                    // Forget the guess with the fewest symbols, oldest first.
                    let fewest = round.decoders.iter().map(|d| d.heard()).min();
                    if let Some(i) = round
                        .decoders
                        .iter()
                        .position(|d| Some(d.heard()) == fewest)
                    {
                        round.decoders.remove(i);
                    }
                }
                let mut dec = BatchDecoder::from_symbol(sym.batch_id, sym.k, sym.t);
                dec.add_symbol(sym.esi, &sym.symbol);
                round.decoders.push(dec);
            }
        }
        // The round is over when the batch has been quiet for `PUSH_QUIET`:
        // every symbol kept puts the need back. Symbols carry no MAC, but
        // only a symbol that is kept counts, and those are bounded.
        let kept = round.decoders.iter().map(|d| d.heard()).sum::<usize>() > heard;
        if kept || !had_need {
            round.need_at = Some(
                now.saturating_add(self.timers.push_quiet)
                    .saturating_add(between(rng, self.timers.need_min, self.timers.need_max)),
            );
            round.wait_until = None;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.purpose == Purpose::Push)
        {
            if let Some(p) = self.pending.take() {
                paths.confirmed(now, self.depot, &p.path);
            }
            self.backoff = 0;
            self.retry = 0;
        }
        self.try_decode(now, paths, rng, out);
    }

    #[cfg(feature = "raptorq")]
    fn on_request_heard(&mut self, hdr: LinkHeader, req: &Request) {
        let Op::Need {
            batch_id,
            count,
            missing,
        } = req.op
        else {
            return;
        };
        if self.pending.as_ref().is_some_and(|p| p.tag == hdr.n) {
            return;
        }
        if let Some(round) = &mut self.push
            && let Some(dec) = round.lead()
            && dec.batch_id() == batch_id
            && round.need_at.is_some()
            && need_serves(count, missing, dec.needed(), dec.missing_bitmap())
        {
            round.suppressed = true;
        }
    }

    #[cfg(feature = "raptorq")]
    fn try_decode(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        let keys = &self.keys;
        let Some(round) = &mut self.push else {
            return;
        };
        // Without the batch packet, opening each payload is what tells a
        // decode spoiled by a forged push symbol from the batch.
        let left = usize::from(MAX_DECODES.saturating_sub(round.decodes));
        let mut decoded = None;
        if let Some(d) = round.decoders.iter_mut().find(|d| d.busy())
            && left > 0
        {
            let before = d.decodes();
            decoded = d.decode_with(|p| opens(keys, p), DECODES_PER_CALL.min(left));
            round.decodes = round
                .decodes
                .saturating_add(d.decodes().saturating_sub(before));
        }
        if decoded.is_none() {
            let spent = round.decodes >= MAX_DECODES;
            let busy = !spent && round.decoders.iter().any(|d| d.busy());
            round.busy_at = busy.then_some(now);
            if spent || (!busy && round.lead().is_some_and(|d| d.spent())) {
                // Too many decodes failed: get what is lacking instead.
                self.push_fallback(now, paths, rng, out);
                return;
            }
        }
        let Some(payloads) = decoded else {
            return;
        };
        for payload in payloads {
            self.recovered(&payload, out);
        }
        self.push = None;
        // Anything the batch did not recover (never in it, or failing the
        // listener's checks) is got, not pushed again.
        if !self.lacking.is_empty() {
            self.push_failed = true;
        }
        self.settle(now, paths, rng, out);
    }

    #[cfg(feature = "raptorq")]
    fn push_timers(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        if self.push.as_ref().is_some_and(|r| r.busy_at.is_some()) {
            self.try_decode(now, paths, rng, out);
            if self.phase != Phase::Pushing {
                return;
            }
        }
        let Some(round) = &mut self.push else {
            if self.pending.is_none() {
                self.settle(now, paths, rng, out);
            }
            return;
        };
        if round.wait_until.is_some_and(|t| now >= t) {
            // No symbols after a need: fall back to gets.
            self.push_fallback(now, paths, rng, out);
            return;
        }
        let Some(at) = round.need_at else {
            return;
        };
        if now < at {
            return;
        }
        if round.rounds >= MAX_ROUNDS {
            self.push_fallback(now, paths, rng, out);
            return;
        }
        round.rounds += 1;
        round.need_at = None;
        round.wait_until = Some(now.saturating_add(self.timers.req_wait));
        let suppressed = core::mem::take(&mut round.suppressed);
        let need = round.lead().map(|d| Op::Need {
            batch_id: d.batch_id(),
            count: d.needed().max(1),
            missing: d.missing_bitmap(),
        });
        if suppressed {
            return;
        }
        let (Some(op), Some(epoch)) = (need, self.current()) else {
            return;
        };
        let stamp = self.time.stamp(now);
        let _ = self.transmit_request(epoch, &op, stamp, paths, rng, out);
    }

    #[cfg(feature = "raptorq")]
    fn push_fallback(
        &mut self,
        now: Millis,
        paths: &mut PathBook,
        rng: &mut impl RngCore,
        out: &mut Vec<SyncOutput>,
    ) {
        self.push = None;
        self.push_failed = true;
        for l in &mut self.lacking {
            l.due = l.due.min(now);
        }
        self.settle(now, paths, rng, out);
    }
}

#[cfg(test)]
mod tests;

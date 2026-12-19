//! Member facade: the one surface a member host drives (meshkeep-spec
//! `docs/core-interface.md`, "The facade", "Rules", "Failed writes";
//! issue meshkeep-spec#141).
//!
//! [`Member`] composes the [`Outbox`], one [`MemberSync`] per pinned depot,
//! the shared [`PathBook`] and the [`ChannelView`] with its message index,
//! gap tracking and long-message assembly. It routes between them (epochs
//! confirmed either way, packets recovered by sync, packets held, sequence
//! gaps, invite changes) and owns durability ordering, so a host never
//! interleaves the machines' outputs itself.
//!
//! Call pattern, as in the core interface:
//!
//! 1. [`Member::new`], then [`Member::restore`] once per stored record, in
//!    any order, then [`Member::start`].
//! 2. Feed received raw packets to [`Member::on_rx`] (and records a stock
//!    companion decrypted to [`Member::on_channel_record`]), user actions to
//!    [`Member::send`], [`Member::discard`] and [`Member::retry`], and
//!    companion events to their calls.
//! 3. Call [`Member::tick`] when the monotonic time reaches
//!    [`Member::next_deadline`]. Early calls are harmless.
//! 4. After each call drain [`Member::poll_output`], answering each
//!    [`MemberOutput::Persist`] with [`Member::persist_done`], then take
//!    packets with [`Member::poll_transmit`] while the radio can send.
//!
//! Durability rules:
//!
//! - **Outputs before transmits.** `poll_transmit` gives nothing while any
//!   output is waiting or a `Persist` is unanswered, and after a `Persist`
//!   `poll_output` gives nothing more until `persist_done`.
//! - **Events before the records that hold their change.** Outputs keep the
//!   machines' order; a record rewritten before its earlier write was taken
//!   moves to the back of the queue, never ahead of an event.
//! - **Failed writes.** A write answered `false` is offered again after the
//!   [`PersistTimers`] retries (1 s, 10 s, 60 s). If the fourth attempt fails
//!   the member enters a storage fault ([`MemberEvent::StorageFault`]) and
//!   keeps retrying every 10 minutes; a success clears it
//!   ([`MemberEvent::StorageRecovered`]). A newer value for the same record
//!   replaces the one waiting, keeping its place for gating and its count.
//! - **Dependencies.** A transmit waits for every unsaved record emitted
//!   before it by the same machine: outbox transmits wait for outbox records
//!   and the sender stream, a depot's sync transmits wait for that depot's
//!   sync record. Transmits that depend on no unsaved record carry on. So
//!   while one outbox record cannot be saved, every later outbox transmit
//!   waits (a later message's sequence on air would leave a gap if the
//!   earlier one were lost); this holds only during a storage failure, which
//!   is reported, and clears at the first successful retry.
//! - **Newer records.** A record of a newer format is never written or
//!   deleted, and [`Member::start`] refuses with `UnknownVersion`.
//!
//! Time and randomness are passed in on every call; nothing here reads a
//! clock or waits.
//!
//! Bounds: at most [`MAX_TX`] transmits and [`MAX_OUTPUTS`] outputs queued
//! (the oldest transmit or event is dropped past that and counted in
//! [`MemberStatus`]; records are never dropped, and at most one write per
//! record waits), [`MAX_STREAMS`] streams tracked for gaps, and the view,
//! heard-hash, long-assembly and per-sync limits in [`MemberLimits`].
//! [`MemberLimits::default`] holds today's constants; the radio profile keeps
//! no view items and smaller tables.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use rand_core::RngCore;

use crate::channel;
use crate::error::Error;
use crate::identity::content_hash;
use crate::keys::MemberKeys;
use crate::message::{GapChange, MessageId, MessageIndex, Seen, SenderStream, StreamGaps};
use crate::outbox::{
    InviteTerms, Outbox, OutboxInput, OutboxOutput, OutboxState, OutboxTimers, Refusal,
};
use crate::paths::PathBook;
use crate::raw::{PT_GRP_DATA, RawPacket};
use crate::record::{self, Content, Opened};
use crate::sync::{
    MAX_ATTEMPTS, MAX_KNOWN, MAX_LACKING, MemberSync, SyncInput, SyncLimits, SyncOutput, SyncState,
    SyncTimers,
};
use crate::time::{Millis, Now};
use crate::types::{DepotId, Path, StoreEpoch};
use crate::view::{ChannelView, MAX_SLOTS, StreamKey};

/// Most transmits queued.
pub const MAX_TX: usize = 64;
/// Most outputs queued before the oldest event is dropped.
pub const MAX_OUTPUTS: usize = 512;
/// Most streams tracked for gaps.
pub const MAX_STREAMS: usize = 256;
/// Most long messages assembling at once.
pub const MAX_LONG: usize = 16;
/// Content hashes remembered to report each channel packet heard once.
pub const MAX_HEARD: usize = 1024;

/// Memory limits for one member. [`Default`] gives today's constants for the
/// app; [`MemberLimits::radio`] is the companion radio profile (D8).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemberLimits {
    /// Most view sequences kept; 0 keeps no view items at all.
    pub view_slots: usize,
    /// Content hashes remembered for `Heard`, and with `view_slots` 0 the
    /// message identities remembered for `Message` dedupe. Zero is treated as
    /// one so a repeated packet is not reported again.
    pub heard: usize,
    /// Held packet prefixes remembered per depot sync.
    pub known: usize,
    /// Attempt prefixes remembered per depot sync.
    pub attempts: usize,
    /// Most lacking prefixes per depot sync.
    pub lacking: usize,
    /// Long messages assembling at once.
    pub long: usize,
    /// Most paths kept to each depot, 1 to
    /// [`crate::paths::MAX_PATHS_PER_DEPOT`].
    pub paths: usize,
    /// Most sender streams tracked for gaps; past it a new stream's gaps
    /// are not reported.
    pub streams: usize,
    /// Most messages in the outbox, 1 to [`crate::outbox::MAX_MESSAGES`]
    /// (`OUTBOX_MAX`); room for them is reserved at start.
    pub outbox: usize,
}

impl Default for MemberLimits {
    fn default() -> Self {
        Self {
            view_slots: MAX_SLOTS,
            heard: MAX_HEARD,
            known: MAX_KNOWN,
            attempts: MAX_ATTEMPTS,
            lacking: MAX_LACKING,
            long: MAX_LONG,
            paths: crate::paths::MAX_PATHS_PER_DEPOT,
            streams: MAX_STREAMS,
            outbox: crate::outbox::MAX_MESSAGES,
        }
    }
}

impl MemberLimits {
    /// The companion radio profile: no view, heard 256, known 256, attempts
    /// 256, lacking 64, long 2, outbox 32.
    pub const fn radio() -> Self {
        Self {
            view_slots: 0,
            heard: 256,
            known: 256,
            attempts: 256,
            lacking: 64,
            long: 2,
            paths: crate::paths::MAX_PATHS_PER_DEPOT,
            streams: MAX_STREAMS,
            outbox: crate::outbox::MAX_MESSAGES,
        }
    }

    /// The profile for a radio with a small heap, the nRF52840 companions
    /// (about 31 KB of heap budget; spec #343): no view, heard 16, known 64,
    /// attempts 16, lacking 8, long 1, paths 2, streams 8, outbox 4. Sync
    /// raises known from 64 to 128 (`2 * CATCHUP_LORA`), so one full catch-up
    /// window stays known without evicting itself. Every table is bounded
    /// and gives way oldest first, and the outbox refuses a send only when
    /// all 4 messages are unstored, so a full table never panics.
    pub const fn radio_small() -> Self {
        Self {
            view_slots: 0,
            heard: 16,
            known: 64,
            attempts: 16,
            lacking: 8,
            long: 1,
            paths: 2,
            streams: 8,
            outbox: 4,
        }
    }
}

/// Most heap one member takes under [`MemberLimits::radio_small`] with every
/// table full, messages Stored and retired, and eight pinned depots (an
/// invite's most), counted by `tests/member_heap.rs` with the member itself
/// boxed: 30591 bytes on a 64-bit host, without RaptorQ, which is more than
/// on the 32-bit radios (spec #343). This is the member's counted bytes only:
/// node state outside it (restored record copies, events, proto queues,
/// record_keys), allocator overhead and the firmware reserve are not counted.
/// A platform passes at least this per member channel.
pub const RADIO_SMALL_WORST_HEAP: usize = 30_650;

/// Most heap one member takes under [`MemberLimits::radio`], from the D8
/// worst case of `tests/member_heap.rs` (two members, four depots each,
/// 169808 bytes on a 64-bit host without RaptorQ), per member.
pub const RADIO_WORST_HEAP: usize = 84_904;

/// Record class of the sender stream.
pub const CLASS_STREAM: u8 = 1;
/// Record class of an outbox message.
pub const CLASS_MESSAGE: u8 = 2;
/// Record class of member sync with one depot.
pub const CLASS_SYNC: u8 = 3;

const STREAM_VERSION: u8 = 1;

/// A record's key: 17 bytes on the wire.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RecordKey {
    pub class: u8,
    pub id: [u8; 16],
}

impl RecordKey {
    /// The sender stream.
    pub fn stream() -> Self {
        Self {
            class: CLASS_STREAM,
            id: [0; 16],
        }
    }

    /// An outbox message: sender epoch, sequence and digest. The sender
    /// prefix is always this member's.
    pub fn message(id: &MessageId) -> Self {
        let mut k = [0u8; 16];
        k[..2].copy_from_slice(&id.sender_epoch.to_le_bytes());
        k[2..6].copy_from_slice(&id.sequence.to_le_bytes());
        k[6..14].copy_from_slice(&id.digest);
        Self {
            class: CLASS_MESSAGE,
            id: k,
        }
    }

    /// Member sync with one depot.
    pub fn sync(depot: DepotId) -> Self {
        let mut k = [0u8; 16];
        k[..4].copy_from_slice(&depot.0);
        Self {
            class: CLASS_SYNC,
            id: k,
        }
    }

    fn depot(&self) -> DepotId {
        DepotId([self.id[0], self.id[1], self.id[2], self.id[3]])
    }
}

/// The invite terms the member runs under, owned.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MemberTerms {
    pub depots: Vec<DepotId>,
    /// Validity window, Unix seconds, both ends included.
    pub valid_from: u32,
    pub valid_until: u32,
    /// Region key for scoped floods; `None` floods unscoped.
    pub region: Option<[u8; 16]>,
}

impl MemberTerms {
    /// No window and no region.
    pub fn open(depots: &[DepotId]) -> Self {
        Self {
            depots: depots.to_vec(),
            valid_from: 0,
            valid_until: u32::MAX,
            region: None,
        }
    }

    fn as_terms(&self) -> InviteTerms<'_> {
        InviteTerms {
            depots: &self.depots,
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            region: self.region,
        }
    }

    /// Pinned depots, duplicates removed, at most the outbox's limit.
    fn pinned(&self) -> Vec<DepotId> {
        let mut v: Vec<DepotId> = Vec::new();
        for d in &self.depots {
            if !v.contains(d) && v.len() < crate::outbox::MAX_PINNED {
                v.push(*d);
            }
        }
        v
    }
}

/// Retry intervals for failed record writes (core interface, open
/// parameters). [`Default`] gives the spec values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PersistTimers {
    /// Waits before the second, third and fourth attempts.
    pub retries: [Millis; 3],
    /// Wait between attempts once in a storage fault.
    pub fault: Millis,
}

impl Default for PersistTimers {
    fn default() -> Self {
        Self {
            retries: [1_000, 10_000, 60_000],
            fault: 600_000,
        }
    }
}

/// What a member is built from. The host keeps the invite; the keys,
/// sender prefix and terms come from it.
#[derive(Clone, Debug)]
pub struct MemberConfig {
    pub keys: MemberKeys,
    /// The first four bytes of this member's public key.
    pub sender_prefix: [u8; 4],
    pub terms: MemberTerms,
    pub outbox_timers: OutboxTimers,
    pub sync_timers: SyncTimers,
    pub persist_timers: PersistTimers,
    pub limits: MemberLimits,
}

impl MemberConfig {
    /// Spec timer values and default (app) limits.
    pub fn new(keys: MemberKeys, sender_prefix: [u8; 4], terms: MemberTerms) -> Self {
        Self {
            keys,
            sender_prefix,
            terms,
            outbox_timers: OutboxTimers::default(),
            sync_timers: SyncTimers::default(),
            persist_timers: PersistTimers::default(),
            limits: MemberLimits::default(),
        }
    }
}

/// Where a message reached the member from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReceiveSource {
    /// The flood itself, heard on air by the radio.
    Live,
    /// A depot gave it back: a reply to a request, or recovered from a push.
    Depot,
    /// A stock companion decrypted it and handed it over as channel data,
    /// which it also does from its offline queue for the time the app was
    /// away.
    CompanionQueue,
}

/// What the radio reported about the exact packet the host passes in with
/// [`Member::on_rx_with`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RxMeta {
    /// Signal-to-noise ratio in quarter dB, as the companion reports it.
    pub snr_x4: i8,
    /// RSSI in dBm.
    pub rssi: i8,
}

/// What the user interface is told, in order.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MemberEvent {
    /// One of this member's messages was queued. The host may keep it for
    /// history and give it back with [`Member::replay_own`].
    Queued {
        message: MessageId,
        sender_ts: u32,
        text: String,
    },
    /// One of this member's messages changed state.
    State {
        message: MessageId,
        state: OutboxState,
    },
    /// A send was refused.
    Refused { reason: Refusal },
    /// Show "Depot D is not storing".
    DepotNotStoring { depot: DepotId },
    /// Withdraw "Depot D is not storing".
    DepotStoring { depot: DepotId },
    /// A channel packet of this channel, heard for the first time. The host
    /// may keep it for history and give it back with
    /// [`Member::replay_heard`].
    Heard {
        payload: Box<heapless::Vec<u8, 184>>,
        received: u32,
    },
    /// A new readable message from another member: a text, or a long
    /// message just decoded.
    ///
    /// `source` is how this copy reached the member. `rx` is what the radio
    /// reported for that exact packet, and only when `source` is
    /// [`ReceiveSource::Live`] and the host passed it in.
    Message {
        id: MessageId,
        sender_ts: u32,
        text: String,
        source: ReceiveSource,
        rx: Option<RxMeta>,
    },
    /// A sequence of a stream is missing.
    Gap { stream: StreamKey, sequence: u32 },
    /// An invite update arrived. The host applies it to the invite it holds
    /// and, if accepted, calls [`Member::invite_changed`].
    InviteUpdate(record::InviteUpdate),
    /// Up to date with a depot, as of `unix` when the wall clock is known.
    CheckedAt { depot: DepotId, unix: Option<u32> },
    /// Show (`earlier`) or withdraw "earlier messages on the depot" for this
    /// depot. The member's own view shows it while any depot has it.
    EarlierOnDepot { depot: DepotId, earlier: bool },
    /// The fourth attempt at a record write failed.
    StorageFault,
    /// Every record write that faulted has since succeeded.
    StorageRecovered,
}

/// What the host is asked to do, in order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MemberOutput {
    /// Store this value under `key`; an empty value deletes the record.
    /// Answer with [`Member::persist_done`].
    Persist {
        key: RecordKey,
        value: Vec<u8>,
    },
    Event(MemberEvent),
}

/// A packet for the radio.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MemberTx {
    pub raw: heapless::Vec<u8, 256>,
    /// For outbox packets: Meshkeep firmware reports it sent with
    /// [`Member::transmitted`].
    pub handle: Option<u32>,
}

/// Counters and flags.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct MemberStatus {
    pub started: bool,
    pub storage_fault: bool,
    pub outputs_waiting: u32,
    pub tx_waiting: u32,
    /// Record writes not yet durable: queued, in flight or failed.
    pub unsaved: u32,
    pub outbox_messages: u32,
    pub tx_dropped: u32,
    pub events_dropped: u32,
}

/// Which machine a record or transmit belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Group {
    Outbox,
    Sync(DepotId),
}

#[derive(Clone, Debug)]
struct Rec {
    key: RecordKey,
    value: Vec<u8>,
    group: Group,
    /// Transmits emitted after this point wait for the record.
    gate: u64,
    /// Failed attempts so far.
    fails: u8,
}

#[derive(Clone, Debug)]
enum Out {
    Event(MemberEvent),
    Persist(Rec),
}

#[derive(Clone, Debug)]
struct Tx {
    seq: u64,
    group: Group,
    raw: heapless::Vec<u8, 256>,
    handle: Option<u32>,
}

/// What hearing one record did.
enum Heard {
    Nothing,
    New,
    #[cfg_attr(not(feature = "raptorq"), allow(dead_code))]
    Long(String),
}

/// One message identity kept in the radio profile's bounded dedupe ring.
#[derive(Clone, Copy, Debug)]
struct RecentMessage {
    id: MessageId,
    #[cfg_attr(not(feature = "raptorq"), allow(dead_code))]
    long_done: bool,
}

/// The member side of one channel.
pub struct Member {
    keys: MemberKeys,
    own: [u8; 4],
    terms: MemberTerms,
    outbox_timers: OutboxTimers,
    sync_timers: SyncTimers,
    persist_timers: PersistTimers,
    sync_limits: SyncLimits,
    heard_limit: usize,
    /// Most streams tracked for gaps (`MemberLimits::streams`).
    stream_limit: usize,
    #[cfg(feature = "raptorq")]
    long_limit: usize,
    started: bool,
    /// Before `start`, a scratch outbox that checks restored records.
    outbox: Outbox,
    restored_stream: Option<SenderStream>,
    restored_messages: Vec<(MessageId, Vec<u8>)>,
    /// Most messages the outbox holds (`MemberLimits::outbox`).
    outbox_capacity: usize,
    /// Sender epochs of the restored messages: a new stream avoids them.
    restored_epochs: Vec<u16>,
    stale: Vec<RecordKey>,
    /// Records refused as a newer format. Never written or deleted.
    newer: Vec<RecordKey>,
    syncs: Vec<MemberSync>,
    paths: PathBook,
    view: ChannelView,
    /// Depots with earlier messages not fetched.
    earlier: Vec<DepotId>,
    /// Message identity index. None with view_slots 0: the view keeps
    /// nothing, so a bounded ring of `heard` recent message identities
    /// dedupes Message and long-message events instead, and no per-message
    /// table grows without limit.
    index: Option<MessageIndex>,
    /// Recent message identities with view_slots 0 (cap `heard`), each with
    /// whether its long message was already decoded and reported.
    recent: VecDeque<RecentMessage>,
    gaps: BTreeMap<StreamKey, StreamGaps>,
    #[cfg(feature = "raptorq")]
    long: Vec<(MessageId, crate::fec::coded::LongAssembler)>,
    shown: VecDeque<MessageId>,
    heard: VecDeque<[u8; 8]>,
    pending_text: Option<String>,
    last_queued: Option<MessageId>,
    seq: u64,
    outputs: VecDeque<Out>,
    in_flight: Option<Rec>,
    failed: Vec<(Rec, Millis)>,
    tx: VecDeque<Tx>,
    /// Nothing is handed to the radio before this: `TURNAROUND` after the
    /// last packet heard.
    quiet_until: Millis,
    /// The latest monotonic time any call reported.
    seen: Millis,
    /// The machine whose request was last handed to the radio. While its
    /// reply is due, no other request goes.
    gate: Option<Group>,
    fault: bool,
    tx_dropped: u32,
    events_dropped: u32,
}

/// A direct-routed packet: one addressed to a depot.
fn is_direct(raw: &[u8]) -> bool {
    raw.first().is_some_and(|h| h & 0x03 == 0x02)
}

/// A link packet from a member: a request.
fn is_request(raw: &[u8]) -> bool {
    is_direct(raw)
        && raw
            .first()
            .is_some_and(|h| (h >> 2) & 0x0f == crate::raw::PT_RAW_CUSTOM)
}

fn encode_stream(s: SenderStream) -> Vec<u8> {
    let mut v = Vec::with_capacity(7);
    v.push(STREAM_VERSION);
    v.extend_from_slice(&s.epoch.to_le_bytes());
    v.extend_from_slice(&s.next_sequence.to_le_bytes());
    v
}

fn decode_stream(v: &[u8]) -> Result<SenderStream, Error> {
    let (&version, rest) = v.split_first().ok_or(Error::Truncated)?;
    if version > STREAM_VERSION {
        return Err(Error::UnknownVersion);
    }
    if version == 0 {
        return Err(Error::Invalid("record version"));
    }
    if rest.len() != 6 {
        return Err(Error::BadLength);
    }
    Ok(SenderStream {
        epoch: u16::from_le_bytes([rest[0], rest[1]]),
        next_sequence: u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]),
    })
}

impl Member {
    /// A member that has not started. Restore records, then call
    /// [`Member::start`].
    pub fn new(cfg: MemberConfig) -> Self {
        let pinned = cfg.terms.pinned();
        let sync_limits = SyncLimits {
            known: cfg.limits.known,
            attempts: cfg.limits.attempts,
            lacking: cfg.limits.lacking,
        };
        let syncs = pinned
            .iter()
            .map(|d| MemberSync::with_limits(cfg.keys.clone(), *d, cfg.sync_timers, sync_limits))
            .collect();
        let scratch = Outbox::new(
            cfg.keys.clone(),
            cfg.sender_prefix,
            SenderStream {
                epoch: 0,
                next_sequence: 0,
            },
            cfg.terms.as_terms(),
            cfg.outbox_timers,
        );
        let mut scratch = scratch;
        scratch.set_capacity(cfg.limits.outbox);
        Self {
            keys: cfg.keys,
            outbox_capacity: cfg.limits.outbox.clamp(1, crate::outbox::MAX_MESSAGES),
            own: cfg.sender_prefix,
            terms: cfg.terms,
            outbox_timers: cfg.outbox_timers,
            sync_timers: cfg.sync_timers,
            persist_timers: cfg.persist_timers,
            sync_limits,
            heard_limit: cfg.limits.heard.max(1),
            stream_limit: cfg.limits.streams.max(1),
            #[cfg(feature = "raptorq")]
            long_limit: cfg.limits.long,
            started: false,
            outbox: scratch,
            restored_stream: None,
            restored_messages: Vec::new(),
            restored_epochs: Vec::new(),
            stale: Vec::new(),
            newer: Vec::new(),
            syncs,
            paths: PathBook::with_per_depot(cfg.limits.paths),
            view: ChannelView::with_limit(cfg.limits.view_slots),
            earlier: Vec::new(),
            index: (cfg.limits.view_slots > 0).then(MessageIndex::new),
            recent: VecDeque::new(),
            gaps: BTreeMap::new(),
            #[cfg(feature = "raptorq")]
            long: Vec::new(),
            shown: VecDeque::new(),
            heard: VecDeque::new(),
            pending_text: None,
            last_queued: None,
            seq: 0,
            outputs: VecDeque::new(),
            in_flight: None,
            failed: Vec::new(),
            tx: VecDeque::new(),
            quiet_until: 0,
            seen: 0,
            gate: None,
            fault: false,
            tx_dropped: 0,
            events_dropped: 0,
        }
    }

    /// Gives back one stored record, before [`Member::start`].
    ///
    /// A record of a newer format is `UnknownVersion`: the host keeps it,
    /// the member never writes or deletes its key, and [`Member::start`]
    /// then refuses with `UnknownVersion`, so the host can show that the
    /// stored state belongs to a newer version. A damaged record is a length
    /// or `Invalid` error and the member starts without it. A sync record for
    /// a depot no longer pinned is accepted and deleted at start.
    pub fn restore(&mut self, key: &RecordKey, value: &[u8]) -> Result<(), Error> {
        if self.started {
            return Err(Error::Invalid("restore after start"));
        }
        let r = self.restore_inner(key, value);
        if r == Err(Error::UnknownVersion) && !self.newer.contains(key) {
            self.newer.push(*key);
        }
        r
    }

    fn restore_inner(&mut self, key: &RecordKey, value: &[u8]) -> Result<(), Error> {
        match key.class {
            CLASS_STREAM => {
                self.restored_stream = Some(decode_stream(value)?);
                Ok(())
            }
            CLASS_MESSAGE => {
                // Past the outbox capacity a Stored copy gives way and its
                // record is deleted at start. An unstored message is never
                // deleted for room: if every slot is unstored, its record is
                // left on disk, unloaded until a later start has room.
                let r = self.outbox.restore_bounded(value)?;
                if let Some(id) = r.kept {
                    self.restored_messages.push((id, value.to_vec()));
                    self.restored_epochs.push(id.sender_epoch);
                }
                if let Some(left) = r.left {
                    self.restored_epochs.push(left.sender_epoch);
                }
                if let Some(gone) = r.dropped {
                    if let Some(i) = self
                        .restored_messages
                        .iter()
                        .position(|(id, _)| *id == gone)
                    {
                        self.restored_messages.swap_remove(i);
                    }
                    self.restored_epochs.push(gone.sender_epoch);
                    let k = RecordKey::message(&gone);
                    if !self.stale.contains(&k) {
                        self.stale.push(k);
                    }
                }
                Ok(())
            }
            CLASS_SYNC => {
                let depot = key.depot();
                match self.syncs.iter().position(|s| s.depot() == depot) {
                    Some(i) => {
                        let s = MemberSync::restore_with_limits(
                            self.keys.clone(),
                            depot,
                            self.sync_timers,
                            self.sync_limits,
                            value,
                        )?;
                        self.syncs[i] = s;
                    }
                    None => {
                        if !self.stale.contains(key) {
                            self.stale.push(*key);
                        }
                    }
                }
                Ok(())
            }
            _ => Err(Error::UnknownKind),
        }
    }

    /// Starts the machines from the restored records and arms every timer
    /// from `now`. With no stream record a new sender stream, on an epoch
    /// no restored message uses, is made and persisted.
    ///
    /// Refused with `UnknownVersion`, writing nothing, when any record given
    /// to [`Member::restore`] was of a newer format: running without it
    /// would write over state a newer version made (a stream record the
    /// member cannot read, for one, could make it reuse sequence numbers).
    pub fn start(&mut self, now: Now, rng: &mut impl RngCore) -> Result<(), Error> {
        self.saw(now);
        if self.started {
            return Err(Error::Invalid("started twice"));
        }
        if !self.newer.is_empty() {
            return Err(Error::UnknownVersion);
        }
        let stream = match self.restored_stream {
            Some(s) => s,
            None => {
                let s = SenderStream::new(rng, &self.restored_epochs);
                self.persist(RecordKey::stream(), encode_stream(s), Group::Outbox);
                s
            }
        };
        let mut outbox = Outbox::new(
            self.keys.clone(),
            self.own,
            stream,
            self.terms.as_terms(),
            self.outbox_timers,
        );
        outbox.set_capacity(self.outbox_capacity);
        self.restored_epochs = Vec::new();
        // Drop the scratch copies before restoring, so the two are never
        // held at once.
        self.outbox.release_messages();
        for (_, v) in core::mem::take(&mut self.restored_messages) {
            // Each was checked by the scratch outbox, within its capacity.
            let _ = outbox.restore(&v);
        }
        self.outbox = outbox;
        self.started = true;
        for key in core::mem::take(&mut self.stale) {
            let group = if key.class == CLASS_MESSAGE {
                Group::Outbox
            } else {
                Group::Sync(key.depot())
            };
            self.persist(key, Vec::new(), group);
        }
        let epochs: Vec<(DepotId, StoreEpoch)> = self
            .syncs
            .iter()
            .flat_map(|s| s.epochs().iter().map(move |e| (s.depot(), *e)))
            .collect();
        let out = self
            .outbox
            .start(now.mono, now.wall(), &epochs, &mut self.paths, rng);
        self.apply_outbox(now, out, rng);
        // History left on a depot before the restart still shows.
        let earlier: Vec<DepotId> = self
            .syncs
            .iter()
            .filter(|s| s.earlier_on_depot())
            .map(|s| s.depot())
            .collect();
        for depot in earlier {
            self.earlier.push(depot);
            self.emit(MemberEvent::EarlierOnDepot {
                depot,
                earlier: true,
            });
        }
        self.view.set_earlier_on_depot(!self.earlier.is_empty());
        Ok(())
    }

    // ---- inputs ----

    /// Queues a text. Returns the message id, or `None` when the outbox
    /// refused it ([`MemberEvent::Refused`] says why).
    pub fn send(
        &mut self,
        now: Now,
        text: &str,
        rng: &mut impl RngCore,
    ) -> Result<Option<MessageId>, Error> {
        self.saw(now);
        self.check_started()?;
        self.pending_text = Some(String::from(text));
        self.last_queued = None;
        self.feed_outbox(now, OutboxInput::Send { text }, rng);
        self.pending_text = None;
        Ok(self.last_queued.take())
    }

    /// The user discards a message that is not Stored.
    pub fn discard(
        &mut self,
        now: Now,
        message: MessageId,
        rng: &mut impl RngCore,
    ) -> Result<(), Error> {
        self.saw(now);
        self.check_started()?;
        self.feed_outbox(now, OutboxInput::Discard { message }, rng);
        Ok(())
    }

    /// The user taps "Try again" on a held message.
    pub fn retry(
        &mut self,
        now: Now,
        message: MessageId,
        rng: &mut impl RngCore,
    ) -> Result<(), Error> {
        self.saw(now);
        self.check_started()?;
        self.feed_outbox(now, OutboxInput::UserRetry { message }, rng);
        Ok(())
    }

    /// The user asks for older history from a depot.
    pub fn fetch_older(
        &mut self,
        now: Now,
        depot: DepotId,
        rng: &mut impl RngCore,
    ) -> Result<(), Error> {
        self.saw(now);
        self.check_started()?;
        if let Some(i) = self.sync_index(depot) {
            self.feed_sync(now, i, SyncInput::FetchOlder { depot }, rng);
        }
        Ok(())
    }

    /// Every raw packet the radio decoded. Never an error: anything
    /// malformed or foreign is ignored. Returns true when it decoded as a
    /// raw packet.
    pub fn on_rx(&mut self, now: Now, bytes: &[u8], rng: &mut impl RngCore) -> bool {
        self.on_rx_with(now, bytes, None, rng)
    }

    /// [`Member::on_rx`] with what the radio reported for this packet.
    pub fn on_rx_with(
        &mut self,
        now: Now,
        bytes: &[u8],
        meta: Option<RxMeta>,
        rng: &mut impl RngCore,
    ) -> bool {
        self.saw(now);
        // Turnaround: whoever sent this may send again at once, and carrier
        // sense needs time to hear it. Any packet counts, ours or not.
        self.quiet_until = self
            .quiet_until
            .max(now.mono.saturating_add(crate::radio::TURNAROUND));
        if !self.started {
            return false;
        }
        self.hold_requests(now.mono);
        let Ok(raw) = RawPacket::decode(bytes) else {
            return false;
        };
        if raw.payload_type == PT_GRP_DATA {
            self.on_channel_payload(now, &raw.payload, ReceiveSource::Live, meta, rng);
        }
        self.feed_outbox(now, OutboxInput::RawHeard { raw: &raw }, rng);
        let reachable = |m: &Self| {
            m.syncs
                .iter()
                .filter(|s| m.paths.has_any(s.depot()))
                .count()
        };
        let before = reachable(self);
        for i in 0..self.syncs.len() {
            self.feed_sync(now, i, SyncInput::RawHeard { raw: &raw }, rng);
        }
        // A reply to a sync request may have confirmed a path the outbox is
        // waiting for, or restored one to a depot that had none left: the
        // outbox takes that as a path learned, and leaves Held for it.
        let input = if reachable(self) > before {
            OutboxInput::PathLearned
        } else {
            OutboxInput::Tick
        };
        self.feed_outbox(now, input, rng);
        self.ask_for_paths(now, rng);
        true
    }

    /// A channel record a stock companion decrypted and queued. The depot
    /// trailer is rebuilt so the packet is the one on air.
    pub fn on_channel_record(&mut self, now: Now, rec: &[u8], rng: &mut impl RngCore) {
        self.saw(now);
        if !self.started {
            return;
        }
        if let Ok(payload) = channel::seal(&self.keys, rec) {
            self.on_channel_payload(now, &payload, ReceiveSource::CompanionQueue, None, rng);
        }
    }

    /// The companion connected or rebooted.
    pub fn companion_connected(&mut self, now: Now, rng: &mut impl RngCore) {
        self.saw(now);
        if !self.started {
            return;
        }
        self.feed_outbox(now, OutboxInput::CompanionConnected, rng);
        for i in 0..self.syncs.len() {
            self.feed_sync(now, i, SyncInput::CompanionConnected, rng);
        }
    }

    /// Meshkeep firmware reports an outbox packet sent.
    pub fn transmitted(&mut self, now: Now, handle: u32, rng: &mut impl RngCore) {
        self.saw(now);
        if !self.started {
            return;
        }
        self.feed_outbox(now, OutboxInput::Transmitted { handle }, rng);
    }

    /// A new invite version is held. Depots no longer pinned lose their sync
    /// machine and record; newly pinned ones start in `Unknown`.
    pub fn invite_changed(
        &mut self,
        now: Now,
        terms: MemberTerms,
        rng: &mut impl RngCore,
    ) -> Result<(), Error> {
        self.saw(now);
        self.check_started()?;
        let pinned = terms.pinned();
        self.terms = terms;
        let removed: Vec<DepotId> = self
            .syncs
            .iter()
            .map(MemberSync::depot)
            .filter(|d| !pinned.contains(d))
            .collect();
        self.syncs.retain(|s| pinned.contains(&s.depot()));
        for d in removed {
            self.persist(RecordKey::sync(d), Vec::new(), Group::Sync(d));
        }
        for d in &pinned {
            if self.sync_index(*d).is_none() {
                self.syncs.push(MemberSync::with_limits(
                    self.keys.clone(),
                    *d,
                    self.sync_timers,
                    self.sync_limits,
                ));
            }
        }
        let terms = self.terms.clone();
        self.feed_outbox(
            now,
            OutboxInput::InviteChanged {
                terms: terms.as_terms(),
            },
            rng,
        );
        Ok(())
    }

    /// Runs every timer that is due, record retries included.
    pub fn tick(&mut self, now: Now, rng: &mut impl RngCore) {
        self.saw(now);
        let mut due: Vec<Rec> = Vec::new();
        let mut i = 0;
        while i < self.failed.len() {
            if self.failed[i].1 <= now.mono {
                due.push(self.failed.remove(i).0);
            } else {
                i += 1;
            }
        }
        for r in due.into_iter().rev() {
            self.outputs.push_front(Out::Persist(r));
        }
        if !self.started {
            return;
        }
        self.hold_requests(now.mono);
        self.feed_outbox(now, OutboxInput::Tick, rng);
        for i in 0..self.syncs.len() {
            self.feed_sync(now, i, SyncInput::Tick, rng);
        }
        self.ask_for_paths(now, rng);
    }

    /// The earliest monotonic time a call is needed. The host also calls
    /// [`Member::poll_transmit`] after every call and whenever the radio
    /// becomes free; a deadline covers a transmit only while the turnaround
    /// holds it back.
    pub fn next_deadline(&self) -> Option<Millis> {
        let retries = self.failed.iter().map(|(_, t)| *t);
        if !self.started {
            return retries.min();
        }
        // A packet held only for the turnaround goes when it ends. One held
        // for a reply goes at a sync or outbox deadline or on a packet heard,
        // and one blocked on a record when the host answers it: neither
        // needs the turnaround's end, which has often passed (a deadline in
        // the past that no tick retires would spin a host that sleeps until
        // it). Nor does a turnaround that had ended by the last call: the
        // host polls for transmits after every call.
        let turnaround = (self.quiet_until > self.seen && self.tx_waits_on_turnaround())
            .then_some(self.quiet_until);
        self.syncs
            .iter()
            .filter_map(MemberSync::next_deadline)
            .chain(self.outbox.next_deadline())
            .chain(retries)
            .chain(turnaround)
            .min()
    }

    // ---- outputs ----

    /// The next output, in order. After a `Persist` nothing more comes until
    /// [`Member::persist_done`].
    pub fn poll_output(&mut self) -> Option<MemberOutput> {
        if self.in_flight.is_some() {
            return None;
        }
        match self.outputs.pop_front()? {
            Out::Event(e) => Some(MemberOutput::Event(e)),
            Out::Persist(r) => {
                let out = MemberOutput::Persist {
                    key: r.key,
                    value: r.value.clone(),
                };
                self.in_flight = Some(r);
                Some(out)
            }
        }
    }

    /// Answers the last `Persist`: `ok` only once the record is durable.
    /// Ignored when no `Persist` is waiting for an answer.
    pub fn persist_done(&mut self, now: Now, ok: bool) {
        self.saw(now);
        let Some(mut r) = self.in_flight.take() else {
            return;
        };
        if ok {
            let still = self.failed.iter().any(|(f, _)| self.faulted(f))
                || self
                    .outputs
                    .iter()
                    .any(|o| matches!(o, Out::Persist(f) if self.faulted(f)));
            if self.fault && !still {
                self.fault = false;
                self.emit(MemberEvent::StorageRecovered);
            }
            return;
        }
        r.fails = r.fails.saturating_add(1);
        // A newer value for the same record is already queued: it carries
        // this one's place and count.
        if let Some(Out::Persist(newer)) = self
            .outputs
            .iter_mut()
            .find(|o| matches!(o, Out::Persist(n) if n.key == r.key))
        {
            newer.gate = newer.gate.min(r.gate);
            newer.fails = newer.fails.max(r.fails);
            self.note_fault(&r);
            return;
        }
        let t = self.persist_timers;
        let wait = match r.fails {
            1 => t.retries[0],
            2 => t.retries[1],
            3 => t.retries[2],
            _ => t.fault,
        };
        self.note_fault(&r);
        self.failed.push((r, now.mono.saturating_add(wait)));
    }

    /// The next packet for the radio, if one may go now (state machines,
    /// "Sharing the channel"). Nothing goes within `TURNAROUND` of a packet
    /// heard. While the reply to a request is due or still arriving, nothing
    /// else addressed to a depot (a direct-routed packet) goes: no other
    /// request, and no resend along a path. A flood is never held for a
    /// reply. Call again at [`Member::next_deadline`].
    pub fn poll_transmit(&mut self, now: Now) -> Option<MemberTx> {
        self.saw(now);
        if self.in_flight.is_some() || !self.outputs.is_empty() {
            return None;
        }
        self.hold_requests(now.mono);
        if now.mono < self.quiet_until {
            return None;
        }
        let due = self.gate_due();
        let i = self
            .tx
            .iter()
            .position(|t| !self.blocked(t) && !self.held(t, due))?;
        let t = self.tx.remove(i)?;
        if is_request(&t.raw) {
            match t.group {
                Group::Outbox => {
                    if let Some(h) = t.handle {
                        self.outbox.request_sent(now.mono, h);
                    }
                }
                Group::Sync(d) => {
                    if let Some(i) = self.sync_index(d) {
                        self.syncs[i].request_held(now.mono);
                    }
                }
            }
            self.gate = Some(t.group);
        }
        Some(MemberTx {
            raw: t.raw,
            handle: t.handle,
        })
    }

    /// A message waits for a depot and every path to one has gone stale: its
    /// sync lists now, along the last path dropped, and keeps at it on its
    /// retry timer. An answer restores the path for the outbox. Without
    /// this the outbox would wait for an announcement or for the sync's
    /// next quiet list, up to 30 minutes.
    fn ask_for_paths(&mut self, now: Now, rng: &mut impl RngCore) {
        if !self.outbox.wants_path() {
            return;
        }
        for i in 0..self.syncs.len() {
            if self.paths.all_stale(self.syncs[i].depot())
                && self.syncs[i].state() == SyncState::Idle
            {
                self.feed_sync(now, i, SyncInput::PathWanted, rng);
            }
        }
    }

    /// Notes the time a call reported.
    fn saw(&mut self, now: Now) {
        self.seen = self.seen.max(now.mono);
    }

    /// A packet waits that only the turnaround holds back.
    fn tx_waits_on_turnaround(&self) -> bool {
        let due = self.gate_due();
        self.tx
            .iter()
            .any(|t| !self.blocked(t) && !self.held(t, due))
    }

    /// Is a reply to the request last handed over still due or arriving?
    fn gate_due(&self) -> bool {
        match self.gate {
            Some(Group::Outbox) => self.outbox.reply_due(),
            Some(Group::Sync(d)) => self
                .sync_index(d)
                .is_some_and(|i| self.syncs[i].reply_due()),
            None => false,
        }
    }

    /// A packet to a depot waits while a reply is due. The machine that is
    /// owed the reply may still send: a sync's need is part of its push.
    fn held(&self, t: &Tx, due: bool) -> bool {
        due && is_direct(&t.raw)
            && !(matches!(t.group, Group::Sync(_)) && self.gate == Some(t.group))
    }

    /// `REQ_WAIT` of a request held back has not begun.
    fn hold_requests(&mut self, now: Millis) {
        let due = self.gate_due();
        if !due {
            self.gate = None;
        }
        let wait = now < self.quiet_until;
        for k in 0..self.tx.len() {
            let t = &self.tx[k];
            if !is_request(&t.raw) || !(wait || self.held(t, due) || self.blocked(t)) {
                continue;
            }
            match (t.group, t.handle) {
                (Group::Outbox, Some(h)) => self.outbox.request_held(now, h),
                (Group::Sync(d), _) => {
                    if let Some(i) = self.sync_index(d) {
                        self.syncs[i].request_held(now);
                    }
                }
                _ => {}
            }
        }
    }

    // ---- queries ----

    pub fn status(&self) -> MemberStatus {
        let queued = self
            .outputs
            .iter()
            .filter(|o| matches!(o, Out::Persist(_)))
            .count();
        MemberStatus {
            started: self.started,
            storage_fault: self.fault,
            outputs_waiting: self.outputs.len() as u32,
            tx_waiting: self.tx.len() as u32,
            unsaved: (queued + self.failed.len() + usize::from(self.in_flight.is_some())) as u32,
            outbox_messages: if self.started {
                self.outbox.len() as u32
            } else {
                0
            },
            tx_dropped: self.tx_dropped,
            events_dropped: self.events_dropped,
        }
    }

    /// The channel as every user interface shows it.
    pub fn view(&self) -> &ChannelView {
        &self.view
    }

    /// Marks gaps of `stream` at or below `through` as expired.
    pub fn mark_expired(&mut self, stream: StreamKey, through: u32) {
        self.view.mark_expired(stream, through);
    }

    /// The outbox state of one of this member's messages.
    pub fn outbox_state(&self, message: &MessageId) -> Option<OutboxState> {
        if self.started {
            self.outbox.state(message)
        } else {
            None
        }
    }

    /// Messages held in the outbox, oldest first, with their state. Empty
    /// before start.
    pub fn outbox_messages(&self) -> impl Iterator<Item = crate::outbox::OutboxMessage<'_>> + '_ {
        let started = self.started;
        self.outbox.messages().filter(move |_| started)
    }

    /// True while "earlier messages on the depot" is showing for a pinned
    /// depot.
    pub fn earlier_on_depot(&self, depot: DepotId) -> bool {
        self.sync_index(depot)
            .is_some_and(|i| self.syncs[i].earlier_on_depot())
    }

    /// True while "Depot D is not storing" is showing for a pinned depot.
    pub fn depot_not_storing(&self, depot: DepotId) -> bool {
        self.started && self.outbox.depot_not_storing(depot)
    }

    /// Pinned depots, in invite order.
    pub fn depots(&self) -> Vec<DepotId> {
        self.syncs.iter().map(MemberSync::depot).collect()
    }

    pub fn sync_state(&self, depot: DepotId) -> Option<SyncState> {
        self.sync_index(depot).map(|i| self.syncs[i].state())
    }

    /// Epochs confirmed for a depot, current last.
    pub fn epochs(&self, depot: DepotId) -> Vec<StoreEpoch> {
        self.sync_index(depot)
            .map(|i| self.syncs[i].epochs().to_vec())
            .unwrap_or_default()
    }

    /// The best known path to a depot.
    pub fn best_path(&self, depot: DepotId) -> Option<Path> {
        self.paths.best(depot)
    }

    /// What this member has heard from a pinned depot; `None` if not pinned.
    pub fn depot_observation(&self, depot: DepotId) -> Option<crate::observe::DepotObservation> {
        let i = self.sync_index(depot)?;
        Some(
            self.syncs[i]
                .observed()
                .view(self.paths.has_confirmed(depot)),
        )
    }

    pub fn own_prefix(&self) -> [u8; 4] {
        self.own
    }

    // ---- history ----

    /// Gives back a channel packet the host kept from [`MemberEvent::Heard`].
    /// Fills the view only: no events, nothing for the machines.
    pub fn replay_heard(&mut self, payload: &[u8], received: u32) {
        let Ok(rec) = channel::open(&self.keys, payload) else {
            return;
        };
        let Ok(opened) = record::open(&self.keys, &rec) else {
            return;
        };
        self.remember_heard(content_hash(payload).0);
        let _ = self.hear(&rec, &opened, received);
    }

    /// Gives back one of this member's messages the host kept from
    /// [`MemberEvent::Queued`]. Fills the view only.
    pub fn replay_own(&mut self, message: &MessageId, sender_ts: u32, text: &str, received: u32) {
        self.add_own(message, sender_ts, text, received);
    }

    // ---- routing ----

    fn check_started(&self) -> Result<(), Error> {
        if self.started {
            Ok(())
        } else {
            Err(Error::Invalid("not started"))
        }
    }

    fn sync_index(&self, depot: DepotId) -> Option<usize> {
        self.syncs.iter().position(|s| s.depot() == depot)
    }

    fn feed_outbox(&mut self, now: Now, input: OutboxInput, rng: &mut impl RngCore) {
        let out = self
            .outbox
            .handle(now.mono, now.wall(), input, &mut self.paths, rng);
        self.apply_outbox(now, out, rng);
    }

    fn feed_sync(&mut self, now: Now, i: usize, input: SyncInput, rng: &mut impl RngCore) {
        let Some(s) = self.syncs.get_mut(i) else {
            return;
        };
        let depot = s.depot();
        s.set_wall(now.unix);
        let out = s.handle(now.mono, input, &mut self.paths, rng);
        self.apply_sync(now, depot, out, rng);
    }

    fn apply_outbox(&mut self, now: Now, outs: Vec<OutboxOutput>, rng: &mut impl RngCore) {
        let wall = now.wall();
        for o in outs {
            match o {
                OutboxOutput::Transmit { handle, raw } => {
                    self.push_tx(Group::Outbox, *raw, Some(handle));
                }
                OutboxOutput::State { message, state } => {
                    if state == OutboxState::Queued
                        && let Some(text) = self.pending_text.take()
                    {
                        self.add_own(&message, wall, &text, wall);
                        self.last_queued = Some(message);
                        self.emit(MemberEvent::Queued {
                            message,
                            sender_ts: wall,
                            text,
                        });
                    }
                    self.view.set_state(&message, Some(state));
                    self.emit(MemberEvent::State { message, state });
                }
                OutboxOutput::DepotNotStoring { depot } => {
                    self.emit(MemberEvent::DepotNotStoring { depot });
                }
                OutboxOutput::DepotStoring { depot } => {
                    self.emit(MemberEvent::DepotStoring { depot });
                }
                OutboxOutput::Persist { message, value } => {
                    self.persist(RecordKey::message(&message), value, Group::Outbox);
                }
                OutboxOutput::Refused { reason } => {
                    self.emit(MemberEvent::Refused { reason });
                }
                OutboxOutput::PersistStream { stream } => {
                    self.persist(RecordKey::stream(), encode_stream(stream), Group::Outbox);
                }
                OutboxOutput::EpochConfirmed {
                    depot,
                    epoch,
                    depot_time,
                } => {
                    if let Some(i) = self.sync_index(depot) {
                        self.feed_sync(
                            now,
                            i,
                            SyncInput::EpochConfirmed { epoch, depot_time },
                            rng,
                        );
                    }
                }
            }
        }
    }

    fn apply_sync(
        &mut self,
        now: Now,
        depot: DepotId,
        outs: Vec<SyncOutput>,
        rng: &mut impl RngCore,
    ) {
        for o in outs {
            match o {
                SyncOutput::Transmit { raw } => self.push_tx(Group::Sync(depot), *raw, None),
                SyncOutput::Deliver { payload } => {
                    self.on_channel_payload(now, &payload, ReceiveSource::Depot, None, rng)
                }
                SyncOutput::EpochConfirmed { depot, epoch } => {
                    self.feed_outbox(now, OutboxInput::EpochConfirmed { depot, epoch }, rng);
                }
                SyncOutput::CheckedAt { depot, now: at } => {
                    let age_s = (now.mono.saturating_sub(at) / 1000) as u32;
                    let unix = now.unix.map(|u| u.saturating_sub(age_s));
                    self.emit(MemberEvent::CheckedAt { depot, unix });
                }
                SyncOutput::Announcement { .. } => {}
                SyncOutput::EarlierOnDepot { depot, earlier } => {
                    self.earlier.retain(|d| *d != depot);
                    if earlier {
                        self.earlier.push(depot);
                    }
                    self.view.set_earlier_on_depot(!self.earlier.is_empty());
                    self.emit(MemberEvent::EarlierOnDepot { depot, earlier });
                }
                SyncOutput::Persist { value } => {
                    self.persist(RecordKey::sync(depot), value, Group::Sync(depot));
                }
            }
        }
    }

    fn on_channel_payload(
        &mut self,
        now: Now,
        payload: &[u8],
        source: ReceiveSource,
        meta: Option<RxMeta>,
        rng: &mut impl RngCore,
    ) {
        let Ok(rec) = channel::open(&self.keys, payload) else {
            return;
        };
        let Ok(opened) = record::open(&self.keys, &rec) else {
            return;
        };
        let wall = now.wall();
        let hash = content_hash(payload);
        for i in 0..self.syncs.len() {
            self.feed_sync(now, i, SyncInput::PacketHeld { hash }, rng);
        }
        let (heard, gaps) = self.hear(&rec, &opened, wall);
        let fresh_hash = self.remember_heard(hash.0);
        if fresh_hash {
            let mut p = heapless::Vec::new();
            if p.extend_from_slice(payload).is_ok() {
                self.emit(MemberEvent::Heard {
                    payload: Box::new(p),
                    received: wall,
                });
            }
        }
        if let Opened::Known { hdr, content, tag } = &opened {
            let from_other = hdr.sender_prefix != self.own;
            match (heard, content) {
                (Heard::New, Content::Text(t)) if from_other && fresh_hash => {
                    self.emit(MemberEvent::Message {
                        id: MessageId::from_header(hdr, *tag),
                        sender_ts: hdr.timestamp,
                        text: String::from(t.as_str()),
                        source,
                        rx: meta,
                    });
                }
                (Heard::Long(t), Content::Coded { digest, .. }) if from_other && fresh_hash => {
                    self.emit(MemberEvent::Message {
                        id: MessageId::from_header(hdr, *digest),
                        sender_ts: hdr.timestamp,
                        text: t,
                        source,
                        rx: meta,
                    });
                }
                (Heard::New, Content::InviteUpdate(u)) if fresh_hash => {
                    self.emit(MemberEvent::InviteUpdate(u.clone()));
                }
                _ => {}
            }
        }
        for (stream, sequence) in gaps {
            self.emit(MemberEvent::Gap { stream, sequence });
            for i in 0..self.syncs.len() {
                self.feed_sync(now, i, SyncInput::SequenceGap { stream }, rng);
            }
        }
    }

    // ---- the channel ----

    /// True the first time a content hash is seen.
    fn remember_heard(&mut self, h: [u8; 8]) -> bool {
        if self.heard.contains(&h) {
            return false;
        }
        if self.heard.len() >= self.heard_limit {
            self.heard.pop_front();
        }
        self.heard.push_back(h);
        true
    }

    /// True the first time this message identity is seen. The default app
    /// profile uses the unbounded message index; the radio profile uses a
    /// bounded ring of `heard` recent identities so resends and other
    /// attempts of one message stay one message within the radio limits.
    fn note_message(&mut self, id: MessageId) -> bool {
        if let Some(index) = &mut self.index {
            return index.insert(id) != Seen::Duplicate;
        }
        if self.recent.iter().any(|r| r.id == id) {
            return false;
        }
        if self.recent.len() >= self.heard_limit {
            self.recent.pop_front();
        }
        self.recent.push_back(RecentMessage {
            id,
            long_done: false,
        });
        true
    }

    /// True when this long message was already decoded and reported within
    /// the current profile's limits.
    #[cfg(feature = "raptorq")]
    fn long_already_done(&self, id: &MessageId) -> bool {
        if self.shown.contains(id) {
            return true;
        }
        match &self.index {
            Some(index) => index.long_done(id),
            None => self.recent.iter().any(|r| r.id == *id && r.long_done),
        }
    }

    /// Notes a decoded long message and keeps the recent shown ring bounded.
    #[cfg(feature = "raptorq")]
    fn remember_long_done(&mut self, id: MessageId) {
        if self.long_limit == 0 {
            return;
        }
        if let Some(index) = &mut self.index {
            index.mark_long_done(&id);
        } else if let Some(r) = self.recent.iter_mut().find(|r| r.id == id) {
            r.long_done = true;
        }
        if self.shown.len() >= self.long_limit {
            self.shown.pop_front();
        }
        self.shown.push_back(id);
    }

    fn track_gap(&mut self, stream: StreamKey, seq: u32) -> Vec<(StreamKey, u32)> {
        if !self.gaps.contains_key(&stream) && self.gaps.len() >= self.stream_limit {
            return Vec::new();
        }
        self.gaps
            .entry(stream)
            .or_default()
            .on_sequence(seq)
            .into_iter()
            .filter_map(|c| match c {
                GapChange::Missing(s) => Some((stream, s)),
                _ => None,
            })
            .collect()
    }

    fn add_own(&mut self, id: &MessageId, sender_ts: u32, text: &str, received: u32) {
        self.note_message(*id);
        self.view.insert_own(id, sender_ts, text, received);
        let _ = self.track_gap((id.sender_prefix, id.sender_epoch), id.sequence);
    }

    /// Adds a record heard at `received`; returns what it did and the new
    /// gaps it opened.
    fn hear(
        &mut self,
        rec: &[u8],
        opened: &Opened,
        received: u32,
    ) -> (Heard, Vec<(StreamKey, u32)>) {
        let (hdr, digest) = match opened {
            Opened::Known { hdr, content, tag } => match content {
                Content::Coded { digest, .. } => (hdr, *digest),
                _ => (hdr, *tag),
            },
            Opened::Unreadable { hdr } => (hdr, [0u8; 8]),
        };
        let id = MessageId::from_header(hdr, digest);
        let first = self.note_message(id);
        let mut gaps = Vec::new();
        if first {
            self.view.insert_record(opened, received);
            gaps = self.track_gap((hdr.sender_prefix, hdr.sender_epoch), hdr.sequence);
        }
        #[cfg(feature = "raptorq")]
        if let Opened::Known {
            content: Content::Coded { f, .. },
            ..
        } = opened
            && self.long_limit > 0
            && !self.long_already_done(&id)
        {
            use crate::fec::coded::{LONG_T, LongAssembler};
            let at = match self.long.iter().position(|(m, _)| *m == id) {
                Some(i) => i,
                None => {
                    if self.long.len() >= self.long_limit {
                        self.long.remove(0);
                    }
                    let k = usize::from(*f).div_ceil(LONG_T) as u8;
                    self.long.push((id, LongAssembler::new(id, k, *f)));
                    self.long.len() - 1
                }
            };
            if let Ok(Some(text)) = self.long[at].1.add(&self.keys, rec) {
                self.long.remove(at);
                self.remember_long_done(id);
                self.view.insert_decoded(hdr, digest, &text, received);
                return (Heard::Long(text), gaps);
            }
        }
        #[cfg(not(feature = "raptorq"))]
        let _ = (rec, &self.shown);
        (if first { Heard::New } else { Heard::Nothing }, gaps)
    }

    // ---- queues ----

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn emit(&mut self, e: MemberEvent) {
        if self.outputs.len() >= MAX_OUTPUTS
            && let Some(i) = self.outputs.iter().position(|o| matches!(o, Out::Event(_)))
        {
            self.outputs.remove(i);
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
        self.outputs.push_back(Out::Event(e));
    }

    fn persist(&mut self, key: RecordKey, value: Vec<u8>, group: Group) {
        // Unreachable once started (start refuses), kept as a guard.
        if self.newer.contains(&key) {
            return;
        }
        let mut rec = Rec {
            key,
            value,
            group,
            gate: self.next_seq(),
            fails: 0,
        };
        if let Some(i) = self.failed.iter().position(|(r, _)| r.key == key) {
            let (old, _) = self.failed.remove(i);
            rec.gate = rec.gate.min(old.gate);
            rec.fails = old.fails;
        }
        if let Some(i) = self
            .outputs
            .iter()
            .position(|o| matches!(o, Out::Persist(r) if r.key == key))
            && let Some(Out::Persist(old)) = self.outputs.remove(i)
        {
            rec.gate = rec.gate.min(old.gate);
            rec.fails = rec.fails.max(old.fails);
        }
        self.outputs.push_back(Out::Persist(rec));
    }

    /// Past [`MAX_TX`] the oldest is dropped. A dropped outbox packet is
    /// never reported `transmitted`; the outbox's own timers resend it.
    fn push_tx(&mut self, group: Group, raw: heapless::Vec<u8, 256>, handle: Option<u32>) {
        let seq = self.next_seq();
        if self.tx.len() >= MAX_TX {
            self.tx.pop_front();
            self.tx_dropped = self.tx_dropped.saturating_add(1);
        }
        self.tx.push_back(Tx {
            seq,
            group,
            raw,
            handle,
        });
    }

    /// A transmit waits for every unsaved record its machine emitted before
    /// it. Not gated: an epoch handed between the outbox and a depot's sync
    /// before the sync record holding it is saved (after a crash the epoch
    /// is learned again from the next list or status), and transmits from a
    /// nested call (a `Deliver` fed back to every sync) emitted ahead of a
    /// record later in the outer batch; no such transmit depends on that
    /// record today.
    fn blocked(&self, t: &Tx) -> bool {
        let waits = |r: &Rec| r.group == t.group && r.gate < t.seq;
        self.failed.iter().any(|(r, _)| waits(r))
            || self.in_flight.as_ref().is_some_and(waits)
            || self
                .outputs
                .iter()
                .any(|o| matches!(o, Out::Persist(r) if waits(r)))
    }

    fn faulted(&self, r: &Rec) -> bool {
        r.fails >= 4
    }

    fn note_fault(&mut self, r: &Rec) {
        if self.faulted(r) && !self.fault {
            self.fault = true;
            self.emit(MemberEvent::StorageFault);
        }
    }
}

#[cfg(test)]
mod tests;

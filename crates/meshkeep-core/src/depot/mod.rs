//! The depot for one channel (state machines, "Depot (per channel)"):
//! admission and storing, announcements, requests, area pushes and the
//! transmit order.
//!
//! [`Depot`] composes the depot pieces: the [`store::Store`] (the log, shared
//! by every channel of the depot), the [`clock::DepotClock`] held under the
//! store's durable time ceiling, the [`announcer::Announcer`], and the
//! [`limits::Freshness`] and [`limits::ReplyLimits`] that rate requests. It
//! reads and writes link packets through [`crate::link`] and admits channel
//! packets with [`crate::channel::admit`].
//!
//! Sans-IO. Every call takes the local monotonic time in milliseconds; the
//! clock turns it into running time, which is what the depot reports and
//! compares with request stamps. The announcer's timers (`HOLD`, `ANN_GAP`,
//! `IDLE_ANN`) run on local time, and each announcement carries the running
//! time read when it is sent: so a quiet start reads the clock, and makes
//! its first time raise, only when it first reports a time. Randomness is passed in. Outputs come
//! back from each call: records to persist and state changes first, then
//! packets to transmit in transmit order (statuses and lists, announcements,
//! replays and batches, push symbols). The depot starts on its first call.
//!
//! What persists where (depot store, "What persists and where"): the send
//! counter and running time live in the store as durable ceilings, so a
//! restart resumes them from the store. The keyed record [`DepotPersist`]
//! holds the channel's slot, its store epoch and the epochs it used before,
//! and is written only when the epoch changes. A new epoch is used only once
//! the host has confirmed that record durable with [`Depot::persist_done`].
//!
//! A multi-channel depot holds one `Depot` per channel and offers each
//! received packet to each in turn; the channel hash or the link MAC says
//! which one takes it. They share one log, so `S` is then a handle to it.
//!
//! Not here: the provisioning transport, persistence backends and ESP-NOW
//! sync. A depot never stays quiet because another depot announced: it holds
//! only its own link keys, so it cannot authenticate a peer (spec issue 135).

pub mod announcer;
pub mod blockstore;
pub mod clock;
pub mod limits;
pub mod record;
pub mod store;

#[cfg(test)]
mod tests;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use rand_core::RngCore;

use crate::channel;
use crate::error::Error;
use crate::identity::{canonicalize, content_hash};
use crate::keys::DepotChannelKeys;
use crate::link::{self, Announce, LinkHeader, LinkKind, List, Op, Request, Status, StatusCode};
use crate::radio::{RadioParams, TURNAROUND};
use crate::raw::{PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, Route};
use crate::time::Millis;
use crate::types::{DepotId, Path, Prefix, StoreEpoch};

use announcer::{AnnounceKind, AnnounceTimers, Announcer};
use clock::DepotClock;
use limits::{Fresh, Freshness, Grant, ReplyLimits};
pub use record::{DepotChannelRecord, MAX_RECORD_BYTES, depot_record};

/// The depot channel record, as the host and the node call it.
pub type Provisioning = DepotChannelRecord;

use store::{Fault, Recovery, Slot, Store, StoreError};

#[cfg(feature = "raptorq")]
use crate::fec::push::{BatchEncoder, push_symbol};

/// How long a `STUCK` depot waits between recovery attempts.
pub const STUCK_RETRY: Millis = 10 * 60_000;
/// Waits before offering a failed record write again (core interface,
/// Failed writes); then every [`PERSIST_RETRY_LATER`].
pub const PERSIST_RETRY: [Millis; 3] = [1_000, 10_000, 60_000];
/// Wait between record write attempts after the first four.
pub const PERSIST_RETRY_LATER: Millis = 10 * 60_000;
/// Earlier epochs the keyed record remembers (depot store, **Proposed**).
pub const MAX_EARLIER_EPOCHS: usize = 16;

/// Least running time between two changes of epoch forced by requests from
/// the future (**Proposed** 1 hour).
pub const ROLLBACK_GAP_S: u32 = 3600;
/// Area paths a provisioning carries (wire format section 8).
pub const MAX_AREA_PATHS: usize = 8;
/// Push batches kept in RAM for needs.
pub const MAX_BATCHES: usize = 4;
/// Need rounds answered per batch.
pub const MAX_NEED_ROUNDS: u8 = 3;

/// Keyed record format version.
const PERSIST_VERSION: u8 = 2;
/// Longest stored payload, so that it can be replayed.
const MAX_STORED: usize = link::replay::MAX_PAYLOAD;
/// Most announcements one announcer round makes: zero-hop plus one per
/// merged path, each queued prefix bringing at most one path.
const MAX_ANNOUNCE_PLANS: u32 = 1 + announcer::MAX_PREFIXES as u32;
/// Running time units of the oldest held age.
const AGE_UNIT_MS: Millis = 600_000;
/// Most packets waiting their turn for the radio. A request is answered with
/// at most 17 and an announcement round is at most 17 more; beyond this the
/// newest of the lowest priority is dropped and the member asks again.
pub const MAX_WAITING: usize = 64;

/// Transmit order: lower sends first.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Priority {
    /// Statuses and lists.
    Status = 0,
    Announce = 1,
    /// Replays and push batch packets.
    Replay = 2,
    PushSymbol = 3,
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[allow(clippy::large_enum_variant)] // the interface fixes an inline packet buffer
pub enum DepotOutput {
    /// A whole raw packet for the radio.
    Transmit {
        priority: Priority,
        raw: heapless::Vec<u8, 256>,
    },
    /// Nothing was sent for `count` packets of `what` because a link payload
    /// of `len` bytes does not fit the companion's send limit along a path of
    /// `path_bytes` bytes (172 - P). The host reports it; nothing was lost
    /// beyond the limit itself.
    Omitted {
        what: Omitted,
        count: u8,
        len: usize,
        path_bytes: usize,
    },
    /// Write [`Depot::persist`] as the channel's keyed record, then call
    /// [`Depot::persist_done`].
    Persist,
    StateChanged(DepotState),
}

/// What a [`DepotOutput::Omitted`] output stands for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Omitted {
    Announce,
    Replay,
    PushBatch,
    PushSymbols,
}

/// The store machine's state for this channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DepotState {
    Running,
    /// Storing and evicting oldest first.
    Full,
    /// Cannot store; checks get status code 3.
    Stuck,
}

/// The depot-channel keyed record: the channel's slot in the log, its
/// current store epoch and the epochs it used before, oldest first.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DepotPersist {
    pub slot: Slot,
    pub epoch: StoreEpoch,
    pub earlier: heapless::Vec<StoreEpoch, MAX_EARLIER_EPOCHS>,
    /// Running time in seconds of the last change of epoch forced by a
    /// request from the future, written with that epoch; 0 for none. Version
    /// 1 records have none.
    pub rollback_at: u32,
}

impl DepotPersist {
    /// `version (1) || slot (1) || epoch (2) || n (1) || earlier (2n) ||
    /// rollback_at (4)`; version 1 has no `rollback_at`. A record with no
    /// rollback time is written as version 1, so an older reader opens it;
    /// version 2 is written only once a rollback time is saved.
    pub fn to_bytes(&self) -> heapless::Vec<u8, { 9 + 2 * MAX_EARLIER_EPOCHS }> {
        let mut out = heapless::Vec::new();
        // The capacity covers the longest record.
        let version = if self.rollback_at == 0 {
            1
        } else {
            PERSIST_VERSION
        };
        let _ = out.push(version);
        let _ = out.push(self.slot);
        let _ = out.extend_from_slice(&self.epoch.0.to_le_bytes());
        let _ = out.push(self.earlier.len() as u8);
        for e in &self.earlier {
            let _ = out.extend_from_slice(&e.0.to_le_bytes());
        }
        if self.rollback_at != 0 {
            let _ = out.extend_from_slice(&self.rollback_at.to_le_bytes());
        }
        out
    }

    /// Reads a record. A newer version is [`Error::UnknownVersion`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = b.split_first().ok_or(Error::Truncated)?;
        if version > PERSIST_VERSION {
            return Err(Error::UnknownVersion);
        }
        if version == 0 {
            return Err(Error::Invalid("record version 0"));
        }
        if rest.len() < 4 {
            return Err(Error::Truncated);
        }
        let n = usize::from(rest[3]);
        if n > MAX_EARLIER_EPOCHS {
            return Err(Error::TooLong);
        }
        let tail = if version >= 2 { 4 } else { 0 };
        if rest.len() != 4 + 2 * n + tail {
            return Err(Error::BadLength);
        }
        let rollback_at = if version >= 2 {
            let t = &rest[4 + 2 * n..];
            u32::from_le_bytes([t[0], t[1], t[2], t[3]])
        } else {
            0
        };
        let mut earlier = heapless::Vec::new();
        for c in rest[4..4 + 2 * n].chunks_exact(2) {
            let _ = earlier.push(StoreEpoch(u16::from_le_bytes([c[0], c[1]])));
        }
        Ok(Self {
            slot: rest[0],
            epoch: StoreEpoch(u16::from_le_bytes([rest[1], rest[2]])),
            earlier,
            rollback_at,
        })
    }
}

/// Announcements remembered per channel.
pub const MAX_ANNOUNCEMENTS: usize = 8;

/// `AnnouncementLog::where_` for an announcement along a reversed arrival path.
pub const WHERE_ARRIVAL: u8 = 0xFF;

/// One announcement that was sent (wire format, `DEPOT_ANNOUNCEMENTS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnouncementLog {
    /// Running time in seconds when sent.
    pub depot_time: u32,
    /// 0 idle, 1 new prefixes.
    pub kind: u8,
    /// 0 zero-hop, 1 to 8 the area path's number, 0xFF a reversed arrival path.
    pub where_: u8,
    /// Prefixes listed.
    pub prefixes: u8,
}

/// A push batch kept for needs.
#[cfg(feature = "raptorq")]
struct PushBatch {
    encoder: BatchEncoder,
    batch: link::Batch,
    rounds: u8,
}

/// The depot for one channel. See the module documentation.
pub struct Depot<S: Store> {
    keys: DepotChannelKeys,
    area_paths: Vec<Path>,
    store: S,
    slot: Slot,
    restored: Option<DepotPersist>,
    started: bool,
    announcer: Announcer,
    /// The last announcements sent, newest first. RAM only.
    announced: VecDeque<AnnouncementLog>,
    clock: Option<DepotClock>,
    fresh: Freshness,
    limits: ReplyLimits,
    /// The epoch in use: durable in the keyed record and in the store.
    epoch: Option<StoreEpoch>,
    /// A new epoch drawn and not yet in use.
    pending: Option<StoreEpoch>,
    /// The pending epoch's record is durable; only the store lacks it.
    pending_saved: bool,
    earlier: heapless::Vec<StoreEpoch, MAX_EARLIER_EPOCHS>,
    awaiting_persist: bool,
    /// The record changed while a write of it was unanswered: that write
    /// holds an older record, so it is written again once answered.
    persist_stale: bool,
    persist_failures: u8,
    persist_retry_at: Option<Millis>,
    /// Running time of the last change of epoch forced by a request from the
    /// future, 0 for none: durable, written with that epoch.
    rollback_at: u32,
    /// The same, for the pending epoch, until it is in use.
    pending_rollback_at: Option<u32>,
    /// The last send counter value used or skipped in this epoch.
    send: u32,
    state: DepotState,
    stuck_retry_at: Option<Millis>,
    /// Local and running time at the last clock reading, for deadlines.
    last_local: Millis,
    /// Local time of the last `on_tick`.
    last_tick: Millis,
    last_run: Millis,
    #[cfg(feature = "raptorq")]
    batches: VecDeque<PushBatch>,
    radio: RadioParams,
    /// Packets waiting their turn for the radio, in transmit order.
    waiting: VecDeque<Waiting>,
    /// Nothing is handed to the radio before this.
    send_at: Millis,
    /// Packets are spaced. Off only for scenario tests that read everything
    /// a call produced at once ([`Self::unpaced`]).
    paced: bool,
    waiting_dropped: u64,
}

/// A packet waiting its turn for the radio.
struct Waiting {
    priority: Priority,
    raw: heapless::Vec<u8, 256>,
}

impl<S: Store> Depot<S> {
    /// A depot for one channel over `store`, which has run recovery.
    /// `persisted` is the channel's keyed record from the last run, if any;
    /// without one the channel takes slot 0 and a new epoch, as when it is
    /// first provisioned. Use [`Self::with_slot`] for another slot.
    pub fn new(
        keys: DepotChannelKeys,
        area_paths: Vec<Path>,
        store: S,
        persisted: Option<DepotPersist>,
    ) -> Self {
        let slot = persisted.as_ref().map_or(0, |p| p.slot);
        let mut d = Self::with_slot(keys, area_paths, store, slot);
        if let Some(p) = &persisted {
            d.earlier = p.earlier.clone();
            d.rollback_at = p.rollback_at;
        }
        d.restored = persisted;
        d
    }

    /// A newly provisioned channel in `slot`, with no keyed record yet.
    pub fn with_slot(keys: DepotChannelKeys, area_paths: Vec<Path>, store: S, slot: Slot) -> Self {
        let area_paths: Vec<Path> = area_paths.into_iter().take(MAX_AREA_PATHS).collect();
        let announcer = Announcer::new(area_paths.clone(), AnnounceTimers::default());
        Self {
            keys,
            area_paths,
            store,
            slot,
            restored: None,
            started: false,
            announcer,
            announced: VecDeque::new(),
            clock: None,
            fresh: Freshness::new(0),
            limits: ReplyLimits::new(),
            epoch: None,
            pending: None,
            pending_saved: false,
            earlier: heapless::Vec::new(),
            awaiting_persist: false,
            persist_stale: false,
            persist_failures: 0,
            persist_retry_at: None,
            rollback_at: 0,
            pending_rollback_at: None,
            send: 0,
            state: DepotState::Running,
            stuck_retry_at: None,
            last_local: 0,
            last_tick: 0,
            last_run: 0,
            #[cfg(feature = "raptorq")]
            batches: VecDeque::new(),
            radio: RadioParams::default(),
            waiting: VecDeque::new(),
            send_at: 0,
            paced: true,
            waiting_dropped: 0,
        }
    }

    /// For scenario tests that read every packet of a call at once: no
    /// turnaround and no spacing. The spacing has its own tests.
    #[cfg(test)]
    pub(crate) fn unpaced(mut self) -> Self {
        self.paced = false;
        self
    }

    /// The radio's modulation settings, for packet spacing. UK/EU Narrow
    /// until set.
    pub fn set_radio(&mut self, radio: RadioParams) {
        self.radio = radio;
    }

    /// Packets waiting their turn for the radio.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Packets dropped because [`MAX_WAITING`] were already waiting for the
    /// radio.
    pub fn waiting_dropped(&self) -> u64 {
        self.waiting_dropped
    }

    pub fn depot_id(&self) -> DepotId {
        self.keys.depot_id
    }

    pub fn channel_hash(&self) -> u8 {
        self.keys.channel_hash
    }

    pub fn slot(&self) -> Slot {
        self.slot
    }

    /// Running time in whole seconds at the last `on_tick`, 0 before the
    /// first: the last clock reading plus the local time since.
    pub fn running_secs(&self) -> u32 {
        if !self.clock.as_ref().is_some_and(|c| c.started()) {
            return 0;
        }
        let run = self
            .last_run
            .saturating_add(self.last_tick.saturating_sub(self.last_local));
        u32::try_from(run / 1000).unwrap_or(u32::MAX)
    }

    /// The provisioned area paths.
    pub fn area_paths(&self) -> &[Path] {
        &self.area_paths
    }

    /// The depot channel's keys. Only the depot's own, never the secret.
    pub fn keys(&self) -> &DepotChannelKeys {
        &self.keys
    }

    /// Replaces the area paths, keeping epoch, store and announcer queue.
    /// At most [`MAX_AREA_PATHS`] are kept.
    pub fn set_area_paths(&mut self, area_paths: Vec<Path>) {
        self.area_paths = area_paths.into_iter().take(MAX_AREA_PATHS).collect();
        self.announcer.set_areas(self.area_paths.clone());
    }

    /// The last announcements sent, newest first, at most
    /// [`MAX_ANNOUNCEMENTS`]. Kept in RAM, so a restart clears them.
    pub fn announcements(&self) -> impl Iterator<Item = &AnnouncementLog> {
        self.announced.iter()
    }

    pub fn state(&self) -> DepotState {
        self.state
    }

    /// The epoch in use; `None` until a new epoch's record is durable.
    pub fn epoch(&self) -> Option<StoreEpoch> {
        self.epoch
    }

    /// The last send counter value used in this epoch.
    pub fn send_counter(&self) -> u32 {
        self.send
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Ends this run: the store, and the keyed record to restart from.
    pub fn into_parts(self) -> (S, Option<DepotPersist>) {
        let p = self.persist();
        (self.store, p)
    }

    /// The organiser removed the channel: its records become dead space.
    /// On `Ok` the host takes the store back with [`Self::into_parts`] and
    /// deletes the keyed record. On `Err` nothing changed and the depot
    /// keeps the store, so the host can call this again.
    pub fn remove(&mut self) -> Result<(), StoreError> {
        if self.store.epoch(self.slot).is_some() {
            self.store.remove_channel(self.slot)?;
        }
        Ok(())
    }

    /// The keyed record to write: the epoch in use or the one drawn to
    /// replace it. `None` before the depot has an epoch.
    pub fn persist(&self) -> Option<DepotPersist> {
        let epoch = self
            .pending
            .or(self.epoch)
            .or_else(|| self.restored.as_ref().map(|p| p.epoch))?;
        Some(DepotPersist {
            slot: self.slot,
            epoch,
            earlier: self.earlier.clone(),
            rollback_at: self.pending_rollback_at.unwrap_or(self.rollback_at),
        })
    }

    /// The host wrote the record [`DepotOutput::Persist`] asked for: `ok`
    /// only once it is durable. A failed write is offered again after 1 s,
    /// 10 s, 60 s, then every 10 minutes.
    pub fn persist_done(
        &mut self,
        now: Millis,
        ok: bool,
        rng: &mut impl RngCore,
    ) -> Vec<DepotOutput> {
        let mut out = Vec::new();
        if !self.awaiting_persist {
            return out;
        }
        self.awaiting_persist = false;
        if core::mem::take(&mut self.persist_stale) {
            // That write held an epoch since replaced: write the current
            // record before anything relies on it.
            self.persist_retry_at = None;
            if ok {
                self.persist_failures = 0;
                self.awaiting_persist = true;
                out.push(DepotOutput::Persist);
            } else {
                self.persist_retry_at = Some(now.saturating_add(PERSIST_RETRY[0]));
                self.persist_failures = 1;
            }
            return self.pace(now, out);
        }
        if ok {
            self.persist_failures = 0;
            self.persist_retry_at = None;
            if self.pending.is_some() {
                self.pending_saved = true;
                self.apply_pending(now, rng, &mut out);
            }
        } else {
            let i = usize::from(self.persist_failures);
            self.persist_failures = self.persist_failures.saturating_add(1);
            let wait = PERSIST_RETRY.get(i).copied().unwrap_or(PERSIST_RETRY_LATER);
            self.persist_retry_at = Some(now.saturating_add(wait));
        }
        self.pace(now, out)
    }

    /// A raw packet the radio heard.
    pub fn on_raw(
        &mut self,
        now: Millis,
        raw: &RawPacket,
        rng: &mut impl RngCore,
    ) -> Vec<DepotOutput> {
        let mut out = Vec::new();
        // Turnaround: whoever sent this may send again at once, and carrier
        // sense needs time to hear it.
        self.send_at = self.send_at.max(now.saturating_add(TURNAROUND));
        self.begin(now, rng, &mut out);
        self.follow_log(rng, &mut out);
        match raw.payload_type {
            PT_GRP_DATA => self.on_channel_packet(now, raw, &mut out),
            PT_RAW_CUSTOM => self.on_link_packet(now, raw, rng, &mut out),
            _ => {}
        }
        self.recover_if_due(now, rng, &mut out);
        self.pace(now, out)
    }

    /// Timers: record retries, recovery, the time ceiling, announcements.
    pub fn on_tick(&mut self, now: Millis, rng: &mut impl RngCore) -> Vec<DepotOutput> {
        let mut out = Vec::new();
        self.last_tick = self.last_tick.max(now);
        self.begin(now, rng, &mut out);
        if self.pending.is_some()
            && !self.pending_saved
            && !self.awaiting_persist
            && self.persist_retry_at.is_some_and(|t| t <= now)
        {
            self.persist_retry_at = None;
            self.awaiting_persist = true;
            out.push(DepotOutput::Persist);
        }
        self.recover_if_due(now, rng, &mut out);
        self.follow_log(rng, &mut out);
        // A start writes nothing until it must: the clock is first read
        // (and the start's time raise made) when something reports a time.
        if self.epoch.is_some() && self.announcer.next_deadline().is_none() {
            // Arms the idle timer; nothing is due yet, so nothing is reported.
            let _ = self.announcer.poll(now, |_| Vec::new());
        }
        if self.clock.as_ref().is_some_and(|c| c.started()) {
            let _ = self.ensure_time(now, &mut out);
        }
        self.announce(now, &mut out);
        self.recover_if_due(now, rng, &mut out);
        self.pace(now, out)
    }

    /// When to call [`Self::on_tick`] next, in local time. Calling early is
    /// harmless.
    pub fn next_deadline(&self) -> Option<Millis> {
        if !self.started || self.log_replaced() {
            return Some(0);
        }
        let mut d: Option<Millis> = None;
        let mut take = |t: Millis| d = Some(d.map_or(t, |x| x.min(t)));
        if self.pending.is_some()
            && !self.pending_saved
            && !self.awaiting_persist
            && let Some(t) = self.persist_retry_at
        {
            take(t);
        }
        if self.state == DepotState::Stuck
            && let Some(t) = self.stuck_retry_at
        {
            take(t);
        }
        if !self.waiting.is_empty() {
            take(self.send_at);
        }
        if self.epoch.is_some() && self.state != DepotState::Stuck {
            if let Some(a) = self.announcer.next_deadline() {
                take(a);
            }
            if self.state != DepotState::Stuck
                && let Some(c) = &self.clock
                && c.started()
            {
                take(self.local_at(Millis::from(c.ceiling()) * 1000));
            }
        }
        d
    }

    // ----- start and epochs -----

    fn begin(&mut self, now: Millis, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        if self.started {
            return;
        }
        self.started = true;
        let r = self.store.restart_point();
        self.clock = Some(DepotClock::new(r, self.store.time_ceiling(), now));
        self.fresh = Freshness::new(r);
        self.last_local = now;
        self.last_run = Millis::from(r) * 1000;
        let kept = self
            .restored
            .as_ref()
            .map(|p| p.epoch)
            .filter(|&e| self.store.epoch(self.slot) == Some(e));
        if let Some(e) = kept {
            self.epoch = Some(e);
            self.send = self.store.send_ceiling(self.slot);
            if self.store.is_full(self.slot) {
                self.set_state(DepotState::Full, out);
            }
        } else {
            self.new_epoch(rng, out);
        }
        if self.store.fault().is_some() {
            self.sync_state(now, out);
        }
    }

    /// Draws an epoch that differs from the current one and every earlier
    /// one, and asks for the record to be written. Nothing is sent or stored
    /// until it is durable.
    fn new_epoch(&mut self, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        if let Some(old) = self
            .epoch
            .take()
            .or_else(|| self.restored.as_ref().map(|p| p.epoch))
            .or(self.pending)
        {
            remember(&mut self.earlier, old);
        }
        self.restored = None;
        self.fresh.reset_epoch();
        let e = self.draw_epoch(rng);
        self.pending = Some(e);
        self.pending_saved = false;
        self.send = 0;
        self.announcer = Announcer::new(self.area_paths.clone(), AnnounceTimers::default());
        #[cfg(feature = "raptorq")]
        self.batches.clear();
        self.persist_failures = 0;
        self.persist_retry_at = None;
        if self.awaiting_persist {
            // Only one write is offered at a time (core interface): this
            // record follows once the host answers the one in flight.
            self.persist_stale = true;
        } else {
            self.awaiting_persist = true;
            out.push(DepotOutput::Persist);
        }
    }

    fn draw_epoch(&self, rng: &mut impl RngCore) -> StoreEpoch {
        let current = self.store.epoch(self.slot);
        let free = |e: StoreEpoch| !self.earlier.contains(&e) && Some(e) != current;
        for _ in 0..64 {
            let e = StoreEpoch(rng.next_u32() as u16);
            if free(e) {
                return e;
            }
        }
        // Unreachable with any real random source: at most 17 of 65536
        // values are excluded. Never loop forever.
        (0..=u16::MAX)
            .map(StoreEpoch)
            .find(|&e| free(e))
            .unwrap_or(StoreEpoch(0))
    }

    /// The pending epoch's record is durable: give it to the store.
    fn apply_pending(&mut self, now: Millis, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        let Some(e) = self.pending else {
            return;
        };
        if self.store.fault().is_some() {
            // Applied after recovery.
            self.sync_state(now, out);
            return;
        }
        let r = if self.store.epoch(self.slot).is_some() {
            self.store.reset_epoch(self.slot, e)
        } else {
            self.store.add_channel(self.slot, e)
        };
        match r {
            Ok(()) => {
                self.pending = None;
                self.pending_saved = false;
                self.epoch = Some(e);
                if let Some(t) = self.pending_rollback_at.take() {
                    self.rollback_at = t;
                }
                // Arm the idle timer now, so a quiet depot has a deadline.
                if self.announcer.next_deadline().is_none() {
                    let _ = self.announcer.poll(now, |_| Vec::new());
                }
                self.send = self.store.send_ceiling(self.slot);
                let s = if self.store.is_full(self.slot) {
                    DepotState::Full
                } else {
                    DepotState::Running
                };
                self.set_state(s, out);
            }
            Err(StoreError::EpochInUse) => {
                // A live record of the slot carries it: draw again.
                self.pending = None;
                remember(&mut self.earlier, e);
                self.new_epoch(rng, out);
            }
            Err(_) => self.sync_state(now, out),
        }
    }

    /// The shared log was replaced (another channel's depot ran the
    /// recovery that made a new log): this channel's epoch is gone.
    fn log_replaced(&self) -> bool {
        self.epoch.is_some()
            && self.store.fault().is_none()
            && self.store.epoch(self.slot) != self.epoch
    }

    /// Moves to a new epoch at once when the log no longer carries ours.
    fn follow_log(&mut self, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        if self.log_replaced() {
            self.stuck_retry_at = None;
            self.set_state(DepotState::Running, out);
            self.new_epoch(rng, out);
        }
    }

    fn recover_if_due(&mut self, now: Millis, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        if self.state == DepotState::Stuck && self.stuck_retry_at.is_some_and(|t| t <= now) {
            self.retry_recovery(now, rng, out);
        }
    }

    fn retry_recovery(&mut self, now: Millis, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        match self.store.recover() {
            Ok(Recovery::Intact) => {
                self.stuck_retry_at = None;
                let s = if self.store.is_full(self.slot) {
                    DepotState::Full
                } else {
                    DepotState::Running
                };
                self.set_state(s, out);
                if self.pending_saved {
                    self.apply_pending(now, rng, out);
                }
            }
            Ok(Recovery::NewLog(slots)) => {
                // Records were lost by something other than eviction: every
                // channel in the list takes a new epoch. The other channels'
                // depots on this log see their epoch gone at their next call
                // (`follow_log`), and `next_deadline` asks for that call now.
                self.stuck_retry_at = None;
                self.set_state(DepotState::Running, out);
                if slots.contains(&self.slot) || self.store.epoch(self.slot) != self.epoch {
                    self.new_epoch(rng, out);
                } else if self.pending_saved {
                    // A new epoch's record was made durable while the store
                    // was faulted, so the channel is in no log yet: apply it
                    // now, or the depot would stay without an epoch.
                    self.apply_pending(now, rng, out);
                }
            }
            Err(_) => self.stuck_retry_at = Some(now.saturating_add(STUCK_RETRY)),
        }
    }

    // ----- state, time and counters -----

    fn set_state(&mut self, s: DepotState, out: &mut Vec<DepotOutput>) {
        if self.state != s {
            self.state = s;
            out.push(DepotOutput::StateChanged(s));
        }
    }

    /// Follows the store after an operation: a fault is `STUCK`, the first
    /// eviction `FULL`.
    fn sync_state(&mut self, now: Millis, out: &mut Vec<DepotOutput>) {
        if let Some(fault) = self.store.fault() {
            if self.state != DepotState::Stuck {
                // A corrupt log means held packets are lost: recover at once
                // (a new log and epoch). Other faults retry every 10 minutes.
                let wait = if fault == Fault::Corrupt {
                    0
                } else {
                    STUCK_RETRY
                };
                self.stuck_retry_at = Some(now.saturating_add(wait));
                self.set_state(DepotState::Stuck, out);
            }
        } else if self.state == DepotState::Running && self.store.is_full(self.slot) {
            self.set_state(DepotState::Full, out);
        }
    }

    /// Tells the clock about a ceiling the store raised on its own.
    fn sync_clock(&mut self, now: Millis) {
        let c = self.store.time_ceiling();
        if let Some(clock) = &mut self.clock
            && c > clock.ceiling()
        {
            clock.on_raised(now, c);
        }
    }

    /// Running time in milliseconds, raising the time ceiling first when
    /// due. `None` before the start's raise is durable.
    fn ensure_time(&mut self, now: Millis, out: &mut Vec<DepotOutput>) -> Option<Millis> {
        let due = self.clock.as_mut()?.needs_raise(now);
        if due && self.store.fault().is_none() {
            match self.store.raise_time_ceiling() {
                Ok(c) => {
                    if let Some(clock) = &mut self.clock {
                        clock.on_raised(now, c);
                    }
                }
                Err(_) => self.sync_state(now, out),
            }
        }
        let run = self.clock.as_mut()?.now_ms(now)?;
        self.last_local = now;
        self.last_run = run;
        Some(run)
    }

    /// The local time at which running time reaches `run`.
    fn local_at(&self, run: Millis) -> Millis {
        self.last_local
            .saturating_add(run.saturating_sub(self.last_run))
    }

    /// The next send counter value, raising its ceiling first when due.
    fn next_send(&mut self, now: Millis, out: &mut Vec<DepotOutput>) -> Option<u32> {
        let v = self.send.checked_add(1)?;
        if v > self.store.send_ceiling(self.slot) {
            match self.store.raise_send_ceiling(self.slot) {
                Ok(c) if c >= v => self.sync_clock(now),
                Ok(_) => return None,
                Err(_) => {
                    self.sync_state(now, out);
                    return None;
                }
            }
        }
        self.send = v;
        Some(v)
    }

    // ----- channel packets -----

    /// Admission: provisioned channel hash, valid length, trailer verifies,
    /// content hash not held. Then append the canonical form (durable on
    /// return), then queue.
    ///
    /// The depot cannot check the outer MAC, so it names and keeps a packet
    /// by its content (ADR 0032): copies that differ only in their MAC bytes
    /// are one record, and a later copy is ignored whatever its MAC or path.
    fn on_channel_packet(&mut self, now: Millis, raw: &RawPacket, out: &mut Vec<DepotOutput>) {
        if self.epoch.is_none() || self.state == DepotState::Stuck {
            return;
        }
        let payload = &raw.payload[..];
        if payload.len() > MAX_STORED
            || !channel::admit(self.keys.channel_hash, &self.keys.depot, payload)
        {
            return;
        }
        let mut canonical = heapless::Vec::<u8, MAX_STORED>::new();
        if canonical.extend_from_slice(payload).is_err() {
            return;
        }
        canonicalize(&mut canonical);
        let hash = content_hash(&canonical);
        match self.store.contains(self.slot, &hash) {
            Ok(false) => {}
            Ok(true) => return,
            Err(_) => {
                self.sync_state(now, out);
                return;
            }
        }
        let Some(run) = self.ensure_time(now, out) else {
            return;
        };
        let stored = self
            .store
            .append(self.slot, hash, &canonical, &raw.path, run);
        self.sync_clock(now);
        // Held counts and fingerprints come from the store, and the announcer
        // forgets evicted prefixes by arrival index (`forget_evicted`): the
        // list is not needed, and on a shared log it may name other channels'
        // packets, or miss ours dropped by another channel's append.
        let _ = self.store.drain_evictions();
        if let Ok(index) = stored {
            self.announcer
                .on_stored(now, hash.prefix(), index, &raw.path);
        }
        self.sync_state(now, out);
    }

    // ----- announcements -----

    fn announce(&mut self, now: Millis, out: &mut Vec<DepotOutput>) {
        let Some(epoch) = self.epoch else {
            return;
        };
        if self.announcer.next_deadline().is_some_and(|d| d > now) {
            return;
        }
        // A stuck store's held set cannot be vouched for: announce nothing
        // until it recovers. The queue waits.
        if self.state == DepotState::Stuck || self.store.fault().is_some() {
            self.sync_state(now, out);
            return;
        }
        // Reports a time: the start's raise is made here if not yet.
        let Some(run) = self.ensure_time(now, out) else {
            // No running time to report (the store cannot raise): the
            // queue waits for recovery.
            self.sync_state(now, out);
            return;
        };
        let newest = self.store.newest_index(self.slot);
        let recent: Vec<Prefix> = self
            .store
            .list_since(self.slot, newest.saturating_sub(16), 16)
            .map(|(v, _)| v.into_iter().map(|(_, p)| p).collect())
            .unwrap_or_default();
        if self.store.fault().is_some() {
            // The read found the log damaged: take the fault path.
            self.sync_state(now, out);
            return;
        }
        self.forget_evicted();
        // Counter values for every plan this round can make, before the
        // queue is taken: a raise failing midway would lose the round.
        if !self.reserve_sends(now, MAX_ANNOUNCE_PLANS, out) {
            return;
        }
        let plans = self.announcer.poll(now, |n| {
            let skip = recent.len().saturating_sub(n);
            recent[skip..].to_vec()
        });
        let depot_time = u32::try_from(run / 1000).unwrap_or(u32::MAX);
        for plan in plans {
            let held = self.store.held(self.slot);
            let oldest_age = self
                .store
                .oldest_arrival(self.slot)
                .map_or(0, |a| run.saturating_sub(a) / AGE_UNIT_MS);
            let a = Announce {
                depot_time,
                oldest_age: u16::try_from(oldest_age).unwrap_or(u16::MAX),
                held: u16::try_from(held).unwrap_or(u16::MAX),
                newest_index: newest,
                fingerprint: self.store.fingerprint(self.slot),
                via: plan.via.clone(),
                prefixes: plan.prefixes.clone(),
            };
            let body = a.encode_body();
            if !fits(body.len() + 20, &plan.via) {
                omit(out, Omitted::Announce, 1, body.len() + 20, &plan.via);
                continue;
            }
            let Some(counter) = self.next_send(now, out) else {
                return;
            };
            let hdr = LinkHeader {
                kind: LinkKind::Announce,
                depot: self.keys.depot_id,
                epoch,
                n: counter.to_le_bytes(),
            };
            if let Ok(p) = link::seal(
                &self.keys.link,
                &hdr,
                0,
                &body,
                true,
                plan.via.bytes().len(),
            ) {
                let where_ = match plan.kind {
                    _ if plan.via.hops() == 0 => 0,
                    AnnounceKind::NewPrefixes => WHERE_ARRIVAL,
                    AnnounceKind::Idle => self
                        .area_paths
                        .iter()
                        .position(|a| *a == plan.via)
                        .map_or(WHERE_ARRIVAL, |i| i as u8 + 1),
                };
                self.announced.push_front(AnnouncementLog {
                    depot_time,
                    kind: u8::from(plan.kind == AnnounceKind::NewPrefixes),
                    where_,
                    prefixes: plan.prefixes.len() as u8,
                });
                self.announced.truncate(MAX_ANNOUNCEMENTS);
                transmit(out, Priority::Announce, plan.via, &p);
            }
        }
    }

    /// Drops queued prefixes whose packets were evicted, by any channel's
    /// append or checkpoint: a channel's held indices are one contiguous run
    /// ending at its newest index.
    fn forget_evicted(&mut self) {
        let newest = self.store.newest_index(self.slot);
        let held = self.store.held(self.slot);
        let oldest = newest.saturating_sub(held).saturating_add(1);
        self.announcer.forget_before(oldest);
    }

    /// Makes sure `n` more send counter values are under a durable ceiling,
    /// raising it first if not. False if they cannot be: nothing is sent.
    fn reserve_sends(&mut self, now: Millis, n: u32, out: &mut Vec<DepotOutput>) -> bool {
        let Some(need) = self.send.checked_add(n) else {
            return false;
        };
        if need <= self.store.send_ceiling(self.slot) {
            return true;
        }
        match self.store.raise_send_ceiling(self.slot) {
            Ok(c) => {
                self.sync_clock(now);
                c >= need
            }
            Err(_) => {
                self.sync_state(now, out);
                false
            }
        }
    }

    // ----- requests -----

    fn on_link_packet(
        &mut self,
        now: Millis,
        raw: &RawPacket,
        rng: &mut impl RngCore,
        out: &mut Vec<DepotOutput>,
    ) {
        // Only the final hop: a request still on its way is not for us yet.
        if raw.route != Route::Direct || raw.path.hops() != 0 {
            return;
        }
        let Ok(peeked) = link::peek(&raw.payload) else {
            return;
        };
        if peeked.kind != LinkKind::Request || peeked.depot != self.keys.depot_id {
            return;
        }
        let Ok((hdr, req)) = Request::open(&self.keys.link, &raw.payload) else {
            return;
        };
        if hdr.depot != self.keys.depot_id {
            return;
        }
        let Some(epoch) = self.epoch else {
            return;
        };
        let Some(run) = self.ensure_time(now, out) else {
            return;
        };
        let now_s = u32::try_from(run / 1000).unwrap_or(u32::MAX);
        match self
            .fresh
            .classify(now_s, req.tag, hdr.epoch == epoch, req.depot_time)
        {
            Fresh::Drop => {}
            Fresh::Behind => self.on_rollback(now_s, rng, out),
            Fresh::Stale => {
                if self.limits.grant_stale(run, &req.reply_path) {
                    self.status(epoch, &req, now_s, StatusCode::Stale, 0, 0, out);
                }
            }
            Fresh::Answer => {
                if self.answer(now, run, epoch, &req, out) {
                    self.fresh.answered(now_s, req.tag, req.depot_time);
                }
            }
        }
    }

    /// A request that verified named a depot time ahead of this depot's
    /// clock in its own epoch: the depot went back (restored from an older
    /// snapshot, or wiped and given its old epoch again), so members hold a
    /// send counter and a view of the store it no longer has, and ignore its
    /// announcements. It takes a new epoch, which members confirm by a list.
    /// A recorded request cannot be ahead of a depot that never went back,
    /// so a replay costs nothing; one change per [`ROLLBACK_GAP_S`] of
    /// running time bounds what a key holder can force.
    fn on_rollback(&mut self, now_s: u32, rng: &mut impl RngCore, out: &mut Vec<DepotOutput>) {
        if self.pending.is_some() || self.state == DepotState::Stuck {
            return;
        }
        // A saved time ahead of the clock (the store and its time ceiling were
        // lost, the keyed record kept) is from another timeline: no block.
        if self.rollback_at != 0
            && self.rollback_at <= now_s
            && now_s - self.rollback_at < ROLLBACK_GAP_S
        {
            return;
        }
        self.new_epoch(rng, out);
        // Written with the new epoch; counted only once that is in use.
        self.pending_rollback_at = Some(now_s.max(1));
    }

    /// Answers a fresh request. True if it was answered in a way that
    /// enters the replay cache.
    fn answer(
        &mut self,
        now: Millis,
        run: Millis,
        epoch: StoreEpoch,
        req: &Request,
        out: &mut Vec<DepotOutput>,
    ) -> bool {
        let now_s = u32::try_from(run / 1000).unwrap_or(u32::MAX);
        let stuck = self.state == DepotState::Stuck;
        match &req.op {
            Op::Check { hashes } => {
                if stuck {
                    // Not storing: tell senders, never cache.
                    if let Grant::Send(_) = self.limits.grant(run, &req.reply_path, 1) {
                        let n = hashes.len() as u8;
                        self.status(epoch, req, now_s, StatusCode::NotStoring, n, 0, out);
                    }
                    return false;
                }
                let mut bitmap = 0u16;
                for (i, h) in hashes.iter().enumerate() {
                    match self.store.contains(self.slot, h) {
                        Ok(true) => bitmap |= 1 << i,
                        Ok(false) => {}
                        Err(_) => {
                            // A failed read is never "not held".
                            self.sync_state(now, out);
                            return false;
                        }
                    }
                }
                let n = hashes.len() as u8;
                self.reply_status(run, epoch, req, now_s, n, bitmap, out)
            }
            Op::List { since, max } => {
                if stuck {
                    return false;
                }
                // Only as many entries as fit along the reply path (26 + 4n
                // bytes in 172 - P); `more` then tells the member to go on.
                let room =
                    link::MAX_SEND_PAYLOAD.saturating_sub(26 + req.reply_path.bytes().len()) / 4;
                let max = (*max).min(u8::try_from(room).unwrap_or(u8::MAX));
                let (entries, more) = match self.store.list_since(self.slot, *since, max) {
                    Ok(v) => v,
                    Err(_) => {
                        self.sync_state(now, out);
                        return false;
                    }
                };
                match self.limits.grant(run, &req.reply_path, 1) {
                    Grant::Silent => false,
                    Grant::OverLimitStatus => {
                        self.status(epoch, req, now_s, StatusCode::OverLimit, 0, 0, out);
                        true
                    }
                    Grant::Send(_) => {
                        let mut prefixes = heapless::Vec::new();
                        for (_, p) in &entries {
                            let _ = prefixes.push(*p);
                        }
                        let list = List {
                            more,
                            through: entries.last().map_or(*since, |&(i, _)| i),
                            prefixes,
                        };
                        self.reply(epoch, req, LinkKind::List, &list.encode_body(), out);
                        true
                    }
                }
            }
            Op::Get { prefixes } => {
                if stuck {
                    return false;
                }
                let mut held: Vec<Vec<u8>> = Vec::new();
                let mut bitmap = 0u16;
                let mut buf = [0u8; MAX_STORED];
                for (i, p) in prefixes.iter().enumerate() {
                    match self.store.get_by_prefix(self.slot, p, &mut buf) {
                        Ok(Some(n)) => {
                            bitmap |= 1 << i;
                            held.push(buf[..n].to_vec());
                        }
                        Ok(None) => {}
                        Err(_) => {
                            self.sync_state(now, out);
                            return false;
                        }
                    }
                }
                // A replay that cannot fit the reply path is not sent; the
                // status then reports it held, so nothing is silently lost.
                let back = req.reply_path.reversed();
                let found = held.len();
                let first_long = held
                    .iter()
                    .find(|p| !fits(12 + p.len(), &back))
                    .map(|p| p.len());
                held.retain(|p| fits(12 + p.len(), &back));
                if let Some(l) = first_long {
                    omit(
                        out,
                        Omitted::Replay,
                        (found - held.len()) as u8,
                        12 + l,
                        &back,
                    );
                }
                let missing = found < prefixes.len() || held.len() < found;
                let wanted = held.len() + usize::from(missing);
                if wanted == 0 {
                    return true;
                }
                match self.limits.grant(run, &req.reply_path, wanted as u8) {
                    Grant::Silent => false,
                    Grant::OverLimitStatus => {
                        self.status(epoch, req, now_s, StatusCode::OverLimit, 0, 0, out);
                        true
                    }
                    Grant::Send(g) => {
                        let g = usize::from(g);
                        for (index, payload) in held.iter().take(g).enumerate() {
                            let Ok(p) = link::seal_replay(
                                &self.keys.link,
                                self.keys.depot_id,
                                epoch,
                                req.tag,
                                index as u8,
                                payload,
                            ) else {
                                continue;
                            };
                            transmit(out, Priority::Replay, back.clone(), &p);
                        }
                        if missing && g > held.len() {
                            let n = prefixes.len() as u8;
                            self.status(epoch, req, now_s, StatusCode::Done, n, bitmap, out);
                        }
                        true
                    }
                }
            }
            #[cfg(feature = "raptorq")]
            Op::Push { since, lacking } => {
                if stuck {
                    return false;
                }
                self.push(now, run, epoch, req, *since, *lacking, out)
            }
            #[cfg(feature = "raptorq")]
            Op::Need {
                batch_id,
                count,
                missing,
            } => self.need(run, epoch, req, *batch_id, *count, *missing, out),
            // Without RaptorQ, area push is not offered (wire format section
            // 6): a push gets a code 0 status with n 0, which the member
            // takes as an answer and turns into gets; a need is ignored.
            #[cfg(not(feature = "raptorq"))]
            Op::Push { .. } => {
                if stuck {
                    return false;
                }
                self.reply_status(run, epoch, req, now_s, 0, 0, out)
            }
            #[cfg(not(feature = "raptorq"))]
            Op::Need { .. } => false,
        }
    }

    /// A code 0 status for a check, within the reply limits.
    #[allow(clippy::too_many_arguments)]
    fn reply_status(
        &mut self,
        run: Millis,
        epoch: StoreEpoch,
        req: &Request,
        now_s: u32,
        n: u8,
        bitmap: u16,
        out: &mut Vec<DepotOutput>,
    ) -> bool {
        match self.limits.grant(run, &req.reply_path, 1) {
            Grant::Silent => false,
            Grant::OverLimitStatus => {
                self.status(epoch, req, now_s, StatusCode::OverLimit, 0, 0, out);
                true
            }
            Grant::Send(_) => {
                self.status(epoch, req, now_s, StatusCode::Done, n, bitmap, out);
                true
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn status(
        &self,
        epoch: StoreEpoch,
        req: &Request,
        now_s: u32,
        code: StatusCode,
        n: u8,
        bitmap: u16,
        out: &mut Vec<DepotOutput>,
    ) {
        let s = Status {
            depot_time: now_s,
            code,
            n,
            bitmap,
        };
        self.reply(epoch, req, LinkKind::Status, &s.encode_body(), out);
    }

    /// Seals a MACed reply named by the request tag and sends it along the
    /// reversed reply path.
    fn reply(
        &self,
        epoch: StoreEpoch,
        req: &Request,
        kind: LinkKind,
        body: &[u8],
        out: &mut Vec<DepotOutput>,
    ) {
        let back = req.reply_path.reversed();
        let hdr = LinkHeader {
            kind,
            depot: self.keys.depot_id,
            epoch,
            n: req.tag,
        };
        if let Ok(p) = link::seal(&self.keys.link, &hdr, 0, body, true, back.bytes().len()) {
            transmit(out, Priority::Status, back, &p);
        }
    }

    // ----- area push -----

    /// A push op: a batch of the stored packets after `since`, then
    /// `lacking + 2` repair symbols, within the reply limits.
    #[cfg(feature = "raptorq")]
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        now: Millis,
        run: Millis,
        epoch: StoreEpoch,
        req: &Request,
        since: u32,
        lacking: u8,
        out: &mut Vec<DepotOutput>,
    ) -> bool {
        let now_s = u32::try_from(run / 1000).unwrap_or(u32::MAX);
        let entries = match self
            .store
            .list_since(self.slot, since, link::batch::MAX_K as u8)
        {
            Ok((v, _)) => v,
            Err(_) => {
                self.sync_state(now, out);
                return false;
            }
        };
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut buf = [0u8; MAX_STORED];
        for (_, p) in &entries {
            match self.store.get_by_prefix(self.slot, p, &mut buf) {
                Ok(Some(n)) => payloads.push(buf[..n].to_vec()),
                Ok(None) => {}
                Err(_) => {
                    self.sync_state(now, out);
                    return false;
                }
            }
        }
        if payloads.is_empty() {
            // Nothing after `since`: say so.
            return self.reply_status(run, epoch, req, now_s, 0, 0, out);
        }
        // Fit the batch to the reply path before anything is charged: each
        // symbol (14 + T bytes, T = 1 + the longest payload) and the batch
        // packet (24 + 4K) must fit in 172 - P. If nothing fits, nothing is
        // sent, charged or cached; the member falls back to gets.
        let back = req.reply_path.reversed();
        let total = payloads.len();
        let first_long = payloads
            .iter()
            .find(|p| !fits(15 + p.len(), &back))
            .map(|p| p.len());
        payloads.retain(|p| fits(15 + p.len(), &back));
        if let Some(l) = first_long {
            omit(
                out,
                Omitted::PushSymbols,
                (total - payloads.len()) as u8,
                15 + l,
                &back,
            );
        }
        let mut batch_len = None;
        while !payloads.is_empty() && !fits(24 + 4 * payloads.len(), &back) {
            batch_len = Some(24 + 4 * payloads.len());
            payloads.pop();
        }
        if let Some(l) = batch_len {
            omit(out, Omitted::PushBatch, 1, l, &back);
        }
        if payloads.is_empty() {
            return false;
        }
        let k = payloads.len() as u8;
        let repairs = lacking.min(k).saturating_add(2);
        match self
            .limits
            .grant(run, &req.reply_path, repairs.saturating_add(1))
        {
            Grant::Silent => false,
            Grant::OverLimitStatus => {
                self.status(epoch, req, now_s, StatusCode::OverLimit, 0, 0, out);
                true
            }
            Grant::Send(g) => {
                let Some(counter) = self.next_send(now, out) else {
                    return false;
                };
                let refs: Vec<&[u8]> = payloads.iter().map(|p| &p[..]).collect();
                let Ok((mut encoder, batch)) = BatchEncoder::new(counter as u16, &refs) else {
                    return false;
                };
                let Ok(p) = link::seal_batch(
                    &self.keys.link,
                    self.keys.depot_id,
                    epoch,
                    counter,
                    &batch,
                    back.bytes().len(),
                ) else {
                    return true;
                };
                transmit(out, Priority::Replay, back.clone(), &p);
                let symbols = encoder.repair_symbols(g.saturating_sub(1));
                self.send_symbols(epoch, &batch, symbols, &back, out);
                if self.batches.len() >= MAX_BATCHES {
                    self.batches.pop_front();
                }
                self.batches.push_back(PushBatch {
                    encoder,
                    batch,
                    rounds: 0,
                });
                true
            }
        }
    }

    /// A need: the missing source symbols it names, or else `count + 1`
    /// more repair symbols; at most 3 rounds per batch. A need for a batch
    /// not held is ignored.
    #[cfg(feature = "raptorq")]
    #[allow(clippy::too_many_arguments)]
    fn need(
        &mut self,
        run: Millis,
        epoch: StoreEpoch,
        req: &Request,
        batch_id: u16,
        count: u8,
        missing: u32,
        out: &mut Vec<DepotOutput>,
    ) -> bool {
        let now_s = u32::try_from(run / 1000).unwrap_or(u32::MAX);
        let Some(i) = self
            .batches
            .iter()
            .position(|b| b.batch.batch_id == batch_id && b.rounds < MAX_NEED_ROUNDS)
        else {
            return false;
        };
        let k = self.batches[i].batch.k;
        // The symbols must fit this need's reply path; if not, nothing is
        // sent, charged or cached.
        let back = req.reply_path.reversed();
        if !fits(14 + usize::from(self.batches[i].batch.t), &back) {
            omit(
                out,
                Omitted::PushSymbols,
                1,
                14 + usize::from(self.batches[i].batch.t),
                &back,
            );
            return false;
        }
        let sources: Vec<u16> = (0..u16::from(k).min(32))
            .filter(|&e| missing & (1 << e) != 0)
            .collect();
        let wanted = if sources.is_empty() {
            count.min(k.saturating_add(2)).saturating_add(1)
        } else {
            sources.len() as u8
        };
        match self.limits.grant(run, &req.reply_path, wanted) {
            Grant::Silent => false,
            Grant::OverLimitStatus => {
                self.status(epoch, req, now_s, StatusCode::OverLimit, 0, 0, out);
                true
            }
            Grant::Send(g) => {
                let b = &mut self.batches[i];
                b.rounds += 1;
                let symbols: Vec<(u16, Vec<u8>)> = if sources.is_empty() {
                    b.encoder.repair_symbols(g)
                } else {
                    sources
                        .iter()
                        .take(usize::from(g))
                        .map(|&e| (e, b.encoder.source_symbol(e)))
                        .collect()
                };
                let batch = b.batch.clone();
                self.send_symbols(epoch, &batch, symbols, &back, out);
                true
            }
        }
    }

    #[cfg(feature = "raptorq")]
    fn send_symbols(
        &self,
        epoch: StoreEpoch,
        batch: &link::Batch,
        symbols: Vec<(u16, Vec<u8>)>,
        back: &Path,
        out: &mut Vec<DepotOutput>,
    ) {
        for (esi, sym) in symbols {
            let Some(s) = push_symbol(batch, esi, sym) else {
                continue;
            };
            if let Ok(p) = link::seal_push_symbol(
                &self.keys.link,
                self.keys.depot_id,
                epoch,
                &s,
                back.bytes().len(),
            ) {
                transmit(out, Priority::PushSymbol, back.clone(), &p);
            }
        }
    }
}

/// Adds an epoch to the remembered list, dropping the oldest when full.
fn remember(list: &mut heapless::Vec<StoreEpoch, MAX_EARLIER_EPOCHS>, e: StoreEpoch) {
    if list.contains(&e) {
        return;
    }
    if list.is_full() {
        list.remove(0);
    }
    let _ = list.push(e);
}

/// True if a link payload of `len` bytes can be sent along `path` by a
/// companion: 172 - P bytes (wire format section 0).
fn fits(len: usize, path: &Path) -> bool {
    len + path.bytes().len() <= link::MAX_SEND_PAYLOAD
}

/// Reports packets left unsent for the send limit.
fn omit(out: &mut Vec<DepotOutput>, what: Omitted, count: u8, len: usize, path: &Path) {
    out.push(DepotOutput::Omitted {
        what,
        count,
        len,
        path_bytes: path.bytes().len(),
    });
}

/// Queues a `RAW_CUSTOM` packet along `path`, zero-hop when it is empty.
fn transmit(out: &mut Vec<DepotOutput>, priority: Priority, path: Path, payload: &[u8]) {
    let mut p = heapless::Vec::new();
    if p.extend_from_slice(payload).is_err() {
        return;
    }
    let raw = RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path,
        payload: p,
    };
    if let Ok(raw) = raw.encode() {
        out.push(DepotOutput::Transmit { priority, raw });
    }
}

/// Repeaters still to pass on an encoded raw packet: the hops of a direct
/// packet's path. A flood's path is where it has been, so it counts none. A
/// route with transport codes carries four bytes of them before `path_len`.
fn hops_of(raw: &[u8]) -> usize {
    let Some(route) = raw.first().map(|h| h & 0x03) else {
        return 0;
    };
    let (direct, at) = match route {
        0x02 => (true, 1),
        0x03 => (true, 5),
        _ => (false, 1),
    };
    if !direct {
        return 0;
    }
    raw.get(at).map_or(0, |b| usize::from(b & 0x3f))
}

impl<S: Store> Depot<S> {
    /// Records and state changes go out at once, in order. Transmits join
    /// the packets waiting for the radio, in transmit order (the order
    /// within a priority kept), and at most one is handed over per call:
    /// none within `TURNAROUND` of a packet heard, and none until the last
    /// one handed over has had its airtime and its gap
    /// ([`RadioParams::burst_spacing_ms`]).
    fn pace(&mut self, now: Millis, out: Vec<DepotOutput>) -> Vec<DepotOutput> {
        let mut rest = Vec::with_capacity(out.len());
        for o in out {
            let DepotOutput::Transmit { priority, raw } = o else {
                rest.push(o);
                continue;
            };
            if self.waiting.len() >= MAX_WAITING {
                self.waiting_dropped = self.waiting_dropped.saturating_add(1);
                match self.waiting.back() {
                    Some(last) if last.priority > priority => {
                        self.waiting.pop_back();
                    }
                    _ => continue,
                }
            }
            let at = self
                .waiting
                .iter()
                .position(|w| w.priority > priority)
                .unwrap_or(self.waiting.len());
            self.waiting.insert(at, Waiting { priority, raw });
        }
        if !self.paced {
            rest.extend(self.waiting.drain(..).map(|w| DepotOutput::Transmit {
                priority: w.priority,
                raw: w.raw,
            }));
            return rest;
        }
        if now >= self.send_at
            && let Some(w) = self.waiting.pop_front()
        {
            let spacing = self.radio.burst_spacing_ms(w.raw.len(), hops_of(&w.raw));
            self.send_at = now.saturating_add(spacing);
            rest.push(DepotOutput::Transmit {
                priority: w.priority,
                raw: w.raw,
            });
        }
        rest
    }
}

//! The node: the member channels and the depots of one radio, behind the
//! call pattern of the core interface (`docs/core-interface.md`, "The
//! facade").
//!
//! The core has a member facade and a depot per channel but no single
//! facade yet, so this composes them: it holds the one persist-in-flight
//! rule across all of them, orders outputs before transmits, buffers
//! restored records until their machine exists, and keeps the depot channels
//! on one shared log. It makes no protocol decisions.
//!
//! With `max_member_channels` 0 the node is the ABI 0.8 single member and
//! format 1 events. With 1 to 4 it holds that many members keyed by channel
//! hash, built with the radio memory profile, and emits format 2 events.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use meshkeep_core::depot::blockstore::{BlockStore, CeilingCopies};
use meshkeep_core::depot::record::paths_digest;
use meshkeep_core::depot::store::{MAX_CHANNELS, MemStore, Store, StoreError};
use meshkeep_core::depot::{
    AnnouncementLog, Depot, DepotOutput, DepotPersist, DepotState, Priority, Provisioning,
};
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::proto::{JournalHandle, JournalInfo};
use meshkeep_core::raw::PT_GRP_DATA;
use meshkeep_core::{
    ChannelSecret, DepotId, Error, Invite, Member, MemberConfig, MemberKeys, MemberLimits,
    MemberOutput, MemberTerms, MessageId, Now, RawPacket, RecordKey,
};
use rand_core::RngCore;

use meshkeep_core::api::{Command, Event as ApiEvent, FORMAT_2};

use crate::codec;
use crate::refs::{self, Aux};
use crate::rt::PlatformRng;
use crate::store::{CCeilings, CStorage, Log, Shared};
use crate::{
    CLASS_DEPOT, MK_CFG_DEPOT_CHANNEL, MK_CFG_DEPOT_REMOVE, MK_CFG_INVITE, MK_CFG_REMOVE_CHANNEL,
    MK_CLASS_INVITE, MK_CLASS_REFS, MK_ERR_ARG, MK_ERR_BUFFER, MK_ERR_FULL, MK_ERR_INPUT,
    MK_ERR_STATE, MK_ERR_STORAGE, MK_ERR_VERSION, MK_OUT_EVENT, MK_OUT_PERSIST,
    MK_TX_MEMBER as TX_MEMBER,
};

/// Map a core error to the ABI code. Variants a newer core adds are input
/// errors until this table learns them.
pub fn code(e: &Error) -> i32 {
    match e {
        Error::UnknownVersion => MK_ERR_VERSION,
        _ => MK_ERR_INPUT,
    }
}

fn store_code(e: StoreError) -> i32 {
    match e {
        StoreError::Geometry => MK_ERR_ARG,
        StoreError::ChannelLimit | StoreError::Full => MK_ERR_FULL,
        StoreError::UnknownChannel | StoreError::EpochInUse => MK_ERR_STATE,
        _ => MK_ERR_STORAGE,
    }
}

/// An item for the host.
pub struct Output {
    pub kind: u8,
    pub key: [u8; 17],
    pub value: Vec<u8>,
}

/// A packet for the radio.
pub struct Tx {
    pub raw: heapless::Vec<u8, 256>,
    pub class: u8,
    pub handle: Option<u32>,
    /// The depot channel it came from.
    pub from: Option<DepotId>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Src {
    /// The legacy ABI 0.8 member (max_member_channels 0).
    Member,
    /// A member channel in `members`, by slot.
    Slot(u8),
    Depot(DepotId),
    /// A node-level record write or delete that is retried on failure.
    Node,
    /// No answer to route: an event, or a persist of a dropped member.
    None,
}

struct Held {
    out: Output,
    src: Src,
}

/// A failed node-level record write held aside for a retry.
struct PendingWrite {
    out: Output,
    fails: u8,
    due: u64,
}

struct Chan {
    id: DepotId,
    hash: u8,
    depot: Depot<Shared>,
}

struct MemberSlot {
    hash: u8,
    invite: Invite,
    member: Box<Member>,
}

/// Counters for `mk_status`.
#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub rx_taken: u32,
    pub rx_ignored: u32,
    /// Stored member records a member rejected as damaged or foreign.
    pub restore_rejected: u32,
    pub last_error: i32,
}

/// The memory profile each member channel gets in this build: the small
/// profile on 32-bit ARM (the nRF52840 companions, about 31 KB of heap
/// budget), the radio profile elsewhere (spec #343). Fixed per platform at
/// compile time; there is no setting.
#[cfg(target_arch = "arm")]
pub const MEMBER_LIMITS: MemberLimits = MemberLimits::radio_small();
#[cfg(not(target_arch = "arm"))]
pub const MEMBER_LIMITS: MemberLimits = MemberLimits::radio();

/// The most heap one member channel takes under [`MEMBER_LIMITS`]. `mk_init`
/// refuses a member role the heap budget cannot hold, so a full table never
/// exhausts the heap.
#[cfg(target_arch = "arm")]
pub const MEMBER_WORST_HEAP: usize = meshkeep_core::member::RADIO_SMALL_WORST_HEAP;
#[cfg(not(target_arch = "arm"))]
pub const MEMBER_WORST_HEAP: usize = meshkeep_core::member::RADIO_WORST_HEAP;

pub struct Node<R: RngCore> {
    rng: R,
    own_prefix: [u8; 4],
    /// Geometry of the depot log: block count, block bytes.
    geometry: Option<(u32, u32)>,
    /// Most bytes the RAM log may span; `None` for the whole geometry.
    log_cap: Option<usize>,
    /// Most channels this depot provisions (1 to `MAX_CHANNELS`).
    pub max_channels: usize,
    /// Most member channels: 0 is the ABI 0.8 single member, 1 to 4 the
    /// member role (`mk_platform.max_member_channels`).
    pub max_member_channels: usize,
    needed: usize,
    started: Option<Now>,
    /// Legacy ABI 0.8 member (`max_member_channels` 0). Boxed: a member is
    /// several KB, and `Node` lives in a static that `mk_init` builds on the
    /// stack first.
    member: Option<Box<Member>>,
    member_secret: Option<ChannelSecret>,
    member_hash: Option<u8>,
    /// Member records: with the member role the keys keep the channel hash
    /// in id byte 15 until they are given to a member.
    member_records: Vec<(RecordKey, Vec<u8>)>,
    /// Restored class 8 invite records, kept until `start` builds members.
    invite_records: Vec<(u8, Invite)>,
    /// A restored invite record of a newer version was refused: `start`
    /// refuses the whole node as it does for newer member records.
    invite_newer: bool,
    /// A restored class 9 reference record of a newer version was refused.
    refs_newer: bool,
    /// Per-channel client references and report state, keyed by hash.
    aux: Vec<Aux>,
    /// The channel hash and message whose class 2 record was offered while a
    /// new reference waited for it to become durable.
    refs_after_message: Option<(u8, MessageId)>,
    /// Keys of stored records of the member channels (classes 1 to 3, 8 and
    /// 9), for the deletes a leave queues.
    record_keys: Vec<[u8; 17]>,
    /// Latest time any call reported, for `poll_output` (which takes none).
    last_now: Now,
    /// Failed node-level record writes held aside for retry, in their
    /// original write order.
    node_failed: Vec<PendingWrite>,
    /// The node-level record handed out and not yet answered.
    node_inflight: Option<Output>,
    /// Failed attempts before this attempt of the node-level record in
    /// flight, and whether it was a retry.
    node_inflight_fails: u8,
    node_inflight_retry: bool,
    /// Node-level record writes are in a storage fault.
    node_fault: bool,
    /// StorageFault or StorageRecovered events waiting to be emitted.
    node_fault_events: VecDeque<Vec<u8>>,
    /// The event journal, when the platform gave `mk_journal_ops`.
    journal: Option<JournalHandle>,
    /// Journal append failures before the current event is returned.
    journal_fails: u8,
    /// When to retry a failed append, monotonic ms.
    journal_due: Option<u64>,
    /// The journal fault bit (bit 1), set after four failed appends.
    journal_fault: bool,
    /// Member channels in slot order (`max_member_channels` 1 to 4).
    members: Vec<MemberSlot>,
    /// Next member channel to ask for a transmit, for round-robin.
    member_tx_next: usize,
    depot_records: Vec<(DepotId, DepotPersist)>,
    log: Option<Rc<RefCell<Log>>>,
    chans: Vec<Chan>,
    out: VecDeque<Held>,
    tx: VecDeque<(Priority, heapless::Vec<u8, 256>, DepotId)>,
    held_out: Option<Held>,
    held_tx: Option<Tx>,
    inflight: Option<Src>,
    last_handle: Option<u32>,
    pub counters: Counters,
}

impl<R: RngCore> Node<R> {
    pub fn new(
        rng: R,
        own_prefix: [u8; 4],
        geometry: Option<(u32, u32)>,
        log_cap: Option<usize>,
    ) -> Self {
        Self {
            rng,
            own_prefix,
            geometry,
            log_cap,
            max_channels: MAX_CHANNELS,
            max_member_channels: 0,
            needed: 0,
            started: None,
            member: None,
            member_secret: None,
            member_hash: None,
            member_records: Vec::new(),
            invite_records: Vec::new(),
            invite_newer: false,
            refs_newer: false,
            aux: Vec::new(),
            refs_after_message: None,
            record_keys: Vec::new(),
            last_now: Now::new(0, None),
            node_failed: Vec::new(),
            node_inflight: None,
            node_inflight_fails: 0,
            node_inflight_retry: false,
            node_fault: false,
            node_fault_events: VecDeque::new(),
            journal: None,
            journal_fails: 0,
            journal_due: None,
            journal_fault: false,
            members: Vec::new(),
            member_tx_next: 0,
            depot_records: Vec::new(),
            log: None,
            chans: Vec::new(),
            out: VecDeque::new(),
            tx: VecDeque::new(),
            held_out: None,
            held_tx: None,
            inflight: None,
            last_handle: None,
            counters: Counters::default(),
        }
    }

    fn fail(&mut self, code: i32) -> i32 {
        self.counters.last_error = code;
        code
    }

    fn aux_for(&self, hash: u8) -> Option<&Aux> {
        self.aux.iter().find(|a| a.hash == hash)
    }

    fn aux_for_mut(&mut self, hash: u8) -> &mut Aux {
        if let Some(i) = self.aux.iter().position(|a| a.hash == hash) {
            &mut self.aux[i]
        } else {
            self.aux.push(Aux::new(hash));
            self.aux.last_mut().expect("just pushed")
        }
    }

    fn push_event(&mut self, ev: ApiEvent) {
        self.out.push_back(Held {
            out: Output {
                kind: MK_OUT_EVENT,
                key: [0; 17],
                value: ev.encode(),
            },
            src: Src::None,
        });
    }

    /// True with `mk_platform.max_member_channels` 1 to 4.
    pub fn member_role(&self) -> bool {
        self.max_member_channels != 0
    }

    /// Attaches the journal opened by `mk_init`.
    pub fn set_journal(&mut self, journal: JournalHandle) {
        self.journal = Some(journal);
    }

    /// The journal's identity and sequence window, if attached.
    pub fn journal_info(&self) -> Option<JournalInfo> {
        self.journal.as_ref().map(|j| j.info())
    }

    /// True while the journal fault bit is set.
    pub fn journal_fault(&self) -> bool {
        self.journal_fault
    }

    /// True while an event is held back waiting for a journal append.
    pub fn journal_blocked(&self) -> bool {
        self.journal.is_some()
            && self
                .held_out
                .as_ref()
                .is_some_and(|h| h.out.kind == MK_OUT_EVENT)
    }

    /// Drops any pending journal retry and its fault bit.
    fn clear_journal_retry(&mut self) {
        self.journal_due = None;
        self.journal_fails = 0;
        self.journal_fault = false;
    }

    /// The event format this node emits.
    pub fn format(&self) -> u8 {
        if self.member_role() {
            FORMAT_2
        } else {
            codec::FORMAT
        }
    }

    /// One stored record, before `start`.
    pub fn restore(&mut self, key: &RecordKey, value: &[u8]) -> Result<(), i32> {
        if self.started.is_some() {
            return Err(self.fail(MK_ERR_STATE));
        }
        match key.class {
            meshkeep_core::member::CLASS_STREAM
            | meshkeep_core::member::CLASS_MESSAGE
            | meshkeep_core::member::CLASS_SYNC => {
                if self.member_role() {
                    // The channel hash in id byte 15 routes the record; the
                    // member sees the key without it.
                    self.member_records.retain(|(k, _)| k != key);
                    self.member_records.push((*key, value.to_vec()));
                    self.note_record_key(key_bytes(key.class, &key.id), true);
                    let hash = key.id[15];
                    let mut clean = *key;
                    clean.id[15] = 0;
                    let result = match self.members.iter_mut().find(|s| s.hash == hash) {
                        Some(slot) => slot.member.restore(&clean, value).err(),
                        None => None,
                    };
                    if let Some(e) = result {
                        let c = code(&e);
                        self.counters.last_error = c;
                        return Err(c);
                    }
                } else {
                    self.member_records.retain(|(k, _)| k != key);
                    self.member_records.push((*key, value.to_vec()));
                    // A member built by an earlier invite gets it too. A newer
                    // format is refused here and again by `start`.
                    if let Some(m) = &mut self.member {
                        m.restore(key, value).map_err(|e| {
                            self.counters.last_error = code(&e);
                            code(&e)
                        })?;
                    }
                }
                Ok(())
            }
            MK_CLASS_INVITE => {
                if !self.member_role() || key.id[..15].iter().any(|&b| b != 0) {
                    return Err(self.fail(MK_ERR_INPUT));
                }
                let Some((&version, body)) = value.split_first() else {
                    return Err(self.fail(MK_ERR_INPUT));
                };
                if version > 1 {
                    // Keep it (the host holds the record) and report a newer
                    // version, as for the member records.
                    self.invite_newer = true;
                    self.note_record_key(key_bytes(key.class, &key.id), true);
                    return Err(self.fail(MK_ERR_VERSION));
                }
                if version == 0 {
                    return Err(self.fail(MK_ERR_INPUT));
                }
                let text = match core::str::from_utf8(body) {
                    Ok(t) => t,
                    Err(_) => return Err(self.fail(MK_ERR_INPUT)),
                };
                let invite = match Invite::from_text(text) {
                    Ok(i) => i,
                    Err(e) => {
                        let c = code(&e);
                        if c == MK_ERR_VERSION {
                            self.invite_newer = true;
                            self.note_record_key(key_bytes(key.class, &key.id), true);
                        }
                        return Err(self.fail(c));
                    }
                };
                let hash = key.id[15];
                if meshkeep_core::channel_hash(&invite.secret) != hash {
                    return Err(self.fail(MK_ERR_INPUT));
                }
                self.invite_records.retain(|(h, _)| *h != hash);
                self.invite_records.push((hash, invite));
                self.note_record_key(key_bytes(key.class, &key.id), true);
                Ok(())
            }
            MK_CLASS_REFS => {
                if !self.member_role() || key.id[..15].iter().any(|&b| b != 0) {
                    return Err(self.fail(MK_ERR_INPUT));
                }
                let hash = key.id[15];
                match refs::decode(value) {
                    Err(refs::DecodeError::Newer) => {
                        self.refs_newer = true;
                        self.note_record_key(key_bytes(key.class, &key.id), true);
                        Err(self.fail(MK_ERR_VERSION))
                    }
                    Err(refs::DecodeError::Invalid) => Err(self.fail(MK_ERR_INPUT)),
                    Ok(entries) => {
                        self.note_record_key(key_bytes(key.class, &key.id), true);
                        let aux = self.aux_for_mut(hash);
                        aux.refs = entries;
                        aux.dirty = false;
                        Ok(())
                    }
                }
            }
            CLASS_DEPOT => {
                let p = DepotPersist::from_bytes(value).map_err(|e| self.fail(code(&e)))?;
                let id = DepotId([key.id[0], key.id[1], key.id[2], key.id[3]]);
                self.depot_records.retain(|(d, _)| *d != id);
                self.depot_records.push((id, p));
                Ok(())
            }
            _ => Err(self.fail(MK_ERR_INPUT)),
        }
    }

    /// Arms the machines. Depots read the clock on their first call.
    pub fn start(&mut self, now: Now) -> Result<(), i32> {
        self.last_now = now;
        if self.started.is_some() {
            return Err(self.fail(MK_ERR_STATE));
        }
        if self.member_role() {
            if self.invite_newer || self.refs_newer {
                let c = MK_ERR_VERSION;
                self.counters.last_error = c;
                return Err(c);
            }
            // Validate every restored invite before changing anything, so a
            // failed start keeps them for a retry.
            let mut new_hashes: Vec<u8> = Vec::new();
            for (hash, invite) in &self.invite_records {
                if let Some(slot) = self.members.iter().find(|s| s.hash == *hash) {
                    if slot.invite.secret.0 != invite.secret.0 {
                        let c = MK_ERR_FULL;
                        self.counters.last_error = c;
                        return Err(c);
                    }
                } else if !new_hashes.contains(hash) {
                    new_hashes.push(*hash);
                }
            }
            if self.members.len() + new_hashes.len() > self.max_member_channels {
                let c = MK_ERR_FULL;
                self.counters.last_error = c;
                return Err(c);
            }
            // Each restored invite builds its member before its records are
            // given to it. A configured invite of a higher version wins over
            // the restored one; on a tie the restored record wins. An invite
            // configured before start still works and persists nothing.
            let restored = self.invite_records.clone();
            for (hash, invite) in restored {
                if let Some(i) = self.members.iter().position(|s| s.hash == hash) {
                    if self.members[i].invite.version > invite.version {
                        let kept = self.members[i].invite.clone();
                        let terms = invite_terms(&kept);
                        let m = self.build_member_for(hash, &kept, terms);
                        self.members[i].member = m;
                    } else {
                        let terms = invite_terms(&invite);
                        let m = self.build_member_for(hash, &invite, terms);
                        self.members[i].invite = invite;
                        self.members[i].member = m;
                    }
                } else {
                    let terms = invite_terms(&invite);
                    let m = self.build_member_for(hash, &invite, terms);
                    self.members.push(MemberSlot {
                        hash,
                        invite,
                        member: m,
                    });
                }
            }
            for i in 0..self.members.len() {
                if let Err(e) = self.members[i].member.start(now, &mut self.rng) {
                    let c = code(&e);
                    self.counters.last_error = c;
                    return Err(c);
                }
            }
            self.invite_records.clear();
            // Boot is the connect: every started member gets the zero-hop
            // resend and the reconnect (G9).
            for i in 0..self.members.len() {
                self.members[i]
                    .member
                    .companion_connected(now, &mut self.rng);
            }
        } else if let Some(m) = &mut self.member {
            m.start(now, &mut self.rng).map_err(|e| {
                self.counters.last_error = code(&e);
                code(&e)
            })?;
        }
        self.started = Some(now);
        for i in 0..self.chans.len() {
            let h = self.chans[i].id;
            let outs = self.chans[i].depot.on_tick(now.mono, &mut self.rng);
            self.absorb(h, outs);
        }
        Ok(())
    }

    /// Each kind has its own frame: inlined together they once made a frame
    /// of about 7 KB, which overflowed the 8 KB ESP32 loop task (issue 296).
    pub fn configure(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        self.last_now = now;
        let r = match kind {
            MK_CFG_INVITE => self.set_invite(now, bytes),
            // The member's leave. It never touches depot channels: those go
            // by kind 4 only.
            MK_CFG_REMOVE_CHANNEL => self.remove_member(bytes),
            _ => return self.configure_depot(now, kind, bytes),
        };
        r.map_err(|c| self.fail(c))
    }

    /// The depot kinds of [`Self::configure`], all the depot protocol
    /// server takes; the others are `MK_ERR_INPUT`. Not inlined, so the
    /// stack check in CI finds it by name.
    #[inline(never)]
    pub fn configure_depot(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        let r = match kind {
            MK_CFG_DEPOT_CHANNEL => self.add_depot(now, bytes),
            MK_CFG_DEPOT_REMOVE => match bytes {
                [a, b, c, d] => self.remove_depot(DepotId([*a, *b, *c, *d])),
                _ => Err(MK_ERR_INPUT),
            },
            _ => Err(MK_ERR_INPUT),
        };
        r.map_err(|c| self.fail(c))
    }

    /// Member `CONFIGURE` kinds 2 and 3 from the proto server, behind a
    /// non-inlined boundary so the depot-only stack graph leaves it out.
    #[inline(never)]
    pub fn member_configure(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        Node::configure(self, now, kind, bytes)
    }

    #[inline(never)]
    fn set_invite(&mut self, now: Now, bytes: &[u8]) -> Result<(), i32> {
        let text = core::str::from_utf8(bytes).map_err(|_| MK_ERR_INPUT)?;
        let invite = Invite::from_text(text).map_err(|e| code(&e))?;
        let region = if invite.region.is_empty() {
            None
        } else {
            meshkeep_core::region_key(&invite.region).ok()
        };
        let terms = MemberTerms {
            depots: invite.depots.to_vec(),
            valid_from: invite.valid_from,
            valid_until: invite.valid_until,
            region,
        };
        if self.member_role() {
            let hash = meshkeep_core::channel_hash(&invite.secret);
            if let Some(i) = self.members.iter().position(|s| s.hash == hash) {
                if self.members[i].invite.secret.0 != invite.secret.0 {
                    return Err(MK_ERR_FULL);
                }
                if self.started.is_none() {
                    let m = self.build_member_for(hash, &invite, terms);
                    self.members[i].member = m;
                    self.members[i].invite = invite;
                    return Ok(());
                }
                self.members[i]
                    .member
                    .invite_changed(now, terms, &mut self.rng)
                    .map_err(|e| code(&e))?;
                self.members[i].invite = invite.clone();
                self.queue_invite_outputs(hash, &invite);
                return Ok(());
            }
            if self.members.len() >= self.max_member_channels {
                return Err(MK_ERR_FULL);
            }
            let mut m = self.build_member_for(hash, &invite, terms);
            if self.started.is_some() {
                m.start(now, &mut self.rng).map_err(|e| code(&e))?;
                m.companion_connected(now, &mut self.rng);
            }
            self.members.push(MemberSlot {
                hash,
                invite: invite.clone(),
                member: m,
            });
            if self.started.is_some() {
                self.queue_invite_outputs(hash, &invite);
            }
            return Ok(());
        }
        if let Some(secret) = &self.member_secret {
            if secret.0 != invite.secret.0 {
                return Err(MK_ERR_STATE);
            }
            if self.started.is_none() {
                // Before start the terms are the ones the member was built with.
                self.member = Some(self.build_member(&invite, terms));
                return Ok(());
            }
            let m = self.member.as_mut().ok_or(MK_ERR_STATE)?;
            m.invite_changed(now, terms, &mut self.rng)
                .map_err(|e| code(&e))?;
            return Ok(());
        }
        let mut m = self.build_member(&invite, terms);
        if self.started.is_some() {
            m.start(now, &mut self.rng).map_err(|e| code(&e))?;
        }
        self.member_hash = Some(meshkeep_core::channel_hash(&invite.secret));
        self.member_secret = Some(invite.secret);
        self.member = Some(m);
        Ok(())
    }

    /// Queues the invite record then the `Channel` event for it.
    #[inline(never)]
    fn queue_invite_outputs(&mut self, hash: u8, invite: &Invite) {
        let key = invite_record_key(hash);
        let value = invite_record_value(invite);
        self.note_record_key(key, true);
        self.out.push_back(Held {
            out: Output {
                kind: MK_OUT_PERSIST,
                key,
                value,
            },
            src: Src::Node,
        });
        let value = ApiEvent::Channel {
            channel: Some(hash),
            invite_version: invite.version,
            valid_from: invite.valid_from,
            valid_until: invite.valid_until,
            depots: invite.depots.to_vec(),
            name: alloc::string::String::from(invite.event_name.as_str()),
        }
        .encode();
        self.out.push_back(Held {
            out: Output {
                kind: MK_OUT_EVENT,
                key: [0; 17],
                value,
            },
            src: Src::None,
        });
    }

    fn note_record_key(&mut self, key: [u8; 17], present: bool) {
        if present {
            if !self.record_keys.contains(&key) {
                self.record_keys.push(key);
            }
        } else {
            self.record_keys.retain(|k| *k != key);
        }
    }

    /// Drops a member channel and queues a delete (empty value) for every
    /// class 1 to 3, 8 and 9 record it had, then `ChannelRemoved`. The class
    /// 8 invite record is deleted last, so a power cut leaves either a
    /// channel that can be built and left again or no records at all. An
    /// unknown hash still deletes stored records under that hash (`MK_OK`
    /// and nothing queued when there are none).
    #[inline(never)]
    fn remove_member(&mut self, bytes: &[u8]) -> Result<(), i32> {
        if !self.member_role() {
            return Err(MK_ERR_INPUT);
        }
        let [hash] = bytes else {
            return Err(MK_ERR_INPUT);
        };
        let hash = *hash;
        let idx = self.members.iter().position(|s| s.hash == hash);
        if let Some(idx) = idx {
            self.members.remove(idx);
            if self.member_tx_next >= self.members.len() {
                self.member_tx_next = 0;
            }
            match self.inflight {
                Some(Src::Slot(i)) if usize::from(i) == idx => self.inflight = Some(Src::None),
                Some(Src::Slot(i)) if usize::from(i) > idx => {
                    self.inflight = Some(Src::Slot(i - 1));
                }
                _ => {}
            }
            let held_slot = match self.held_out.as_ref() {
                Some(Held {
                    src: Src::Slot(i), ..
                }) => Some(usize::from(*i)),
                _ => None,
            };
            if let Some(i) = held_slot {
                if i == idx {
                    self.held_out = None;
                    self.clear_journal_retry();
                } else if i > idx
                    && let Some(Held { src, .. }) = self.held_out.as_mut()
                {
                    *src = Src::Slot((i - 1) as u8);
                }
            }
        }
        self.member_records.retain(|(k, _)| k.id[15] != hash);
        self.invite_records.retain(|(h, _)| *h != hash);
        let mut deletes = Vec::new();
        let mut invite_delete = None;
        self.record_keys.retain(|k| {
            let member_class = matches!(k[0], 1..=3 | 8 | 9);
            if member_class && k[16] == hash {
                if k[0] == MK_CLASS_INVITE {
                    invite_delete = Some(*k);
                } else {
                    deletes.push(*k);
                }
                false
            } else {
                true
            }
        });
        if let Some(k) = invite_delete {
            deletes.push(k);
        }
        let any_deleted = !deletes.is_empty();
        for key in deletes {
            self.out.push_back(Held {
                out: Output {
                    kind: MK_OUT_PERSIST,
                    key,
                    value: Vec::new(),
                },
                src: Src::Node,
            });
        }
        if idx.is_some() || any_deleted {
            let value = ApiEvent::ChannelRemoved {
                channel: Some(hash),
            }
            .encode();
            self.out.push_back(Held {
                out: Output {
                    kind: MK_OUT_EVENT,
                    key: [0; 17],
                    value,
                },
                src: Src::None,
            });
        }
        self.aux.retain(|a| a.hash != hash);
        if self.refs_after_message.is_some_and(|(h, _)| h == hash) {
            self.refs_after_message = None;
        }
        Ok(())
    }

    /// Applies an invite update heard on air: rewrites the class 8 record
    /// with the new version and emits `Channel` again. Updates that are not
    /// newer than the held invite are ignored. For a channel configured
    /// before `start`, which writes no record then, the first accepted update
    /// writes the record as a join after start does.
    #[inline(never)]
    fn accept_invite_update(&mut self, idx: usize, u: &meshkeep_core::record::InviteUpdate) {
        let Some(slot) = self.members.get_mut(idx) else {
            return;
        };
        let update = meshkeep_core::InviteUpdate {
            version: u.invite_version,
            valid_until: u.valid_until,
            depots: u.depots.clone(),
        };
        let mut updated = slot.invite.clone();
        if !updated.apply_update(&update) {
            return;
        }
        let terms = invite_terms(&updated);
        if slot
            .member
            .invite_changed(self.last_now, terms, &mut self.rng)
            .is_err()
        {
            return;
        }
        slot.invite = updated;
        let invite = slot.invite.clone();
        let hash = slot.hash;
        self.queue_invite_outputs(hash, &invite);
    }

    #[inline(never)]
    fn build_member(&mut self, invite: &Invite, terms: MemberTerms) -> Box<Member> {
        let cfg = MemberConfig::new(MemberKeys::derive(&invite.secret), self.own_prefix, terms);
        let mut m = new_member(cfg);
        let mut rejected = 0u32;
        for (k, v) in &self.member_records {
            // A damaged record is skipped by the member; a newer one makes
            // start refuse, which is how it is reported.
            if m.restore(k, v).is_err() {
                rejected = rejected.saturating_add(1);
            }
        }
        self.counters.restore_rejected = self.counters.restore_rejected.saturating_add(rejected);
        m
    }

    /// A member channel on the radio memory profile, with the records for
    /// its channel hash and the key cleared of that hash.
    #[inline(never)]
    fn build_member_for(&mut self, hash: u8, invite: &Invite, terms: MemberTerms) -> Box<Member> {
        let mut cfg = MemberConfig::new(MemberKeys::derive(&invite.secret), self.own_prefix, terms);
        cfg.limits = MEMBER_LIMITS;
        let mut m = new_member(cfg);
        let mut rejected = 0u32;
        for (k, v) in &self.member_records {
            if k.id[15] != hash {
                continue;
            }
            let mut clean = *k;
            clean.id[15] = 0;
            if m.restore(&clean, v).is_err() {
                rejected = rejected.saturating_add(1);
            }
        }
        self.counters.restore_rejected = self.counters.restore_rejected.saturating_add(rejected);
        m
    }

    /// Opens the depot log: on the platform's block device when it gave one
    /// (recovery runs here, so a reboot finds its packets and epochs), else
    /// in RAM, which must fit a quarter of the heap budget. Called once, from
    /// `mk_init`, so a log that cannot work is an error there.
    pub fn open_log(
        &mut self,
        dev: Option<CStorage>,
        copies: Option<CCeilings>,
    ) -> Result<(), i32> {
        // The RAM index at its worst, for the channels this depot provisions.
        // Half the budget at most; the rest is the machines'. A list that
        // grows holds its old and new allocation at once when the platform
        // has no `realloc`: the largest list, at most one fragment ring, is
        // that transient on top of the bound.
        if let (Some(d), Some(cap)) = (&dev, self.log_cap)
            && cap != 0
            && meshkeep_core::depot::blockstore::index_bound(d.geo, self.max_channels)
                > (cap as u64) * 2
        {
            return Err(MK_ERR_ARG);
        }
        let Some(dev) = dev else {
            // Checked now, built again at the first channel.
            self.log()?;
            self.log = None;
            return Ok(());
        };
        let (mut store, _) = BlockStore::open(
            dev,
            PlatformRng,
            copies.map(|c| Box::new(c) as Box<dyn CeilingCopies>),
        )
        .map_err(store_code)?;
        store
            .set_max_channels(self.max_channels)
            .map_err(|_| MK_ERR_ARG)?;
        self.log = Some(Rc::new(RefCell::new(Log::Block(Box::new(store)))));
        Ok(())
    }

    fn log(&mut self) -> Result<Rc<RefCell<Log>>, i32> {
        if let Some(l) = &self.log {
            return Ok(l.clone());
        }
        let (mut count, bytes) = self.geometry.ok_or(MK_ERR_STATE)?;
        if let Some(cap) = self.log_cap
            && bytes != 0
        {
            // A RAM log (no storage callbacks) stays inside the heap budget.
            // Below the smallest log this is an error, not a depot that
            // reports full.
            count = count.min((cap / bytes as usize) as u32);
        }
        let l = Rc::new(RefCell::new(Log::Mem(
            MemStore::new(count, bytes).map_err(store_code)?,
        )));
        self.log = Some(l.clone());
        Ok(l)
    }

    /// Depot provisioning rules, keyed by depot ID (wire format section 8,
    /// "Depot ID").
    #[inline(never)]
    fn add_depot(&mut self, now: Now, bytes: &[u8]) -> Result<(), i32> {
        // Built in its own frame, gone before the first tick, which goes
        // deep into the log.
        let Some(id) = self.provision(bytes)? else {
            return Ok(());
        };
        if self.started.is_some() {
            let i = self.chans.len() - 1;
            let outs = self.chans[i].depot.on_tick(now.mono, &mut self.rng);
            self.absorb(id, outs);
        }
        Ok(())
    }

    /// The channel from a provisioning record, added last in `chans`: its
    /// depot ID, or `None` when it was held and only its area paths changed.
    #[inline(never)]
    fn provision(&mut self, bytes: &[u8]) -> Result<Option<DepotId>, i32> {
        let prov = Provisioning::from_bytes(bytes).map_err(|e| code(&e))?;
        let id = prov.keys.depot_id;
        if let Some(c) = self.chans.iter_mut().find(|c| c.id == id) {
            // Held D: the same channel replaces its area paths, anything
            // else is refused.
            if !prov.same_keys(c.depot.keys()) {
                return Err(MK_ERR_INPUT);
            }
            c.depot.set_area_paths(prov.area_paths);
            return Ok(None);
        }
        // One channel is never held twice, under another D.
        if self
            .chans
            .iter()
            .any(|c| c.hash == prov.keys.channel_hash && c.depot.keys().depot == prov.keys.depot)
        {
            return Err(MK_ERR_INPUT);
        }
        if self.chans.len() >= self.max_channels {
            return Err(MK_ERR_FULL);
        }
        let hash = prov.keys.channel_hash;
        let store = Shared(self.log()?);
        let depot = match self.depot_records.iter().position(|(d, _)| *d == id) {
            Some(i) => {
                let (_, p) = self.depot_records.swap_remove(i);
                Depot::new(prov.keys, prov.area_paths, store, Some(p))
            }
            None => {
                let slot = (0..MAX_CHANNELS as u8)
                    .find(|s| {
                        !self.chans.iter().any(|c| c.depot.slot() == *s)
                            && !self.depot_records.iter().any(|(_, p)| p.slot == *s)
                    })
                    .ok_or(MK_ERR_FULL)?;
                Depot::with_slot(prov.keys, prov.area_paths, store, slot)
            }
        };
        self.chans.push(Chan { id, hash, depot });
        Ok(Some(id))
    }

    /// Deletes the depot channel `id`: its record and keys, and its packets
    /// stop being served. Also `Ok` when it is not held.
    #[inline(never)]
    fn remove_depot(&mut self, id: DepotId) -> Result<(), i32> {
        let stale = self.depot_records.len();
        self.depot_records.retain(|(d, _)| *d != id);
        let had_record = self.depot_records.len() != stale;
        let Some(i) = self.chans.iter().position(|c| c.id == id) else {
            if had_record {
                self.push_record_delete(id);
            }
            return Ok(());
        };
        // Remove from the log first: on failure the channel stays, so the
        // node and the log agree.
        let slot = self.chans[i].depot.slot();
        let mut st = self.chans[i].depot.store().clone();
        if st.epoch(slot).is_some() {
            st.remove_channel(slot).map_err(store_code)?;
        }
        self.chans.remove(i);
        self.out.retain(|h| h.src != Src::Depot(id));
        self.tx.retain(|(_, _, from)| *from != id);
        if self.held_tx.as_ref().is_some_and(|t| t.from == Some(id)) {
            self.held_tx = None;
        }
        if matches!(self.held_out, Some(Held { src: Src::Depot(h), .. }) if h == id) {
            self.held_out = None;
            self.clear_journal_retry();
        }
        // A persist of this depot's record the host has not answered stays
        // in flight: the delete is offered only after its answer, so the
        // host cannot land them out of order. Its answer finds no depot.
        self.push_record_delete(id);
        Ok(())
    }

    fn push_record_delete(&mut self, id: DepotId) {
        self.out.push_back(Held {
            out: Output {
                kind: MK_OUT_PERSIST,
                key: depot_key(id),
                value: Vec::new(),
            },
            src: Src::Node,
        });
    }

    pub fn command(&mut self, now: Now, cmd: &[u8]) -> Result<(), i32> {
        self.last_now = now;
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        let c = Command::decode(cmd).map_err(|e| self.fail(code(&e)))?;
        if !self.member_role() {
            let m = self.member.as_mut().ok_or(MK_ERR_STATE);
            let m = match m {
                Ok(m) => m,
                Err(c) => return Err(self.fail(c)),
            };
            let r = match c {
                Command::Send { text, .. } => m.send(now, text, &mut self.rng).map(|_| ()),
                Command::Discard { id, .. } => m.discard(now, id, &mut self.rng),
                Command::TryAgain { id, .. } => m.retry(now, id, &mut self.rng),
                Command::FetchHistory { depot, .. } => m.fetch_older(now, depot, &mut self.rng),
                Command::Transmitted { handle } => {
                    m.transmitted(now, handle, &mut self.rng);
                    Ok(())
                }
                // ReportState is format 2 with the member role only.
                Command::ReportState { .. } => Ok(()),
            };
            return r.map_err(|e| self.fail(code(&e)));
        }
        if let Command::Transmitted { handle } = c {
            let slot = (handle >> 30) as usize;
            let Some(s) = self.members.get_mut(slot) else {
                return Err(self.fail(MK_ERR_INPUT));
            };
            s.member
                .transmitted(now, handle & 0x3fff_ffff, &mut self.rng);
            return Ok(());
        }
        if let Command::ReportState { all, channel } = c {
            return self.report_state(all, channel).map_err(|e| self.fail(e));
        }

        let ch = match c {
            Command::Send { channel, .. }
            | Command::Discard { channel, .. }
            | Command::TryAgain { channel, .. }
            | Command::FetchHistory { channel, .. } => channel,
            Command::ReportState { .. } | Command::Transmitted { .. } => unreachable!(),
        };
        let idx = match ch {
            Some(ch) => match self.members.iter().position(|s| s.hash == ch) {
                Some(i) => i,
                None => return Err(self.fail(MK_ERR_INPUT)),
            },
            None => {
                if self.members.len() == 1 {
                    0
                } else {
                    return Err(self.fail(MK_ERR_INPUT));
                }
            }
        };
        let hash = self.members[idx].hash;
        let r = match c {
            Command::Send {
                text, reference, ..
            } => {
                if reference != [0; 12]
                    && let Some(entry) = self
                        .aux_for(hash)
                        .and_then(|a| a.find_ref(&reference))
                        .cloned()
                {
                    let held = {
                        let m = &self.members[idx].member;
                        m.outbox_messages()
                            .find(|m| m.id == entry.id)
                            .map(|m| (m.sender_ts, m.state, alloc::string::String::from(m.text)))
                    };
                    if let Some((sender_ts, state_now, text)) = held {
                        self.aux_for_mut(hash).set_ref_state(&entry.id, state_now);
                        self.push_event(ApiEvent::Queued {
                            channel: Some(hash),
                            id: entry.id,
                            reference: entry.reference,
                            sender_ts,
                            text,
                        });
                    } else {
                        // The class 9 record has no state field and after a
                        // reboot the core cannot say how this message left
                        // the outbox. Spec issue #336 asks for an explicit
                        // unknown state; until then Discarded is the least
                        // wrong existing answer: no copy is held, and
                        // Retired would invent a specific stored history.
                        let state = entry.state.unwrap_or(OutboxState::Discarded);
                        self.push_event(ApiEvent::State {
                            channel: Some(hash),
                            id: entry.id,
                            state,
                        });
                    }
                    return Ok(());
                }
                match self.members[idx].member.send(now, text, &mut self.rng) {
                    Ok(Some(id)) => {
                        if reference != [0; 12] {
                            let aux = self.aux_for_mut(hash);
                            aux.add_ref(reference, id);
                            aux.dirty = true;
                        }
                        Ok(())
                    }
                    Ok(None) => {
                        self.aux_for_mut(hash).refused.push(reference);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            Command::Discard { id, .. } => {
                let r = self.members[idx].member.discard(now, id, &mut self.rng);
                let state = self.members[idx]
                    .member
                    .outbox_state(&id)
                    .unwrap_or(OutboxState::Discarded);
                if let Some(aux) = self.aux.iter_mut().find(|a| a.hash == hash) {
                    for e in &mut aux.refs {
                        if e.id == id {
                            e.state = Some(state);
                        }
                    }
                }
                r
            }
            Command::TryAgain { id, .. } => self.members[idx].member.retry(now, id, &mut self.rng),
            Command::FetchHistory { depot, .. } => {
                self.members[idx]
                    .member
                    .fetch_older(now, depot, &mut self.rng)
            }
            Command::ReportState { .. } | Command::Transmitted { .. } => unreachable!(),
        };
        r.map_err(|e| self.fail(code(&e)))
    }

    /// A member `COMMAND` from the proto server, behind a non-inlined
    /// boundary so the depot-only stack graph leaves it out.
    #[inline(never)]
    pub fn member_command(&mut self, now: Now, cmd: &[u8]) -> Result<(), i32> {
        Node::command(self, now, cmd)
    }

    /// `ReportState` for one channel or every channel, in the order the
    /// protocol fixes: `Channel`, each outbox message `Queued` then `State`,
    /// `CheckedAt`, `EarlierOnDepot` and `DepotNotStoring` where showing,
    /// `References`, then once `StorageFault` if set and `ReportDone`.
    fn report_state(&mut self, all: bool, channel: Option<u8>) -> Result<(), i32> {
        if !self.member_role() {
            return Ok(());
        }
        let indices: Vec<usize> = if all {
            if self.members.is_empty() {
                return Err(MK_ERR_STATE);
            }
            (0..self.members.len()).collect()
        } else {
            let idx = match channel {
                Some(ch) => self
                    .members
                    .iter()
                    .position(|s| s.hash == ch)
                    .ok_or(MK_ERR_INPUT)?,
                None => {
                    if self.members.len() == 1 {
                        0
                    } else {
                        return Err(MK_ERR_INPUT);
                    }
                }
            };
            alloc::vec![idx]
        };
        let fault = self.node_fault || self.members.iter().any(|s| s.member.status().storage_fault);
        let done_channel = indices.first().map_or(0, |&i| self.members[i].hash);
        for idx in indices {
            let hash = self.members[idx].hash;
            let mut payloads: Vec<Vec<u8>> = Vec::new();
            {
                let member = &self.members[idx].member;
                let invite = &self.members[idx].invite;
                let refs = self
                    .aux_for(hash)
                    .map(|a| a.refs.clone())
                    .unwrap_or_default();
                payloads.push(
                    ApiEvent::Channel {
                        channel: Some(hash),
                        invite_version: invite.version,
                        valid_from: invite.valid_from,
                        valid_until: invite.valid_until,
                        depots: invite.depots.to_vec(),
                        name: String::from(invite.event_name.as_str()),
                    }
                    .encode(),
                );
                for m in member.outbox_messages() {
                    let reference = refs
                        .iter()
                        .find(|e| e.id == m.id)
                        .map_or([0; 12], |e| e.reference);
                    payloads.push(
                        ApiEvent::Queued {
                            channel: Some(hash),
                            id: m.id,
                            reference,
                            sender_ts: m.sender_ts,
                            text: String::from(m.text),
                        }
                        .encode(),
                    );
                    payloads.push(
                        ApiEvent::State {
                            channel: Some(hash),
                            id: m.id,
                            state: m.state,
                        }
                        .encode(),
                    );
                }
                let depots = member.depots();
                // The core keeps CheckedAt and "not storing" in RAM only:
                // after a reboot neither is set until the next check, so
                // both are reported only when the core has them. CheckedAt
                // is learned from events; earlier and not-storing are
                // queried from the member.
                if let Some(aux) = self.aux_for(hash) {
                    for d in &depots {
                        if let Some((_, unix)) = aux.checked.iter().find(|(dd, _)| dd == d) {
                            payloads.push(
                                ApiEvent::CheckedAt {
                                    channel: Some(hash),
                                    depot: *d,
                                    unix: *unix,
                                }
                                .encode(),
                            );
                        }
                    }
                }
                for d in &depots {
                    if member.earlier_on_depot(*d) {
                        payloads.push(
                            ApiEvent::EarlierOnDepot {
                                channel: Some(hash),
                                depot: *d,
                                earlier: true,
                            }
                            .encode(),
                        );
                    }
                    if member.depot_not_storing(*d) {
                        payloads.push(
                            ApiEvent::DepotNotStoring {
                                channel: Some(hash),
                                depot: *d,
                            }
                            .encode(),
                        );
                    }
                }
                payloads.push(
                    ApiEvent::References {
                        channel: Some(hash),
                        references: refs.iter().map(|e| (e.reference, e.id)).collect(),
                    }
                    .encode(),
                );
            }
            for value in payloads {
                self.out.push_back(Held {
                    out: Output {
                        kind: MK_OUT_EVENT,
                        key: [0; 17],
                        value,
                    },
                    src: Src::None,
                });
            }
        }
        if fault {
            self.push_event(ApiEvent::StorageFault);
        }
        self.push_event(ApiEvent::ReportDone {
            all,
            channel: Some(if all { 0 } else { done_channel }),
        });
        Ok(())
    }

    /// Queues the class 9 record with the latest reference list, replacing a
    /// queued copy of the same record if there is one.
    fn queue_refs_persist(&mut self, hash: u8) {
        let Some(aux) = self.aux_for(hash) else {
            return;
        };
        let value = refs::encode(&aux.refs);
        let key = refs::record_key(hash);
        if let Some(i) = self.aux.iter().position(|a| a.hash == hash) {
            self.aux[i].dirty = false;
        }
        self.note_record_key(key, true);
        if let Some(h) = self
            .out
            .iter_mut()
            .find(|h| h.out.kind == MK_OUT_PERSIST && h.out.key == key)
        {
            h.out.value = value;
        } else if let Some(p) = self
            .node_failed
            .iter_mut()
            .find(|p| p.out.kind == MK_OUT_PERSIST && p.out.key == key)
        {
            p.out.value = value;
        } else {
            self.out.push_back(Held {
                out: Output {
                    kind: MK_OUT_PERSIST,
                    key,
                    value,
                },
                src: Src::Node,
            });
        }
    }

    /// The reference a `Queued` event carries and the reference a `Refused`
    /// event carries, and updates the per-channel report state from events.
    fn note_member_event(&mut self, idx: usize, e: &meshkeep_core::MemberEvent) -> [u8; 12] {
        let hash = self.members[idx].hash;
        match e {
            meshkeep_core::MemberEvent::Queued { message, .. } => {
                let aux = self.aux_for_mut(hash);
                aux.set_ref_state(message, OutboxState::Queued);
                aux.ref_for_id(message)
            }
            meshkeep_core::MemberEvent::State { message, state } => {
                self.aux_for_mut(hash).set_ref_state(message, *state);
                [0; 12]
            }
            meshkeep_core::MemberEvent::Refused { .. } => {
                let r = &mut self.aux_for_mut(hash).refused;
                if r.is_empty() { [0; 12] } else { r.remove(0) }
            }
            meshkeep_core::MemberEvent::CheckedAt { depot, unix } => {
                self.aux_for_mut(hash).set_checked(*depot, *unix);
                [0; 12]
            }
            _ => [0; 12],
        }
    }

    /// Every raw packet the radio decoded. True if a role took it.
    pub fn on_rx(&mut self, now: Now, raw: &[u8], snr_x4: i8, rssi: i16) -> Result<bool, i32> {
        self.last_now = now;
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        let Ok(pkt) = RawPacket::decode(raw) else {
            self.counters.rx_ignored += 1;
            return Ok(false);
        };
        let mut taken = false;
        let hash_in = (pkt.payload_type == PT_GRP_DATA)
            .then(|| pkt.payload.first().copied())
            .flatten();
        let meta = meshkeep_core::RxMeta {
            snr_x4,
            rssi: rssi.clamp(i16::from(i8::MIN), i16::from(i8::MAX)) as i8,
        };
        if self.member_role() {
            for i in 0..self.members.len() {
                let hash = self.members[i].hash;
                let before = self.members[i].member.status();
                let decoded =
                    self.members[i]
                        .member
                        .on_rx_with(now, raw, Some(meta), &mut self.rng);
                let after = self.members[i].member.status();
                let acted = (after.outputs_waiting, after.tx_waiting, after.unsaved)
                    != (before.outputs_waiting, before.tx_waiting, before.unsaved);
                taken |= decoded && (acted || hash_in.is_some() && hash_in == Some(hash));
            }
        } else if let Some(m) = &mut self.member {
            let before = m.status();
            let decoded = m.on_rx_with(now, raw, Some(meta), &mut self.rng);
            let after = m.status();
            let acted = (after.outputs_waiting, after.tx_waiting, after.unsaved)
                != (before.outputs_waiting, before.tx_waiting, before.unsaved);
            taken |= decoded && (acted || hash_in.is_some() && hash_in == self.member_hash);
        }
        for i in 0..self.chans.len() {
            let h = self.chans[i].id;
            let hash = self.chans[i].hash;
            let outs = self.chans[i].depot.on_raw(now.mono, &pkt, &mut self.rng);
            taken |= !outs.is_empty() || hash_in == Some(hash);
            self.absorb(h, outs);
        }
        if taken {
            self.counters.rx_taken += 1;
        } else {
            self.counters.rx_ignored += 1;
        }
        Ok(taken)
    }

    /// Re-checks member state that waits on a time condition after
    /// `SET_CLOCK` (spec #346), so waiting messages see the new clock now
    /// rather than at their next timer. Behind a non-inlined boundary so
    /// the depot-only stack graph leaves it out.
    #[inline(never)]
    pub fn member_clock_changed(&mut self, now: Now) {
        self.last_now = now;
        if self.started.is_none() {
            return;
        }
        if self.member_role() {
            for i in 0..self.members.len() {
                self.members[i].member.tick(now, &mut self.rng);
            }
        } else if let Some(m) = &mut self.member {
            m.tick(now, &mut self.rng);
        }
    }

    pub fn tick(&mut self, now: Now) -> Result<(), i32> {
        self.last_now = now;
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        if self.member_role() {
            for i in 0..self.members.len() {
                self.members[i].member.tick(now, &mut self.rng);
            }
        } else if let Some(m) = &mut self.member {
            m.tick(now, &mut self.rng);
        }
        for i in 0..self.chans.len() {
            let h = self.chans[i].id;
            let outs = self.chans[i].depot.on_tick(now.mono, &mut self.rng);
            self.absorb(h, outs);
        }
        Ok(())
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let mut d: Option<u64> = None;
        let mut take = |t: u64| d = Some(d.map_or(t, |x| x.min(t)));
        if self.member_role() {
            for s in &self.members {
                if let Some(t) = s.member.next_deadline() {
                    take(t);
                }
            }
        } else if let Some(t) = self.member.as_deref().and_then(Member::next_deadline) {
            take(t);
        }
        for c in &self.chans {
            if let Some(t) = c.depot.next_deadline() {
                take(t);
            }
        }
        if let Some(r) = self.node_failed.first() {
            take(r.due);
        }
        if let Some(due) = self.journal_due
            && self.journal_blocked()
        {
            take(due);
        }
        d
    }

    fn absorb(&mut self, id: DepotId, outs: Vec<DepotOutput>) {
        for o in outs {
            match o {
                DepotOutput::Transmit { priority, raw } => {
                    // Stable by priority: lower sends first.
                    let at = self
                        .tx
                        .iter()
                        .position(|(p, _, _)| *p > priority)
                        .unwrap_or(self.tx.len());
                    self.tx.insert(at, (priority, raw, id));
                }
                DepotOutput::Omitted { .. } => {}
                DepotOutput::Persist => {
                    let Some(c) = self.chans.iter().find(|c| c.id == id) else {
                        continue;
                    };
                    let Some(p) = c.depot.persist() else { continue };
                    self.out.push_back(Held {
                        out: Output {
                            kind: MK_OUT_PERSIST,
                            key: depot_key(id),
                            value: p.to_bytes().to_vec(),
                        },
                        src: Src::Depot(id),
                    });
                }
                DepotOutput::StateChanged(s) => {
                    let hash = self.chans.iter().find(|c| c.id == id).map_or(0, |c| c.hash);
                    let value = if self.member_role() {
                        ApiEvent::DepotState {
                            channel: Some(hash),
                            state: s,
                        }
                        .encode()
                    } else {
                        codec::depot_state_event(hash, s)
                    };
                    self.out.push_back(Held {
                        out: Output {
                            kind: MK_OUT_EVENT,
                            key: [0; 17],
                            value,
                        },
                        src: Src::None,
                    });
                }
            }
        }
    }

    fn node_key_pending(&self, key: &[u8; 17]) -> bool {
        self.node_failed.iter().any(|r| r.out.key == *key)
    }

    fn channel_pending(&self, hash: u8) -> bool {
        self.node_failed.iter().any(|r| {
            let k = r.out.key;
            matches!(k[0], 1..=3 | 8 | 9) && k[16] == hash
        }) || self.aux_for(hash).is_some_and(|a| a.dirty)
    }

    fn depot_pending(&self, id: DepotId) -> bool {
        self.node_failed
            .iter()
            .any(|r| r.out.key[0] == CLASS_DEPOT && r.out.key[1..5] == id.0)
    }

    /// The next output from the node queue that is not held back for an
    /// earlier failed write of the same key.
    fn next_out_ready(&mut self) -> Option<Held> {
        if self.node_failed.is_empty() {
            return self.out.pop_front();
        }
        let mut i = 0;
        while i < self.out.len() {
            let blocked = match &self.out[i] {
                Held {
                    out:
                        Output {
                            kind: MK_OUT_PERSIST,
                            key,
                            value,
                        },
                    ..
                } => {
                    self.node_key_pending(key)
                        || (key[0] == MK_CLASS_INVITE
                            && value.is_empty()
                            && self.channel_pending(key[16]))
                }
                _ => false,
            };
            if blocked {
                i += 1;
            } else {
                return self.out.remove(i);
            }
        }
        None
    }

    fn output_waiting(&self) -> bool {
        if self.held_out.is_some() || !self.out.is_empty() || !self.node_fault_events.is_empty() {
            return true;
        }
        if self.member_role() {
            self.members
                .iter()
                .any(|s| s.member.status().outputs_waiting > 0)
        } else {
            self.member
                .as_ref()
                .is_some_and(|m| m.status().outputs_waiting > 0)
        }
    }

    fn next_member_output(&mut self) -> Option<(Option<u8>, MemberOutput)> {
        if self.member_role() {
            for i in 0..self.members.len() {
                if let Some(o) = self.members[i].member.poll_output() {
                    return Some((Some(i as u8), o));
                }
            }
            None
        } else {
            self.member
                .as_deref_mut()
                .and_then(Member::poll_output)
                .map(|o| (None, o))
        }
    }

    /// The next output. After a persist nothing more comes until
    /// `persist_done`. `MK_ERR_BUFFER` leaves the item queued.
    pub fn poll_output(&mut self, cap: usize) -> Result<Option<Output>, i32> {
        if self.inflight.is_some() {
            return Ok(None);
        }
        if self.held_out.is_none() {
            if let Some(value) = self.node_fault_events.pop_front() {
                self.held_out = Some(Held {
                    out: Output {
                        kind: MK_OUT_EVENT,
                        key: [0; 17],
                        value,
                    },
                    src: Src::None,
                });
            } else if self
                .node_failed
                .first()
                .is_some_and(|r| self.last_now.mono >= r.due)
            {
                let r = self.node_failed.remove(0);
                self.node_inflight_fails = r.fails;
                self.node_inflight_retry = true;
                self.held_out = Some(Held {
                    out: r.out,
                    src: Src::Node,
                });
            } else if let Some(h) = self.next_out_ready() {
                if h.src == Src::Node {
                    self.node_inflight_fails = 0;
                    self.node_inflight_retry = false;
                }
                self.held_out = Some(h);
            } else {
                let mut held = None;
                while let Some((slot, o)) = self.next_member_output() {
                    held = match o {
                        MemberOutput::Persist { key, value } => {
                            let mut kb = key_bytes(key.class, &key.id);
                            let src = match slot {
                                Some(i) => {
                                    let idx = usize::from(i);
                                    let hash = self.members[idx].hash;
                                    kb[16] = hash;
                                    self.note_record_key(kb, !value.is_empty());
                                    if key.class == meshkeep_core::member::CLASS_MESSAGE {
                                        let hit = self.aux_for(hash).and_then(|a| {
                                            a.pending_ref_ids
                                                .iter()
                                                .find(|id| RecordKey::message(id) == key)
                                                .copied()
                                        });
                                        if let Some(id) = hit {
                                            if value.is_empty() {
                                                // The message left the outbox
                                                // before its record was
                                                // written: stop waiting and
                                                // write the list with its
                                                // outcome (see #336).
                                                let ready =
                                                    self.aux_for_mut(hash).ref_message_durable(&id);
                                                if ready
                                                    && self.aux_for(hash).is_some_and(|a| a.dirty)
                                                {
                                                    self.queue_refs_persist(hash);
                                                }
                                            } else {
                                                self.refs_after_message = Some((hash, id));
                                            }
                                        }
                                    }
                                    Src::Slot(i)
                                }
                                None => Src::Member,
                            };
                            Some(Held {
                                out: Output {
                                    kind: MK_OUT_PERSIST,
                                    key: kb,
                                    value,
                                },
                                src,
                            })
                        }
                        MemberOutput::Event(e) => {
                            if let (Some(i), meshkeep_core::MemberEvent::InviteUpdate(u)) =
                                (slot, &e)
                            {
                                self.accept_invite_update(usize::from(i), u);
                            }
                            let reference = match slot {
                                Some(i) => self.note_member_event(usize::from(i), &e),
                                None => [0; 12],
                            };
                            let value = match slot {
                                Some(i) => encode_member_event(
                                    &e,
                                    Some(self.members[usize::from(i)].hash),
                                    FORMAT_2,
                                    reference,
                                ),
                                None => codec::member_event(&e),
                            };
                            value.map(|value| Held {
                                out: Output {
                                    kind: MK_OUT_EVENT,
                                    key: [0; 17],
                                    value,
                                },
                                src: Src::None,
                            })
                        }
                    };
                    if held.is_some() {
                        break;
                    }
                }
                self.held_out = held;
            }
        }
        let Some(h) = self.held_out.as_ref() else {
            return Ok(None);
        };
        if h.out.value.len() > cap {
            self.needed = h.out.value.len();
            return Err(self.fail(MK_ERR_BUFFER));
        }
        let needs_journal = h.out.kind == MK_OUT_EVENT && self.journal.is_some();
        if needs_journal
            && let Some(due) = self.journal_due
            && self.last_now.mono < due
        {
            return Ok(None);
        }
        let h = self.held_out.take().ok_or(MK_ERR_STATE)?;
        if needs_journal {
            let journal = self.journal.clone().ok_or(MK_ERR_STATE)?;
            if journal.append(&h.out.value).is_err() {
                let tries = self.journal_fails.saturating_add(1);
                self.journal_fails = tries;
                let wait = match tries {
                    1 => 1_000,
                    2 => 10_000,
                    3 => 60_000,
                    _ => 600_000,
                };
                self.journal_due = Some(self.last_now.mono.saturating_add(wait));
                if tries >= 4 && !self.journal_fault {
                    self.journal_fault = true;
                    crate::rt::log(1, format_args!("event journal: journal fault"));
                }
                self.held_out = Some(h);
                return Ok(None);
            }
            self.journal_due = None;
            self.journal_fails = 0;
            if self.journal_fault {
                self.journal_fault = false;
            }
        }
        if h.out.kind == MK_OUT_PERSIST {
            self.inflight = Some(h.src);
            if h.src == Src::Node {
                self.node_inflight = Some(Output {
                    kind: h.out.kind,
                    key: h.out.key,
                    value: h.out.value.clone(),
                });
            }
        }
        Ok(Some(h.out))
    }

    pub fn persist_done(&mut self, now: Now, ok: bool) -> Result<(), i32> {
        self.last_now = now;
        let Some(src) = self.inflight.take() else {
            return Ok(());
        };
        match src {
            Src::Member => {
                if let Some(m) = &mut self.member {
                    m.persist_done(now, ok);
                }
            }
            Src::Slot(i) => {
                let hash = self.members.get(usize::from(i)).map(|s| s.hash);
                if let Some(s) = self.members.get_mut(usize::from(i)) {
                    s.member.persist_done(now, ok);
                }
                if let Some((h, id)) = self.refs_after_message.take()
                    && hash == Some(h)
                    && ok
                {
                    let ready = self.aux_for_mut(h).ref_message_durable(&id);
                    if ready && self.aux_for(h).is_some_and(|a| a.dirty) {
                        self.queue_refs_persist(h);
                    }
                }
            }
            Src::Depot(h) => {
                if let Some(i) = self.chans.iter().position(|c| c.id == h) {
                    let outs = self.chans[i]
                        .depot
                        .persist_done(now.mono, ok, &mut self.rng);
                    self.absorb(h, outs);
                }
            }
            Src::Node => {
                let out = self.node_inflight.take();
                let tries = self.node_inflight_fails.saturating_add(1);
                let was_retry = self.node_inflight_retry;
                if ok {
                    if self.node_fault && !self.node_failed.iter().any(|r| r.fails >= 4) {
                        self.node_fault = false;
                        let value = encode_storage_event(self.member_role(), false);
                        self.node_fault_events.push_back(value);
                    }
                } else if let Some(out) = out {
                    let wait = match tries {
                        1 => 1_000,
                        2 => 10_000,
                        3 => 60_000,
                        _ => 600_000,
                    };
                    if tries >= 4 && !self.node_fault {
                        self.node_fault = true;
                        let value = encode_storage_event(self.member_role(), true);
                        self.node_fault_events.push_back(value);
                        crate::rt::log(1, format_args!("record write: storage fault"));
                    }
                    let pending = PendingWrite {
                        out,
                        fails: tries,
                        due: now.mono.saturating_add(wait),
                    };
                    if was_retry {
                        self.node_failed.insert(0, pending);
                    } else {
                        self.node_failed.push(pending);
                    }
                }
            }
            Src::None => {}
        }
        Ok(())
    }

    /// The next packet for the radio, in transmit order. Nothing while an
    /// output waits or a persist is unanswered.
    pub fn poll_transmit(&mut self, now: Now, cap: usize) -> Result<Option<Tx>, i32> {
        self.last_now = now;
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        if self.inflight.is_some() || self.output_waiting() {
            return Ok(None);
        }
        if self.held_tx.is_none() {
            let next_depot = self
                .tx
                .iter()
                .position(|(_, _, from)| !self.depot_pending(*from))
                .and_then(|i| self.tx.remove(i));
            if let Some((p, raw, from)) = next_depot {
                self.held_tx = Some(Tx {
                    raw,
                    class: p as u8,
                    handle: None,
                    from: Some(from),
                });
            } else if self.member_role() {
                let n = self.members.len();
                let mut held = None;
                for k in 0..n {
                    let i = (self.member_tx_next + k) % n;
                    if self.channel_pending(self.members[i].hash) {
                        continue;
                    }
                    if let Some(t) = self.members[i].member.poll_transmit(now) {
                        // Top 2 bits name the member slot, low 30 bits its handle.
                        let handle = t.handle.map(|h| ((i as u32) << 30) | (h & 0x3fff_ffff));
                        self.member_tx_next = (i + 1) % n;
                        held = Some(Tx {
                            raw: t.raw,
                            class: TX_MEMBER,
                            handle,
                            from: None,
                        });
                        break;
                    }
                }
                self.held_tx = held;
            } else if !self.member_hash.is_some_and(|h| self.channel_pending(h)) {
                self.held_tx = self
                    .member
                    .as_mut()
                    .and_then(|m| m.poll_transmit(now))
                    .map(|t| Tx {
                        raw: t.raw,
                        class: TX_MEMBER,
                        handle: t.handle,
                        from: None,
                    });
            }
        }
        let Some(t) = self.held_tx.as_ref() else {
            return Ok(None);
        };
        if t.raw.len() > cap {
            self.needed = t.raw.len();
            return Err(self.fail(MK_ERR_BUFFER));
        }
        let t = self.held_tx.take();
        self.last_handle = t.as_ref().and_then(|t| t.handle);
        Ok(t)
    }

    /// The handle of the packet `poll_transmit` last returned, if the
    /// firmware should report it sent with the transmitted command.
    pub fn last_handle(&self) -> Option<u32> {
        self.last_handle
    }

    /// A persist is out and not yet answered.
    pub fn persist_in_flight(&self) -> bool {
        self.inflight.is_some()
    }

    /// True while any record write this node or a member queued is not yet
    /// durable: queued, in flight or waiting for a retry.
    ///
    /// Node-wide on purpose for now: a member op's reply waits for every
    /// unsaved node or member record, not only those its call queued. That
    /// is safe but conservative when another channel has a record stuck in
    /// retry; exact per-call generations are a later change.
    pub fn records_unsaved(&self) -> bool {
        if self.inflight.is_some()
            || !self.node_failed.is_empty()
            || self
                .held_out
                .as_ref()
                .is_some_and(|h| h.out.kind == MK_OUT_PERSIST)
            || self.out.iter().any(|h| h.out.kind == MK_OUT_PERSIST)
        {
            return true;
        }
        if self.member_role() {
            self.members.iter().any(|s| s.member.status().unsaved > 0)
        } else {
            self.member
                .as_deref()
                .is_some_and(|m| m.status().unsaved > 0)
        }
    }

    pub fn started(&self) -> bool {
        self.started.is_some()
    }

    /// True while node-level record writes are in a storage fault.
    pub fn node_fault(&self) -> bool {
        self.node_fault
    }

    /// The size the last `MK_ERR_BUFFER` needed.
    pub fn needed(&self) -> usize {
        self.needed
    }

    pub fn roles(&self) -> u8 {
        u8::from(self.member_role() || self.member.is_some())
            | (u8::from(!self.chans.is_empty()) << 1)
    }

    pub fn member_status(&self) -> Option<meshkeep_core::member::MemberStatus> {
        if !self.member_role() {
            return self.member.as_deref().map(Member::status);
        }
        if self.members.is_empty() {
            return None;
        }
        let mut s = meshkeep_core::member::MemberStatus::default();
        for slot in &self.members {
            let m = slot.member.status();
            s.started |= m.started;
            s.storage_fault |= m.storage_fault;
            s.outputs_waiting = s.outputs_waiting.saturating_add(m.outputs_waiting);
            s.tx_waiting = s.tx_waiting.saturating_add(m.tx_waiting);
            s.unsaved = s.unsaved.saturating_add(m.unsaved);
            s.outbox_messages = s.outbox_messages.saturating_add(m.outbox_messages);
            s.tx_dropped = s.tx_dropped.saturating_add(m.tx_dropped);
            s.events_dropped = s.events_dropped.saturating_add(m.events_dropped);
        }
        Some(s)
    }

    /// Depot channels in slot order.
    fn by_slot(&self) -> Vec<&Chan> {
        let mut v: Vec<&Chan> = self.chans.iter().collect();
        meshkeep_core::sort::insertion_by_key(&mut v, |c| c.depot.slot());
        v
    }

    /// The depot channel at `index` in slot order.
    pub fn depot_channel(&self, index: u8) -> Option<ChannelInfo> {
        let c = *self.by_slot().get(usize::from(index))?;
        let slot = c.depot.slot();
        let st = c.depot.store();
        Some(ChannelInfo {
            hash: c.hash,
            id: c.id.0,
            epoch: c.depot.epoch().map_or(0, |e| e.0),
            held: st.held(slot),
            oldest_s: st.oldest_arrival(slot).map_or(0, |t| (t / 1000) as u32),
            path_count: c.depot.area_paths().len() as u8,
            digest: paths_digest(c.depot.area_paths()),
        })
    }

    /// The last announcements of the channel at `index` in slot order,
    /// newest first.
    pub fn depot_announcements(&self, index: u8) -> Option<Vec<AnnouncementLog>> {
        let c = *self.by_slot().get(usize::from(index))?;
        Some(c.depot.announcements().copied().collect())
    }

    pub fn depot_count(&self) -> u8 {
        self.chans.len() as u8
    }

    pub fn depot_summary(&self) -> DepotSummary {
        let mut s = DepotSummary::default();
        for c in &self.chans {
            let slot = c.depot.slot();
            let st = c.depot.store();
            s.held += st.held(slot);
            if let Some(t) = st.oldest_arrival(slot) {
                let t = (t / 1000) as u32;
                s.oldest_s = if s.oldest_s == 0 {
                    t
                } else {
                    s.oldest_s.min(t)
                };
            }
            if s.epoch == 0 {
                s.epoch = c.depot.epoch().map_or(0, |e| e.0);
            }
            s.state = s.state.max(match c.depot.state() {
                DepotState::Running => 0,
                DepotState::Full => 1,
                DepotState::Stuck => 2,
            });
        }
        if let Some(l) = &self.log {
            let l = l.borrow();
            s.store_bytes = l.capacity_bytes();
            s.store_used = l.live_bytes();
        }
        s.running_s = self
            .chans
            .iter()
            .map(|c| c.depot.running_secs())
            .max()
            .unwrap_or(0);
        s.pending = self.tx.len() as u32 + u32::from(self.held_tx.is_some());
        s.outputs = self.out.len() as u32 + u32::from(self.held_out.is_some());
        s
    }
}

#[derive(Default)]
pub struct DepotSummary {
    pub held: u32,
    pub oldest_s: u32,
    pub epoch: u16,
    pub state: u8,
    pub pending: u32,
    pub outputs: u32,
    pub store_bytes: u32,
    pub store_used: u32,
    pub running_s: u32,
}

/// One depot channel as `mk_depot_channel` reports it.
pub struct ChannelInfo {
    pub hash: u8,
    pub id: [u8; 4],
    pub epoch: u16,
    pub held: u32,
    pub oldest_s: u32,
    pub path_count: u8,
    pub digest: [u8; 4],
}

/// StorageFault or StorageRecovered at the node's own event format.
fn encode_storage_event(member_role: bool, fault: bool) -> Vec<u8> {
    let ev = if fault {
        ApiEvent::StorageFault
    } else {
        ApiEvent::StorageRecovered
    };
    if member_role {
        ev.encode()
    } else {
        ev.encode_at(codec::FORMAT)
            .expect("storage fault events have a format 1 layout")
    }
}

/// The terms a member runs under from an invite.
fn invite_terms(invite: &Invite) -> MemberTerms {
    let region = if invite.region.is_empty() {
        None
    } else {
        meshkeep_core::region_key(&invite.region).ok()
    };
    MemberTerms {
        depots: invite.depots.to_vec(),
        valid_from: invite.valid_from,
        valid_until: invite.valid_until,
        region,
    }
}

/// The class 8 record key: zeros with the channel hash in id byte 15.
fn invite_record_key(hash: u8) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = MK_CLASS_INVITE;
    k[16] = hash;
    k
}

/// The class 8 record value: version 1 then the invite text.
fn invite_record_value(invite: &Invite) -> Vec<u8> {
    let text = invite.to_text();
    let mut v = Vec::with_capacity(1 + text.len());
    v.push(1);
    v.extend_from_slice(text.as_bytes());
    v
}

/// A depot channel's record key: the class and the depot ID, then zeros.
fn depot_key(id: DepotId) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = CLASS_DEPOT;
    k[1..5].copy_from_slice(&id.0);
    k
}

/// A member on the heap. A member is about 3 KB: built in its own frame,
/// that frame is gone before its records are restored, whose calls go
/// deep too.
#[inline(never)]
fn new_member(cfg: MemberConfig) -> Box<Member> {
    Box::new(Member::new(cfg))
}

fn key_bytes(class: u8, id: &[u8; 16]) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = class;
    k[1..].copy_from_slice(id);
    k
}

pub fn record_key(bytes: &[u8; 17]) -> RecordKey {
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[1..]);
    RecordKey {
        class: bytes[0],
        id,
    }
}

/// A member event at `format`, with the member channel in format 2.
fn encode_member_event(
    e: &meshkeep_core::MemberEvent,
    ch: Option<u8>,
    format: u8,
    reference: [u8; 12],
) -> Option<Vec<u8>> {
    if format != FORMAT_2 {
        return codec::member_event(e);
    }
    let mut ev = ApiEvent::from(e);
    match &mut ev {
        ApiEvent::Queued {
            channel,
            reference: r,
            ..
        }
        | ApiEvent::Refused {
            channel,
            reference: r,
            ..
        } => {
            *channel = ch;
            *r = reference;
        }
        ApiEvent::State { channel, .. }
        | ApiEvent::DepotNotStoring { channel, .. }
        | ApiEvent::DepotStoring { channel, .. }
        | ApiEvent::Heard { channel, .. }
        | ApiEvent::Message { channel, .. }
        | ApiEvent::Gap { channel, .. }
        | ApiEvent::InviteUpdate { channel, .. }
        | ApiEvent::CheckedAt { channel, .. }
        | ApiEvent::DepotState { channel, .. }
        | ApiEvent::EarlierOnDepot { channel, .. }
        | ApiEvent::Channel { channel, .. }
        | ApiEvent::ChannelRemoved { channel }
        | ApiEvent::References { channel, .. }
        | ApiEvent::ReportDone { channel, .. } => *channel = ch,
        ApiEvent::StorageFault | ApiEvent::StorageRecovered => {}
    }
    Some(ev.encode())
}

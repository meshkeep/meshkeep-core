//! The node: one member and the depots of one radio, behind the call
//! pattern of the core interface (`docs/core-interface.md`, "The facade").
//!
//! The core has a member facade and a depot per channel but no single
//! facade yet, so this composes them: it holds the one persist-in-flight
//! rule across both, orders outputs before transmits, buffers restored
//! records until their machine exists, and keeps the depot channels on one
//! shared log. It makes no protocol decisions.

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use meshkeep_core::depot::store::{MAX_CHANNELS, MemStore, Store, StoreError};
use meshkeep_core::depot::{Depot, DepotOutput, DepotPersist, DepotState, Priority, Provisioning};
use meshkeep_core::raw::PT_GRP_DATA;
use meshkeep_core::{
    ChannelSecret, Error, Invite, Member, MemberConfig, MemberKeys, MemberOutput, MemberTerms, Now,
    RawPacket, RecordKey,
};
use rand_core::RngCore;

use crate::codec::{self, Command};
use crate::store::Shared;
use crate::{
    CLASS_DEPOT, MK_CFG_DEPOT_CHANNEL, MK_CFG_INVITE, MK_CFG_REMOVE_CHANNEL, MK_ERR_ARG,
    MK_ERR_BUFFER, MK_ERR_FULL, MK_ERR_INPUT, MK_ERR_STATE, MK_ERR_STORAGE, MK_ERR_VERSION,
    MK_OUT_EVENT, MK_OUT_PERSIST, MK_TX_MEMBER as TX_MEMBER,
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
    pub from: Option<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Src {
    Member,
    Depot(u8),
    /// A record delete: nothing to answer.
    None,
}

struct Held {
    out: Output,
    src: Src,
}

struct Chan {
    hash: u8,
    depot: Depot<Shared>,
}

/// Counters for `mk_status`.
#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub rx_taken: u32,
    pub rx_ignored: u32,
    pub last_error: i32,
}

pub struct Node<R: RngCore> {
    rng: R,
    own_prefix: [u8; 4],
    /// Geometry of the depot log: block count, block bytes.
    geometry: Option<(u32, u32)>,
    /// Most bytes the RAM log may span; `None` for the whole geometry.
    log_cap: Option<usize>,
    needed: usize,
    started: Option<Now>,
    member: Option<Member>,
    member_secret: Option<ChannelSecret>,
    member_hash: Option<u8>,
    member_records: Vec<(RecordKey, Vec<u8>)>,
    depot_records: Vec<(u8, DepotPersist)>,
    log: Option<Rc<RefCell<MemStore>>>,
    chans: Vec<Chan>,
    out: VecDeque<Held>,
    tx: VecDeque<(Priority, heapless::Vec<u8, 256>, u8)>,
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
            needed: 0,
            started: None,
            member: None,
            member_secret: None,
            member_hash: None,
            member_records: Vec::new(),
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

    /// One stored record, before `start`.
    pub fn restore(&mut self, key: &RecordKey, value: &[u8]) -> Result<(), i32> {
        if self.started.is_some() {
            return Err(self.fail(MK_ERR_STATE));
        }
        match key.class {
            meshkeep_core::member::CLASS_STREAM
            | meshkeep_core::member::CLASS_MESSAGE
            | meshkeep_core::member::CLASS_SYNC => {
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
                Ok(())
            }
            CLASS_DEPOT => {
                let p = DepotPersist::from_bytes(value).map_err(|e| self.fail(code(&e)))?;
                let hash = key.id[0];
                self.depot_records.retain(|(h, _)| *h != hash);
                self.depot_records.push((hash, p));
                Ok(())
            }
            _ => Err(self.fail(MK_ERR_INPUT)),
        }
    }

    /// Arms the machines. Depots read the clock on their first call.
    pub fn start(&mut self, now: Now) -> Result<(), i32> {
        if self.started.is_some() {
            return Err(self.fail(MK_ERR_STATE));
        }
        if let Some(m) = &mut self.member {
            m.start(now, &mut self.rng).map_err(|e| {
                self.counters.last_error = code(&e);
                code(&e)
            })?;
        }
        self.started = Some(now);
        for i in 0..self.chans.len() {
            let h = self.chans[i].hash;
            let outs = self.chans[i].depot.on_tick(now.mono, &mut self.rng);
            self.absorb(h, outs);
        }
        Ok(())
    }

    pub fn configure(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        let r = match kind {
            MK_CFG_DEPOT_CHANNEL => self.add_depot(now, bytes),
            MK_CFG_INVITE => self.set_invite(now, bytes),
            MK_CFG_REMOVE_CHANNEL => match bytes {
                [h] => self.remove_depot(*h),
                _ => Err(MK_ERR_INPUT),
            },
            _ => Err(MK_ERR_INPUT),
        };
        r.map_err(|c| self.fail(c))
    }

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

    fn build_member(&mut self, invite: &Invite, terms: MemberTerms) -> Member {
        let cfg = MemberConfig::new(MemberKeys::derive(&invite.secret), self.own_prefix, terms);
        let mut m = Member::new(cfg);
        for (k, v) in &self.member_records {
            // A damaged record is skipped by the member; a newer one makes
            // start refuse, which is how it is reported.
            let _ = m.restore(k, v);
        }
        m
    }

    fn log(&mut self) -> Result<Rc<RefCell<MemStore>>, i32> {
        if let Some(l) = &self.log {
            return Ok(l.clone());
        }
        let (mut count, bytes) = self.geometry.ok_or(MK_ERR_STATE)?;
        if let Some(cap) = self.log_cap
            && bytes != 0
        {
            // The log is RAM until the flash store lands: keep it inside
            // the heap budget. A smaller log makes the depot report full.
            count = count.min((cap / bytes as usize) as u32);
        }
        let l = Rc::new(RefCell::new(
            MemStore::new(count, bytes).map_err(store_code)?,
        ));
        self.log = Some(l.clone());
        Ok(l)
    }

    fn add_depot(&mut self, now: Now, bytes: &[u8]) -> Result<(), i32> {
        let prov = Provisioning::from_bytes(bytes).map_err(|e| code(&e))?;
        let hash = prov.keys.channel_hash;
        if self.chans.iter().any(|c| c.hash == hash) {
            return Err(MK_ERR_STATE);
        }
        if self.chans.len() >= MAX_CHANNELS {
            return Err(MK_ERR_FULL);
        }
        let store = Shared(self.log()?);
        let depot = match self.depot_records.iter().position(|(h, _)| *h == hash) {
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
        self.chans.push(Chan { hash, depot });
        if self.started.is_some() {
            let i = self.chans.len() - 1;
            let outs = self.chans[i].depot.on_tick(now.mono, &mut self.rng);
            self.absorb(hash, outs);
        }
        Ok(())
    }

    fn remove_depot(&mut self, hash: u8) -> Result<(), i32> {
        let i = self
            .chans
            .iter()
            .position(|c| c.hash == hash)
            .ok_or(MK_ERR_INPUT)?;
        // Remove from the log first: on failure the channel stays, so the
        // node and the log agree.
        let slot = self.chans[i].depot.slot();
        let mut st = self.chans[i].depot.store().clone();
        if st.epoch(slot).is_some() {
            st.remove_channel(slot).map_err(store_code)?;
        }
        self.chans.remove(i);
        self.out.retain(|h| h.src != Src::Depot(hash));
        self.tx.retain(|(_, _, from)| *from != hash);
        if self.held_tx.as_ref().is_some_and(|t| t.from == Some(hash)) {
            self.held_tx = None;
        }
        if matches!(self.held_out, Some(Held { src: Src::Depot(h), .. }) if h == hash) {
            self.held_out = None;
        }
        if self.inflight == Some(Src::Depot(hash)) {
            self.inflight = None;
        }
        let mut id = [0u8; 16];
        id[0] = hash;
        self.out.push_back(Held {
            out: Output {
                kind: MK_OUT_PERSIST,
                key: key_bytes(CLASS_DEPOT, &id),
                value: Vec::new(),
            },
            src: Src::None,
        });
        Ok(())
    }

    pub fn command(&mut self, now: Now, cmd: &[u8]) -> Result<(), i32> {
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        let c = codec::decode_command(cmd).map_err(|c| self.fail(c))?;
        let m = self.member.as_mut().ok_or(MK_ERR_STATE);
        let m = match m {
            Ok(m) => m,
            Err(c) => return Err(self.fail(c)),
        };
        let r = match c {
            Command::Send(t) => m.send(now, t, &mut self.rng).map(|_| ()),
            Command::Discard(id) => m.discard(now, id, &mut self.rng),
            Command::Retry(id) => m.retry(now, id, &mut self.rng),
            Command::FetchOlder(d) => m.fetch_older(now, d, &mut self.rng),
            Command::Transmitted(h) => {
                m.transmitted(now, h, &mut self.rng);
                Ok(())
            }
        };
        r.map_err(|e| self.fail(code(&e)))
    }

    /// Every raw packet the radio decoded. True if a role took it.
    pub fn on_rx(&mut self, now: Now, raw: &[u8], snr_x4: i8, rssi: i16) -> Result<bool, i32> {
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
        if let Some(m) = &mut self.member {
            let before = m.status();
            let meta = meshkeep_core::RxMeta {
                snr_x4,
                rssi: rssi.clamp(i16::from(i8::MIN), i16::from(i8::MAX)) as i8,
            };
            let decoded = m.on_rx_with(now, raw, Some(meta), &mut self.rng);
            let after = m.status();
            let acted = (after.outputs_waiting, after.tx_waiting, after.unsaved)
                != (before.outputs_waiting, before.tx_waiting, before.unsaved);
            taken |= decoded && (acted || hash_in.is_some() && hash_in == self.member_hash);
        }
        for i in 0..self.chans.len() {
            let h = self.chans[i].hash;
            let outs = self.chans[i].depot.on_raw(now.mono, &pkt, &mut self.rng);
            taken |= !outs.is_empty() || hash_in == Some(h);
            self.absorb(h, outs);
        }
        if taken {
            self.counters.rx_taken += 1;
        } else {
            self.counters.rx_ignored += 1;
        }
        Ok(taken)
    }

    pub fn tick(&mut self, now: Now) -> Result<(), i32> {
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        if let Some(m) = &mut self.member {
            m.tick(now, &mut self.rng);
        }
        for i in 0..self.chans.len() {
            let h = self.chans[i].hash;
            let outs = self.chans[i].depot.on_tick(now.mono, &mut self.rng);
            self.absorb(h, outs);
        }
        Ok(())
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let mut d: Option<u64> = None;
        let mut take = |t: u64| d = Some(d.map_or(t, |x| x.min(t)));
        if let Some(t) = self.member.as_ref().and_then(Member::next_deadline) {
            take(t);
        }
        for c in &self.chans {
            if let Some(t) = c.depot.next_deadline() {
                take(t);
            }
        }
        d
    }

    fn absorb(&mut self, hash: u8, outs: Vec<DepotOutput>) {
        for o in outs {
            match o {
                DepotOutput::Transmit { priority, raw } => {
                    // Stable by priority: lower sends first.
                    let at = self
                        .tx
                        .iter()
                        .position(|(p, _, _)| *p > priority)
                        .unwrap_or(self.tx.len());
                    self.tx.insert(at, (priority, raw, hash));
                }
                DepotOutput::Omitted { .. } => {}
                DepotOutput::Persist => {
                    let Some(c) = self.chans.iter().find(|c| c.hash == hash) else {
                        continue;
                    };
                    let Some(p) = c.depot.persist() else { continue };
                    let mut id = [0u8; 16];
                    id[0] = hash;
                    self.out.push_back(Held {
                        out: Output {
                            kind: MK_OUT_PERSIST,
                            key: key_bytes(CLASS_DEPOT, &id),
                            value: p.to_bytes().to_vec(),
                        },
                        src: Src::Depot(hash),
                    });
                }
                DepotOutput::StateChanged(s) => {
                    self.out.push_back(Held {
                        out: Output {
                            kind: MK_OUT_EVENT,
                            key: [0; 17],
                            value: codec::depot_state_event(hash, s),
                        },
                        src: Src::None,
                    });
                }
            }
        }
    }

    fn output_waiting(&self) -> bool {
        self.held_out.is_some()
            || !self.out.is_empty()
            || self
                .member
                .as_ref()
                .is_some_and(|m| m.status().outputs_waiting > 0)
    }

    /// The next output. After a persist nothing more comes until
    /// `persist_done`. `MK_ERR_BUFFER` leaves the item queued.
    pub fn poll_output(&mut self, cap: usize) -> Result<Option<Output>, i32> {
        if self.inflight.is_some() {
            return Ok(None);
        }
        if self.held_out.is_none() {
            self.held_out = match self.out.pop_front() {
                Some(h) => Some(h),
                None => self
                    .member
                    .as_mut()
                    .and_then(Member::poll_output)
                    .map(|o| match o {
                        MemberOutput::Persist { key, value } => Held {
                            out: Output {
                                kind: MK_OUT_PERSIST,
                                key: key_bytes(key.class, &key.id),
                                value,
                            },
                            src: Src::Member,
                        },
                        MemberOutput::Event(e) => Held {
                            out: Output {
                                kind: MK_OUT_EVENT,
                                key: [0; 17],
                                value: codec::member_event(&e),
                            },
                            src: Src::None,
                        },
                    }),
            };
        }
        let Some(h) = self.held_out.as_ref() else {
            return Ok(None);
        };
        if h.out.value.len() > cap {
            self.needed = h.out.value.len();
            return Err(self.fail(MK_ERR_BUFFER));
        }
        let h = self.held_out.take().ok_or(MK_ERR_STATE)?;
        if h.out.kind == MK_OUT_PERSIST {
            self.inflight = Some(h.src);
        }
        Ok(Some(h.out))
    }

    pub fn persist_done(&mut self, now: Now, ok: bool) -> Result<(), i32> {
        let Some(src) = self.inflight.take() else {
            return Ok(());
        };
        match src {
            Src::Member => {
                if let Some(m) = &mut self.member {
                    m.persist_done(now, ok);
                }
            }
            Src::Depot(h) => {
                if let Some(i) = self.chans.iter().position(|c| c.hash == h) {
                    let outs = self.chans[i]
                        .depot
                        .persist_done(now.mono, ok, &mut self.rng);
                    self.absorb(h, outs);
                }
            }
            Src::None => {}
        }
        Ok(())
    }

    /// The next packet for the radio, in transmit order. Nothing while an
    /// output waits or a persist is unanswered.
    pub fn poll_transmit(&mut self, now: Now, cap: usize) -> Result<Option<Tx>, i32> {
        if self.started.is_none() {
            return Err(self.fail(MK_ERR_STATE));
        }
        if self.inflight.is_some() || self.output_waiting() {
            return Ok(None);
        }
        if self.held_tx.is_none() {
            self.held_tx = if let Some((p, raw, from)) = self.tx.pop_front() {
                Some(Tx {
                    raw,
                    class: p as u8,
                    handle: None,
                    from: Some(from),
                })
            } else {
                self.member
                    .as_mut()
                    .and_then(|m| m.poll_transmit(now))
                    .map(|t| Tx {
                        raw: t.raw,
                        class: TX_MEMBER,
                        handle: t.handle,
                        from: None,
                    })
            };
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

    /// The size the last `MK_ERR_BUFFER` needed.
    pub fn needed(&self) -> usize {
        self.needed
    }

    pub fn roles(&self) -> u8 {
        u8::from(self.member.is_some()) | (u8::from(!self.chans.is_empty()) << 1)
    }

    pub fn member_status(&self) -> Option<meshkeep_core::member::MemberStatus> {
        self.member.as_ref().map(Member::status)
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

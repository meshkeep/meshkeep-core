//! Fake companions sharing one fake channel, for bench tests without hardware.
//!
//! Each [`FakeAir`] radio answers the companion commands the harness uses, and a raw packet one
//! radio sends is heard by every other radio on the same frequency, bandwidth and SF: an rx log
//! push while its app is connected, a `GRP_DATA` on a loaded channel into its offline queue
//! (with a messages-waiting push while connected), and a `RAW_CUSTOM` as a raw data push while
//! connected, as stock companion firmware does (MyMesh.cpp:587-625 and :818-830 at a2921870).
//!
//! Channel data is opened with Meshkeep's own [`meshkeep_core::channel::open`], which also
//! checks the admission trailer, so it only stands in for a stock radio for Meshkeep packets.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use meshkeep_companion::codes::{cmd, push, resp};
use meshkeep_companion::{Clock, FakeClock, Transport};
use meshkeep_core::api::{Command as ApiCommand, Event as ApiEvent, FORMAT_2};
use meshkeep_core::depot::blockstore::crc32;
use meshkeep_core::depot::store::MemStore;
use meshkeep_core::depot::{Depot, DepotOutput, DepotPersist};
use meshkeep_core::link::{self, LinkKind};
use meshkeep_core::member::{
    Member, MemberConfig, MemberEvent, MemberLimits, MemberOutput, MemberTerms, RecordKey,
};
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::proto::journal::JournalStore;
use meshkeep_core::proto::{
    Backend, Config as ProtoConfig, DepotInfo, HelloInfo, JournalHandle, Rx, Server, StatusInfo,
};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, Invite, MemberKeys, MessageId, Now, PT_GRP_DATA,
    PT_RAW_CUSTOM, Path, RawPacket, Route, channel, channel_hash, region_key,
};
use rand_core::{CryptoRng, RngCore};

use super::cli::CliLink;
use super::{BENCH, Connector, NodeSpec};

/// A fixed-seed generator for fake radios and depot machines. Not cryptographic.
#[derive(Clone, Debug)]
pub struct TestRng(pub u64);

impl RngCore for TestRng {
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
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for TestRng {}

/// Faults a fake companion can be told to show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FakeFaults {
    /// Drop every Meshkeep announcement before it reaches any radio.
    pub drop_announcements: bool,
    /// Queue two messages for each accepted Send.
    pub duplicate_messages: bool,
    /// Push a Meshkeep code frame during a stock contact sync.
    pub leak_meshkeep: bool,
    /// Accept CMD_RESET_PATH without forgetting the learned path.
    pub ignore_reset_path: bool,
    /// Make each stock direct message's last payload byte sender-dependent.
    pub corrupt_direct: bool,
    /// Make the Meshkeep companion flood even when it has a learned path.
    pub flood_on_learned_path: bool,
}

/// The two journal files and the keyed record map shared across a fake reboot.
#[derive(Default)]
pub struct MkStorage {
    pub files: [Vec<u8>; 2],
    pub records: BTreeMap<[u8; 17], Vec<u8>>,
}

/// A journal fault the fake companion applies at its next reboot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalFault {
    /// Drop the last `n` journal records, keeping the journal ID.
    LoseEvents(u32),
    /// Drop the last `drop` records and append `add` different events
    /// (`StorageFault`) under the same journal ID, reusing sequence numbers.
    ReuseSequences { drop: u32, add: u32 },
    /// Wipe the journal files so the next boot starts a new journal ID.
    NewJournal,
}

fn journal_header(id: u32, first: u32) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[..3].copy_from_slice(b"MKJ");
    h[3] = 1;
    h[4..8].copy_from_slice(&id.to_le_bytes());
    h[8..12].copy_from_slice(&first.to_le_bytes());
    let c = crc32(&h[..12]);
    h[12..16].copy_from_slice(&c.to_le_bytes());
    h
}

fn journal_records(files: &[Vec<u8>; 2]) -> Vec<(u32, Vec<u8>)> {
    let mut recs = Vec::new();
    for f in files {
        if f.len() < 16 || &f[..3] != b"MKJ" {
            continue;
        }
        let mut off = 16usize;
        while off + 10 <= f.len() {
            let l = usize::from(u16::from_le_bytes([f[off], f[off + 1]]));
            if l < 10 || off + l > f.len() {
                break;
            }
            let seq = u32::from_le_bytes([f[off + 2], f[off + 3], f[off + 4], f[off + 5]]);
            recs.push((seq, f[off..off + l].to_vec()));
            off += l;
        }
    }
    recs.sort_by_key(|(s, _)| *s);
    recs
}

fn truncate_journal(files: &mut [Vec<u8>; 2], drop_last: u32) {
    let recs = journal_records(files);
    let total = recs.len();
    let keep = total.saturating_sub(drop_last as usize);
    if keep == total {
        return;
    }
    let header = &files[0];
    if header.len() < 16 || &header[..3] != b"MKJ" {
        return;
    }
    let id = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let first = recs[0].0;
    let hdr = journal_header(id, first);
    files[0].clear();
    files[0].extend_from_slice(&hdr);
    for (_, raw) in recs.iter().take(keep) {
        files[0].extend_from_slice(raw);
    }
    files[1].clear();
    files[1].extend_from_slice(&hdr);
}

/// Applies `fault` to storage, returning how many fresh events the boot appends.
fn apply_journal_fault(storage: &mut MkStorage, fault: JournalFault) -> u32 {
    match fault {
        JournalFault::LoseEvents(drop) => {
            truncate_journal(&mut storage.files, drop);
            0
        }
        JournalFault::ReuseSequences { drop, add } => {
            truncate_journal(&mut storage.files, drop);
            add
        }
        JournalFault::NewJournal => {
            storage.files[0].clear();
            storage.files[1].clear();
            0
        }
    }
}

struct SharedJournalStore(Arc<Mutex<MkStorage>>);

impl JournalStore for SharedJournalStore {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        let s = self.0.lock().unwrap();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        Ok(s.files[f].len() as u32)
    }
    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        let s = self.0.lock().unwrap();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        let start = off as usize;
        let end = start.checked_add(buf.len()).ok_or(())?;
        let src = s.files[f].get(start..end).ok_or(())?;
        buf.copy_from_slice(src);
        Ok(())
    }
    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        let mut s = self.0.lock().unwrap();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        s.files[f].extend_from_slice(bytes);
        Ok(())
    }
    fn reset(&mut self, file: u8) -> Result<(), ()> {
        let mut s = self.0.lock().unwrap();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        s.files[f].clear();
        Ok(())
    }
}

/// A fake companion's persistent state and runtime machines.
pub struct MkRadio {
    pub pubkey: [u8; 32],
    storage: Arc<Mutex<MkStorage>>,
    server_rng: TestRng,
    member_rng: TestRng,
    rt: Option<MkRuntime>,
    booted: bool,
    rtc_unix: Option<u32>,
    /// Packets wait this long in the radio's queue before going on air, and
    /// a transmit is reported when one leaves; a reboot drops the queue.
    air_delay_ms: u64,
    /// Packets handed to the radio and not yet on air, with their handles.
    deferred: Vec<(Vec<u8>, u32)>,
    /// Fault applied to the journal at the next reboot, then cleared.
    journal_fault: Option<JournalFault>,
    /// Fresh events appended after the next journal open (reused sequence numbers).
    extra_events_on_boot: u32,
    /// Fault bits reported by STATUS.
    status_faults: u8,
    /// Last error reported by STATUS.
    status_last_error: i32,
}

struct MkRuntime {
    server: Server,
    journal: JournalHandle,
    member: Option<Member>,
    hash: Option<u8>,
    invite: Option<Invite>,
    refs: Vec<RefEntry>,
    pending_refs: VecDeque<[u8; 12]>,
}

#[derive(Clone, Debug)]
struct RefEntry {
    reference: [u8; 12],
    id: MessageId,
    text: String,
    sender_ts: u32,
    state: Option<OutboxState>,
}

/// The core `api` reference list record (class 9).
fn encode_refs(refs: &[RefEntry]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + refs.len() * 30);
    v.push(1);
    v.push(refs.len().min(32) as u8);
    for r in refs.iter().take(32) {
        v.extend_from_slice(&r.reference);
        v.extend_from_slice(&id_bytes(&r.id));
    }
    v
}

fn id_bytes(id: &MessageId) -> [u8; 18] {
    let mut b = [0u8; 18];
    b[0..4].copy_from_slice(&id.sender_prefix);
    b[4..6].copy_from_slice(&id.sender_epoch.to_le_bytes());
    b[6..10].copy_from_slice(&id.sequence.to_le_bytes());
    b[10..18].copy_from_slice(&id.digest);
    b
}

fn message_id_from_bytes(b: &[u8]) -> Option<MessageId> {
    if b.len() < 18 {
        return None;
    }
    Some(MessageId {
        sender_prefix: [b[0], b[1], b[2], b[3]],
        sender_epoch: u16::from_le_bytes([b[4], b[5]]),
        sequence: u32::from_le_bytes([b[6], b[7], b[8], b[9]]),
        digest: [b[10], b[11], b[12], b[13], b[14], b[15], b[16], b[17]],
    })
}

fn decode_refs(v: &[u8]) -> Vec<RefEntry> {
    let mut out = Vec::new();
    if v.len() < 2 || v[0] != 1 {
        return out;
    }
    let n = usize::from(v[1]).min(32);
    let mut at = 2;
    for _ in 0..n {
        if at + 30 > v.len() {
            break;
        }
        let mut reference = [0u8; 12];
        reference.copy_from_slice(&v[at..at + 12]);
        let Some(id) = message_id_from_bytes(&v[at + 12..at + 30]) else {
            break;
        };
        out.push(RefEntry {
            reference,
            id,
            text: String::new(),
            sender_ts: 0,
            state: None,
        });
        at += 30;
    }
    out
}

fn member_key_bytes(key: &RecordKey, hash: u8) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = key.class;
    k[1..].copy_from_slice(&key.id);
    if matches!(key.class, 1..=3) {
        k[16] = hash;
    }
    k
}

fn record_key_from_bytes(b: &[u8; 17]) -> RecordKey {
    let mut id = [0u8; 16];
    id.copy_from_slice(&b[1..]);
    RecordKey { class: b[0], id }
}

fn invite_record_key(hash: u8) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = 8;
    k[16] = hash;
    k
}

fn refs_record_key(hash: u8) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = 9;
    k[16] = hash;
    k
}

fn invite_terms(invite: &Invite) -> MemberTerms {
    let region = if invite.region.is_empty() {
        None
    } else {
        region_key(&invite.region).ok()
    };
    MemberTerms {
        depots: invite.depots.to_vec(),
        valid_from: invite.valid_from,
        valid_until: invite.valid_until,
        region,
    }
}

fn core_error_code(e: &meshkeep_core::Error) -> i32 {
    match e {
        meshkeep_core::Error::UnknownVersion => -6,
        meshkeep_core::Error::TooLong | meshkeep_core::Error::BadLength => -3,
        meshkeep_core::Error::UnknownKind => -5,
        _ => -5,
    }
}

/// The backend borrows the runtime's fields separately from `Server`.
struct MkBackend<'a> {
    member: &'a mut Option<Member>,
    hash: &'a mut Option<u8>,
    invite: &'a mut Option<Invite>,
    refs: &'a mut Vec<RefEntry>,
    pending_refs: &'a mut VecDeque<[u8; 12]>,
    journal: JournalHandle,
    storage: Arc<Mutex<MkStorage>>,
    rng: &'a mut TestRng,
    pubkey: [u8; 32],
    faults: FakeFaults,
    status_faults: u8,
    status_last_error: i32,
}

fn append_event(journal: &JournalHandle, ev: &ApiEvent) {
    let _ = journal.append(&ev.encode());
}

fn set_ref_state(refs: &mut [RefEntry], id: &MessageId, state: OutboxState) {
    for r in refs.iter_mut() {
        if r.id == *id {
            r.state = Some(state);
        }
    }
}

impl Backend for MkBackend<'_> {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            abi_version: 9,
            capabilities: 3,
            command_version: FORMAT_2,
            event_version: FORMAT_2,
            roles: 1,
            faults: 0,
            clock: 0,
            journal_id: 0,
            first_sequence: 0,
            next_sequence: 0,
        }
    }

    fn status(&self) -> StatusInfo {
        let m = self.member.as_ref().map(|m| m.status()).unwrap_or_default();
        StatusInfo {
            outbox_messages: m.outbox_messages,
            faults: u8::from(m.storage_fault) | self.status_faults,
            last_error: self.status_last_error,
            ..StatusInfo::default()
        }
    }

    fn depot_info(&self) -> DepotInfo {
        DepotInfo::default()
    }

    fn configure(&mut self, _now: Now, _kind: u8, _bytes: &[u8]) -> Result<(), i32> {
        Err(-5)
    }

    fn configure_member(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        match kind {
            2 => {
                let text = core::str::from_utf8(bytes).map_err(|_| -5)?;
                let invite = Invite::from_text(text).map_err(|e| core_error_code(&e))?;
                let hash = channel_hash(&invite.secret);
                if let Some(existing) = self.invite.as_ref() {
                    if channel_hash(&existing.secret) != hash {
                        return Err(-8);
                    }
                    if existing.secret.0 != invite.secret.0 {
                        return Err(-8);
                    }
                }
                // Joining a channel already joined keeps its member, as the
                // firmware does (invite_changed): sync and outbox state,
                // RAM-only counters included, carry over.
                if let Some(m) = self.member.as_mut() {
                    m.invite_changed(now, invite_terms(&invite), &mut *self.rng)
                        .map_err(|e| core_error_code(&e))?;
                    self.storage
                        .lock()
                        .unwrap()
                        .records
                        .insert(invite_record_key(hash), {
                            let mut v = vec![1u8];
                            v.extend_from_slice(invite.to_text().as_bytes());
                            v
                        });
                    append_event(
                        &self.journal,
                        &ApiEvent::Channel {
                            channel: Some(hash),
                            invite_version: invite.version,
                            valid_from: invite.valid_from,
                            valid_until: invite.valid_until,
                            depots: invite.depots.to_vec(),
                            name: String::from(invite.event_name.as_str()),
                        },
                    );
                    *self.invite = Some(invite);
                    return Ok(());
                }
                let mut cfg = MemberConfig::new(
                    MemberKeys::derive(&invite.secret),
                    [
                        self.pubkey[0],
                        self.pubkey[1],
                        self.pubkey[2],
                        self.pubkey[3],
                    ],
                    invite_terms(&invite),
                );
                cfg.limits = MemberLimits::radio();
                let mut m = Member::new(cfg);
                {
                    let recs = self.storage.lock().unwrap().records.clone();
                    for (k, v) in recs {
                        if matches!(k[0], 1..=3) && k[16] == hash {
                            let mut clean = k;
                            clean[16] = 0;
                            let rk = record_key_from_bytes(&clean);
                            let _ = m.restore(&rk, &v);
                        }
                    }
                }
                m.start(now, &mut *self.rng)
                    .map_err(|e| core_error_code(&e))?;
                m.companion_connected(now, &mut *self.rng);
                {
                    let mut st = self.storage.lock().unwrap();
                    st.records.insert(invite_record_key(hash), {
                        let mut v = vec![1u8];
                        v.extend_from_slice(invite.to_text().as_bytes());
                        v
                    });
                    if let Some(v) = st.records.get(&refs_record_key(hash)).cloned() {
                        let mut loaded = decode_refs(&v);
                        for r in loaded.iter_mut() {
                            if let Some(msg) = m.outbox_messages().find(|msg| msg.id == r.id) {
                                r.text = msg.text.to_string();
                                r.sender_ts = msg.sender_ts;
                                r.state = Some(msg.state);
                            }
                        }
                        if self.refs.is_empty() {
                            *self.refs = loaded;
                        }
                    }
                }
                let ch = ApiEvent::Channel {
                    channel: Some(hash),
                    invite_version: invite.version,
                    valid_from: invite.valid_from,
                    valid_until: invite.valid_until,
                    depots: invite.depots.to_vec(),
                    name: String::from(invite.event_name.as_str()),
                };
                append_event(&self.journal, &ch);
                *self.member = Some(m);
                *self.hash = Some(hash);
                *self.invite = Some(invite);
                Ok(())
            }
            3 => {
                let Some(&hash) = bytes.first() else {
                    return Err(-5);
                };
                if self.hash != &Some(hash) {
                    return Ok(());
                }
                {
                    let mut st = self.storage.lock().unwrap();
                    st.records
                        .retain(|k, _| !(matches!(k[0], 1..=3 | 8 | 9) && k[16] == hash));
                }
                *self.member = None;
                *self.hash = None;
                *self.invite = None;
                self.refs.clear();
                append_event(
                    &self.journal,
                    &ApiEvent::ChannelRemoved {
                        channel: Some(hash),
                    },
                );
                Ok(())
            }
            _ => Err(-5),
        }
    }

    fn command(&mut self, now: Now, cmd_bytes: &[u8]) -> Result<(), i32> {
        let cmd = ApiCommand::decode(cmd_bytes).map_err(|e| core_error_code(&e))?;
        match cmd {
            ApiCommand::Transmitted { handle } => {
                if let Some(m) = self.member.as_mut() {
                    m.transmitted(now, handle, &mut *self.rng);
                }
                Ok(())
            }
            ApiCommand::Send {
                channel,
                reference,
                text,
            } => {
                let Some(hash) = *self.hash else {
                    return Err(-5);
                };
                if let Some(ch) = channel
                    && ch != hash
                {
                    return Err(-5);
                }
                let Some(m) = self.member.as_mut() else {
                    return Err(-5);
                };
                let existing = if reference != [0; 12] {
                    self.refs.iter().find(|r| r.reference == reference).cloned()
                } else {
                    None
                };
                if let Some(entry) = existing
                    && !self.faults.duplicate_messages
                {
                    if let Some(msg) = m.outbox_messages().find(|msg| msg.id == entry.id) {
                        let ev = ApiEvent::Queued {
                            channel: Some(hash),
                            id: entry.id,
                            reference: entry.reference,
                            sender_ts: msg.sender_ts,
                            text: String::from(msg.text),
                        };
                        append_event(&self.journal, &ev);
                    } else {
                        let state = entry.state.unwrap_or(OutboxState::Discarded);
                        let ev = ApiEvent::State {
                            channel: Some(hash),
                            id: entry.id,
                            state,
                        };
                        append_event(&self.journal, &ev);
                    }
                    return Ok(());
                }
                self.pending_refs.push_back(reference);
                match m.send(now, text, &mut *self.rng) {
                    Ok(Some(id)) => {
                        let (sender_ts, text_now) = m
                            .outbox_messages()
                            .find(|msg| msg.id == id)
                            .map(|msg| (msg.sender_ts, msg.text.to_string()))
                            .unwrap_or((0, text.to_string()));
                        if reference != [0; 12] {
                            if self.refs.len() >= 32 {
                                self.refs.remove(0);
                            }
                            self.refs.push(RefEntry {
                                reference,
                                id,
                                text: text_now,
                                sender_ts,
                                state: Some(OutboxState::Queued),
                            });
                            let v = encode_refs(self.refs);
                            self.storage
                                .lock()
                                .unwrap()
                                .records
                                .insert(refs_record_key(hash), v);
                        }
                        if self.faults.duplicate_messages {
                            self.pending_refs.push_back(reference);
                            let _ = m.send(now, text, &mut *self.rng);
                        }
                        Ok(())
                    }
                    Ok(None) => Ok(()),
                    Err(e) => Err(core_error_code(&e)),
                }
            }
            ApiCommand::Discard { channel, id } => {
                let Some(hash) = *self.hash else {
                    return Err(-5);
                };
                if let Some(ch) = channel
                    && ch != hash
                {
                    return Err(-5);
                }
                if let Some(m) = self.member.as_mut() {
                    m.discard(now, id, &mut *self.rng)
                        .map_err(|e| core_error_code(&e))?;
                }
                Ok(())
            }
            ApiCommand::TryAgain { channel, id } => {
                let Some(hash) = *self.hash else {
                    return Err(-5);
                };
                if let Some(ch) = channel
                    && ch != hash
                {
                    return Err(-5);
                }
                if let Some(m) = self.member.as_mut() {
                    m.retry(now, id, &mut *self.rng)
                        .map_err(|e| core_error_code(&e))?;
                }
                Ok(())
            }
            ApiCommand::FetchHistory { channel, depot } => {
                let Some(hash) = *self.hash else {
                    return Err(-5);
                };
                if let Some(ch) = channel
                    && ch != hash
                {
                    return Err(-5);
                }
                if let Some(m) = self.member.as_mut() {
                    m.fetch_older(now, depot, &mut *self.rng)
                        .map_err(|e| core_error_code(&e))?;
                }
                Ok(())
            }
            ApiCommand::ReportState { all, channel } => {
                let Some(hash) = *self.hash else {
                    return Err(-5);
                };
                if let Some(ch) = channel
                    && !all
                    && ch != hash
                {
                    return Err(-5);
                }
                let Some(m) = self.member.as_ref() else {
                    return Err(-5);
                };
                let Some(invite) = self.invite.as_ref() else {
                    return Err(-5);
                };
                append_event(
                    &self.journal,
                    &ApiEvent::Channel {
                        channel: Some(hash),
                        invite_version: invite.version,
                        valid_from: invite.valid_from,
                        valid_until: invite.valid_until,
                        depots: invite.depots.to_vec(),
                        name: String::from(invite.event_name.as_str()),
                    },
                );
                for msg in m.outbox_messages() {
                    let reference = self
                        .refs
                        .iter()
                        .find(|r| r.id == msg.id)
                        .map_or([0; 12], |r| r.reference);
                    append_event(
                        &self.journal,
                        &ApiEvent::Queued {
                            channel: Some(hash),
                            id: msg.id,
                            reference,
                            sender_ts: msg.sender_ts,
                            text: String::from(msg.text),
                        },
                    );
                    append_event(
                        &self.journal,
                        &ApiEvent::State {
                            channel: Some(hash),
                            id: msg.id,
                            state: msg.state,
                        },
                    );
                }
                let refs = self.refs.iter().map(|r| (r.reference, r.id)).collect();
                append_event(
                    &self.journal,
                    &ApiEvent::References {
                        channel: Some(hash),
                        references: refs,
                    },
                );
                append_event(
                    &self.journal,
                    &ApiEvent::ReportDone {
                        all,
                        channel: Some(hash),
                    },
                );
                Ok(())
            }
        }
    }

    fn depot_channel(&self, _index: u8) -> Option<meshkeep_core::proto::ChannelRead> {
        None
    }

    fn depot_announcements(&self, _index: u8, _out: &mut Vec<u8>) {}
}

impl MkRadio {
    fn new(pubkey: [u8; 32], seed: u64) -> Self {
        Self {
            pubkey,
            storage: Arc::new(Mutex::new(MkStorage::default())),
            server_rng: TestRng(seed ^ 0x9e37_79b9_7f4a_7c15),
            member_rng: TestRng(seed ^ 0xd1b5_4a32_d192_ed03),
            rt: None,
            booted: false,
            rtc_unix: None,
            air_delay_ms: 0,
            deferred: Vec::new(),
            journal_fault: None,
            extra_events_on_boot: 0,
            status_faults: 0,
            status_last_error: 0,
        }
    }

    fn now(&self, now_ms: u64) -> Now {
        let unix = self
            .rt
            .as_ref()
            .and_then(|rt| rt.server.unix(Now::new(now_ms, None)))
            .or(self.rtc_unix);
        Now::new(now_ms, unix)
    }

    fn boot(&mut self, now_ms: u64, faults: FakeFaults) {
        self.rt = None;
        self.deferred.clear();
        let seed = if self.booted {
            self.server_rng.next_u64()
        } else {
            self.server_rng.0
        };
        let mut jrng = TestRng(seed ^ 0x517c_c1b7_2722_0a95);
        let journal = JournalHandle::open(
            Box::new(SharedJournalStore(self.storage.clone())),
            64 * 1024,
            &mut jrng,
        )
        .expect("fake journal opens");
        let mut server = Server::new(ProtoConfig {
            depot: false,
            espnow: false,
            member: true,
        });
        server.set_journal(journal.clone());
        let extra = core::mem::take(&mut self.extra_events_on_boot);
        for _ in 0..extra {
            append_event(&journal, &ApiEvent::StorageFault);
        }
        let now = Now::new(now_ms, self.rtc_unix);
        server.start(now);
        let invite_records: Vec<(u8, Invite)> = {
            let st = self.storage.lock().unwrap();
            st.records
                .iter()
                .filter_map(|(k, v)| {
                    if k[0] == 8 && k[1..16].iter().all(|&b| b == 0) {
                        let (&version, body) = v.split_first()?;
                        if version != 1 {
                            return None;
                        }
                        let text = core::str::from_utf8(body).ok()?;
                        let inv = Invite::from_text(text).ok()?;
                        Some((k[16], inv))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let mut rt = MkRuntime {
            server,
            journal,
            member: None,
            hash: None,
            invite: None,
            refs: Vec::new(),
            pending_refs: VecDeque::new(),
        };
        if let Some((hash, invite)) = invite_records.into_iter().next() {
            let mut cfg = MemberConfig::new(
                MemberKeys::derive(&invite.secret),
                [
                    self.pubkey[0],
                    self.pubkey[1],
                    self.pubkey[2],
                    self.pubkey[3],
                ],
                invite_terms(&invite),
            );
            cfg.limits = MemberLimits::radio();
            let mut m = Member::new(cfg);
            {
                let recs = self.storage.lock().unwrap().records.clone();
                for (k, v) in recs {
                    if matches!(k[0], 1..=3) && k[16] == hash {
                        let mut clean = k;
                        clean[16] = 0;
                        let rk = record_key_from_bytes(&clean);
                        let _ = m.restore(&rk, &v);
                    }
                }
            }
            let now = Now::new(now_ms, self.rtc_unix);
            if m.start(now, &mut self.member_rng).is_ok() {
                m.companion_connected(now, &mut self.member_rng);
                rt.member = Some(m);
                rt.hash = Some(hash);
                rt.invite = Some(invite);
                let refs_v = self
                    .storage
                    .lock()
                    .unwrap()
                    .records
                    .get(&refs_record_key(hash))
                    .cloned();
                if let Some(v) = refs_v {
                    let mut loaded = decode_refs(&v);
                    if let Some(m) = rt.member.as_ref() {
                        for r in loaded.iter_mut() {
                            if let Some(msg) = m.outbox_messages().find(|msg| msg.id == r.id) {
                                r.text = msg.text.to_string();
                                r.sender_ts = msg.sender_ts;
                                r.state = Some(msg.state);
                            }
                        }
                    }
                    rt.refs = loaded;
                }
            }
        }
        self.rt = Some(rt);
        self.booted = true;
        let _ = faults;
    }

    fn server_rx(&mut self, now_ms: u64, frame: &[u8], faults: FakeFaults) -> Rx {
        let now = self.now(now_ms);
        let Some(rt) = self.rt.as_mut() else {
            return Rx::Stock;
        };
        let MkRuntime {
            server,
            journal,
            member,
            hash,
            invite,
            refs,
            pending_refs,
        } = rt;
        let mut backend = MkBackend {
            member,
            hash,
            invite,
            refs,
            pending_refs,
            journal: journal.clone(),
            storage: self.storage.clone(),
            rng: &mut self.member_rng,
            pubkey: self.pubkey,
            faults,
            status_faults: self.status_faults,
            status_last_error: self.status_last_error,
        };
        server.rx(
            now,
            meshkeep_core::proto::Transport::Serial,
            1,
            frame,
            &mut backend,
            &mut self.server_rng,
        )
    }

    fn pump(&mut self, now_ms: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut air = Vec::new();
        let mut app = Vec::new();
        loop {
            let mut changed = false;
            let now = self.now(now_ms);
            let Some(rt) = self.rt.as_mut() else {
                break;
            };
            if let Some(m) = rt.member.as_mut() {
                while let Some(out) = m.poll_output() {
                    changed = true;
                    match out {
                        MemberOutput::Persist { key, value } => {
                            let hash = rt.hash.unwrap_or(0);
                            let kb = member_key_bytes(&key, hash);
                            {
                                let mut st = self.storage.lock().unwrap();
                                if value.is_empty() {
                                    st.records.remove(&kb);
                                } else {
                                    st.records.insert(kb, value);
                                }
                            }
                            m.persist_done(now, true);
                        }
                        MemberOutput::Event(e) => {
                            let hash = rt.hash.unwrap_or(0);
                            let reference = match &e {
                                MemberEvent::Queued { message, .. } => {
                                    let popped = rt.pending_refs.pop_front();
                                    rt.refs
                                        .iter()
                                        .find(|r| r.id == *message)
                                        .map(|r| r.reference)
                                        .or(popped)
                                        .unwrap_or([0; 12])
                                }
                                MemberEvent::Refused { .. } => {
                                    rt.pending_refs.pop_front().unwrap_or([0; 12])
                                }
                                _ => [0; 12],
                            };
                            if let MemberEvent::State { message, state } = &e {
                                let msg = *message;
                                let st = *state;
                                set_ref_state(&mut rt.refs, &msg, st);
                            }
                            let mut ev = ApiEvent::from(&e);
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
                                    *channel = Some(hash);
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
                                | ApiEvent::ReportDone { channel, .. } => *channel = Some(hash),
                                ApiEvent::StorageFault | ApiEvent::StorageRecovered => {}
                            }
                            append_event(&rt.journal, &ev);
                        }
                    }
                }
                while let Some(tx) = m.poll_transmit(now) {
                    changed = true;
                    if let Some(handle) = tx.handle {
                        if self.air_delay_ms > 0 {
                            self.deferred.push((tx.raw.to_vec(), handle));
                        } else {
                            m.transmitted(now, handle, &mut self.member_rng);
                        }
                    }
                    air.push(tx.raw.to_vec());
                }
            }
            while let Some(reply) = rt.server.poll() {
                changed = true;
                app.push(reply.frame);
            }
            if !changed {
                break;
            }
        }
        (air, app)
    }

    fn on_raw(
        &mut self,
        now_ms: u64,
        raw: &[u8],
        snr_x4: i8,
        rssi: i8,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let now = self.now(now_ms);
        if let Some(rt) = self.rt.as_mut()
            && let Some(m) = rt.member.as_mut()
        {
            let meta = meshkeep_core::RxMeta { snr_x4, rssi };
            m.on_rx_with(now, raw, Some(meta), &mut self.member_rng);
        }
        self.pump(now_ms)
    }

    fn tick(&mut self, now_ms: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let now = self.now(now_ms);
        if let Some(rt) = self.rt.as_mut() {
            let due = rt
                .member
                .as_ref()
                .and_then(|m| m.next_deadline())
                .is_none_or(|d| d <= now_ms);
            if due && let Some(m) = rt.member.as_mut() {
                m.tick(now, &mut self.member_rng);
            }
            rt.server.tick(now);
        }
        self.pump(now_ms)
    }
    /// A deferred packet left the radio's queue: report its transmit.
    fn sent(&mut self, now_ms: u64, raw: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        if let Some(k) = self.deferred.iter().position(|(r, _)| r == raw) {
            let (_, handle) = self.deferred.remove(k);
            let now = self.now(now_ms);
            if let Some(m) = self.rt.as_mut().and_then(|rt| rt.member.as_mut()) {
                m.transmitted(now, handle, &mut self.member_rng);
            }
        }
        self.pump(now_ms)
    }

    fn reboot(&mut self, now_ms: u64, faults: FakeFaults) {
        if let Some(fault) = self.journal_fault.take() {
            let extra = {
                let mut st = self.storage.lock().unwrap();
                apply_journal_fault(&mut st, fault)
            };
            self.extra_events_on_boot = extra;
        }
        self.boot(now_ms, faults);
    }

    fn session_end(&mut self) {
        if let Some(rt) = self.rt.as_mut() {
            rt.server
                .session_end(meshkeep_core::proto::Transport::Serial, 1);
        }
    }
}

/// `ERR_CODE_UNSUPPORTED_CMD`, MyMesh.cpp:135.
const ERR_UNSUPPORTED: u8 = 1;
/// `ERR_CODE_NOT_FOUND`, MyMesh.cpp:136.
const ERR_NOT_FOUND: u8 = 2;
/// SNR (quarter dB) and RSSI every fake reception reports.
const SNR_X4: u8 = 40;
const RESP_CONTACTS_START: u8 = 2;
const RESP_END_OF_CONTACTS: u8 = 4;
const RSSI: i8 = -50;
const CHANNELS: u8 = 8;

/// Settings a fake radio reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeSettings {
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub tx_dbm: i8,
}

impl FakeSettings {
    /// Exactly the bench settings.
    pub fn bench() -> Self {
        FakeSettings {
            freq_khz: BENCH.freq_khz,
            bw_hz: BENCH.bw_hz,
            sf: BENCH.sf,
            cr: BENCH.cr,
            tx_dbm: BENCH.tx_dbm,
        }
    }
}

#[derive(Clone, Debug)]
struct Contact {
    pubkey: [u8; 32],
    out_path_len: u8,
    out_path: Vec<u8>,
    name: String,
}

struct FakeDepot {
    depot: Depot<MemStore>,
    record: Option<DepotPersist>,
    rng: TestRng,
}

impl FakeDepot {
    fn new(keys: DepotChannelKeys, seed: u64) -> Self {
        let store = MemStore::new(40, 4096).expect("fake depot store");
        Self {
            depot: Depot::new(keys, Vec::new(), store, None),
            record: None,
            rng: TestRng(seed ^ 0x6a09_e667_f3bc_c909),
        }
    }

    fn apply(&mut self, now: u64, mut work: Vec<DepotOutput>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let mut next = Vec::new();
            for o in std::mem::take(&mut work) {
                match o {
                    DepotOutput::Persist => {
                        self.record = self.depot.persist();
                        next.extend(self.depot.persist_done(now, true, &mut self.rng));
                    }
                    DepotOutput::Transmit { raw, .. } => out.push(raw.to_vec()),
                    DepotOutput::StateChanged(_) | DepotOutput::Omitted { .. } => {}
                }
            }
            if next.is_empty() {
                break;
            }
            work = next;
        }
        out
    }

    fn on_raw(&mut self, now: u64, raw: &[u8]) -> Vec<Vec<u8>> {
        let Ok(pkt) = RawPacket::decode(raw) else {
            return Vec::new();
        };
        let out = self.depot.on_raw(now, &pkt, &mut self.rng);
        self.apply(now, out)
    }

    fn on_tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        let out = self.depot.on_tick(now, &mut self.rng);
        self.apply(now, out)
    }

    fn next_deadline(&self) -> Option<u64> {
        self.depot.next_deadline()
    }
}

#[derive(Default)]
struct Radio {
    name: String,
    advert_name: String,
    settings: Option<FakeSettings>,
    connected: bool,
    /// Frames for the connected app.
    inbox: VecDeque<Vec<u8>>,
    waker: Option<Waker>,
    /// Offline queue (`CMD_SYNC_NEXT_MESSAGE`).
    queue: VecDeque<Vec<u8>>,
    channels: Vec<(u8, String, [u8; 16])>,
    contacts: Vec<Contact>,
    /// Stock path and direct-message payloads already handled.
    seen: HashSet<Vec<u8>>,
    /// Every frame the host wrote.
    sent: Vec<Vec<u8>>,
    /// Every raw packet put on air.
    transmitted: Vec<Vec<u8>>,
    /// Packets queued for air, with the time each goes out.
    queued_air: Vec<(u64, Vec<u8>)>,
    /// Times the host opened this radio.
    opens: u32,
    /// Hears nothing on air.
    deaf: bool,
    /// Public key: a companion's is `[0xAB; 32]` unless set.
    pubkey: [u8; 32],
    /// Set on a repeater build, which answers CLI lines.
    cli: Option<CliState>,
    /// Set on our Meshkeep companion.
    mk: Option<MkRadio>,
    /// Settings to report after the next reboot (applied on next open).
    settings_on_reboot: Option<FakeSettings>,
    /// Settings to apply on the next open of this link.
    settings_on_open: Option<FakeSettings>,
    /// This radio has a serial line whose RTS can hardware-reset it.
    rts_line: bool,
    /// Times the serial RTS line reset this radio.
    rts_resets: u32,
    /// The RTS line exists but resets nothing (a native-USB board).
    rts_inert: bool,
    /// The port is a native USB CDC device, where RTS resets nothing.
    native_usb_cdc: bool,
    /// Spacing between pushed Meshkeep frames reaching the app; 0 delivers at once.
    push_gap_ms: u64,
    /// Pushed frames not yet delivered, with their delivery time. A reset drops them.
    held: Vec<(u64, Vec<u8>)>,
}

/// A fake repeater build (stock repeater or Meshkeep depot) on its CLI.
#[derive(Default)]
struct CliState {
    /// Relays floods and forwards direct packets addressed to it.
    repeat: bool,
    /// Lines for the host.
    out: VecDeque<String>,
    waker: Option<Waker>,
    /// Packets heard.
    recv: u32,
    /// Zero-hop repeater adverts heard: first 4 key bytes.
    neighbors: Vec<[u8; 4]>,
    /// Packets already handled: type and payload.
    seen: HashSet<Vec<u8>>,
    /// Flips a bit in every relay it makes.
    corrupt: bool,
    /// A depot: opens Meshkeep records of this channel and announces them.
    depot: Option<FakeDepot>,
    /// Every CLI line the host sent.
    lines: Vec<String>,
    /// Handles every packet again, as if it kept no seen table.
    no_dedup: bool,
    /// Percent of the transmit time it reports in `stats-radio`; 0 reports it truthfully.
    air_scale: u64,
    /// Region keys it holds. A scoped flood is relayed only if its code matches one.
    regions: Vec<[u8; 16]>,
}

const PT_TXT_MSG: u8 = 2;
const PT_PATH: u8 = 8;
const PT_ADVERT: u8 = 4;
const PT_GRP_TXT: u8 = 5;
const PT_TRACE: u8 = 9;

/// A stand-in advert: header, empty path, key, timestamp, signature filler, flags, name.
pub fn fake_advert(flood: bool, key: &[u8; 32], ts: u32, flags: u8, name: &str) -> Vec<u8> {
    let mut f = vec![if flood { 0x11 } else { 0x12 }, 0];
    f.extend_from_slice(key);
    f.extend_from_slice(&ts.to_le_bytes());
    f.extend_from_slice(&[key[1] ^ 0x5a; 64]);
    f.push(flags);
    f.extend_from_slice(name.as_bytes());
    f
}

struct StockAct {
    air: Vec<Vec<u8>>,
    reboot: bool,
}

impl Radio {
    /// Delivers a pushed frame, spaced by `push_gap_ms` when that is set.
    fn deliver_at(&mut self, frame: Vec<u8>, now: u64) {
        if self.push_gap_ms == 0 || frame.first() != Some(&meshkeep_core::proto::PUSH_CODE_MESHKEEP)
        {
            self.deliver(frame);
            return;
        }
        let after = self.held.last().map_or(now, |h| h.0.max(now));
        self.held.push((after + self.push_gap_ms, frame));
    }

    fn deliver(&mut self, frame: Vec<u8>) {
        if self.connected {
            self.inbox.push_back(frame);
            if let Some(w) = self.waker.take() {
                w.wake();
            }
        }
    }

    fn reply(&mut self, frame: Vec<u8>) {
        self.inbox.push_back(frame);
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }

    fn self_info(&self) -> Vec<u8> {
        let s = self.settings.unwrap();
        let mut f = vec![resp::SELF_INFO, 1, s.tx_dbm as u8, 22];
        f.extend_from_slice(&self.pubkey);
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&[0, 0, 0, 0]);
        f.extend_from_slice(&s.freq_khz.to_le_bytes());
        f.extend_from_slice(&s.bw_hz.to_le_bytes());
        f.push(s.sf);
        f.push(s.cr);
        f.extend_from_slice(self.advert_name.as_bytes());
        f
    }

    fn device_info(&self) -> Vec<u8> {
        let mut f = vec![resp::DEVICE_INFO, 10, 50, CHANNELS, 0, 0, 0, 0];
        let mut field = |s: &str, n: usize| {
            let mut b = s.as_bytes().to_vec();
            b.resize(n, 0);
            f.extend_from_slice(&b);
        };
        field("17 Dec 2026", 12);
        field("Fake", 40);
        field("v1.0-fake", 20);
        f.push(0);
        f.push(0);
        f
    }

    fn contact_frame(&self, code: u8, c: &Contact) -> Vec<u8> {
        let mut f = vec![code];
        f.extend_from_slice(&c.pubkey);
        f.push(1);
        f.push(0);
        f.push(c.out_path_len);
        let mut path = c.out_path.clone();
        path.resize(64, 0);
        f.extend_from_slice(&path);
        let mut n = c.name.as_bytes().to_vec();
        n.resize(32, 0);
        f.extend_from_slice(&n);
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&0i32.to_le_bytes());
        f.extend_from_slice(&0i32.to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        f
    }
}

const CMD_SEND_TXT_MSG: u8 = 2;
const CMD_GET_CONTACTS: u8 = 4;
const CMD_SET_ADVERT_NAME: u8 = 8;
const CMD_ADD_UPDATE_CONTACT: u8 = 9;
const CMD_RESET_PATH: u8 = 13;
const CMD_REBOOT: u8 = 19;
const CMD_GET_DEVICE_TIME: u8 = 5;
const CMD_SET_DEVICE_TIME: u8 = 6;

fn fake_shared_secret(a: &[u8; 32], b: &[u8; 32]) -> [u8; 16] {
    let mut shared = [0u8; 16];
    for (i, v) in shared.iter_mut().enumerate() {
        *v = a[i] ^ b[i] ^ 0x5a;
    }
    shared
}

fn fake_xor(shared: &[u8], data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ shared[i % shared.len()])
        .collect()
}

fn stock_handle(r: &mut Radio, frame: &[u8], faults: FakeFaults, now_ms: u64) -> StockAct {
    let mut act = StockAct {
        air: Vec::new(),
        reboot: false,
    };
    if frame.is_empty() {
        return act;
    }
    let code = frame[0];
    match code {
        cmd::DEVICE_QUERY => {
            let f = r.device_info();
            r.reply(f);
        }
        cmd::APP_START => {
            let f = r.self_info();
            r.reply(f);
        }
        cmd::SET_CHANNEL if frame.len() >= 50 => {
            let slot = frame[1];
            let end = frame[2..34].iter().position(|&b| b == 0).unwrap_or(32);
            let name = String::from_utf8_lossy(&frame[2..2 + end]).into_owned();
            let mut secret = [0u8; 16];
            secret.copy_from_slice(&frame[34..50]);
            r.channels.retain(|c| c.0 != slot);
            r.channels.push((slot, name, secret));
            r.reply(vec![resp::OK]);
        }
        cmd::GET_CHANNEL if frame.len() >= 2 => {
            let slot = frame[1];
            if slot >= CHANNELS {
                r.reply(vec![resp::ERR, ERR_NOT_FOUND]);
            } else {
                let mut f = vec![resp::CHANNEL_INFO, slot];
                let (name, secret) = r
                    .channels
                    .iter()
                    .find(|c| c.0 == slot)
                    .map_or((String::new(), [0; 16]), |c| (c.1.clone(), c.2));
                let mut n = name.into_bytes();
                n.resize(32, 0);
                f.extend_from_slice(&n);
                f.extend_from_slice(&secret);
                r.reply(f);
            }
        }
        cmd::SYNC_NEXT_MESSAGE => {
            let f = r.queue.pop_front().unwrap_or(vec![resp::NO_MORE_MESSAGES]);
            r.reply(f);
        }
        cmd::SEND_SELF_ADVERT => {
            let ts = 1_766_000_000 + r.transmitted.len() as u32;
            let raw = fake_advert(
                frame.get(1) == Some(&1),
                &r.pubkey,
                ts,
                0x81,
                &r.advert_name,
            );
            r.reply(vec![resp::OK]);
            act.air.push(raw);
        }
        cmd::SEND_CHANNEL_TXT_MSG if frame.len() >= 7 => {
            let slot = frame[2];
            let Some((_, _, secret)) = r.channels.iter().find(|c| c.0 == slot).cloned() else {
                r.reply(vec![resp::ERR, ERR_NOT_FOUND]);
                return act;
            };
            let name = r.advert_name.clone();
            let keys = MemberKeys::derive(&ChannelSecret(secret));
            // Header: flood GRP_TXT, no path. Body shape of upstream's
            // timestamp (4), type (1) and sender-prefixed text, with a
            // deterministic stand-in envelope keyed by the channel secret.
            let mut inner = Vec::new();
            inner.extend_from_slice(&frame[3..7]);
            inner.push(0);
            inner.extend_from_slice(name.as_bytes());
            inner.extend_from_slice(b": ");
            inner.extend_from_slice(&frame[7..]);
            let key = keys.enc;
            let mut body = vec![keys.channel_hash];
            body.extend_from_slice(&[
                key[0] ^ inner[0],
                key[1] ^ inner.get(1).copied().unwrap_or(0),
            ]);
            for (i, b) in inner.iter().enumerate() {
                body.push(b ^ key[i % key.len()]);
            }
            let mut raw = vec![0x01 | (PT_GRP_TXT << 2), 0];
            raw.extend_from_slice(&body);
            r.reply(vec![resp::OK]);
            act.air.push(raw);
        }
        cmd::SEND_TRACE_PATH if frame.len() > 10 => {
            let mut raw = vec![0x02 | (PT_TRACE << 2), 0];
            raw.extend_from_slice(&frame[1..]);
            let mut f = vec![resp::SENT, 0];
            f.extend_from_slice(&frame[1..5]);
            f.extend_from_slice(&1000u32.to_le_bytes());
            r.reply(f);
            act.air.push(raw);
        }
        cmd::SEND_RAW_PACKET if frame.len() >= 4 => {
            let raw = frame[2..].to_vec();
            r.reply(vec![resp::OK]);
            act.air.push(raw);
        }
        CMD_SET_ADVERT_NAME if frame.len() >= 2 => {
            let n = (frame.len() - 1).min(31);
            r.advert_name = String::from_utf8_lossy(&frame[1..1 + n]).into_owned();
            r.reply(vec![resp::OK]);
        }
        CMD_ADD_UPDATE_CONTACT if frame.len() >= 136 => {
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&frame[1..33]);
            let out_path_len = frame[35];
            let mut out_path = Vec::new();
            if out_path_len != 0xff {
                let hash_size = usize::from(out_path_len >> 6) + 1;
                let hops = usize::from(out_path_len & 0x3f);
                let n = hash_size * hops;
                if hash_size <= 3 && frame.len() >= 36 + n {
                    out_path.extend_from_slice(&frame[36..36 + n]);
                }
            }
            let end = frame[100..132].iter().position(|&b| b == 0).unwrap_or(32);
            let name = String::from_utf8_lossy(&frame[100..100 + end]).into_owned();
            r.contacts.retain(|c| c.pubkey != pubkey);
            r.contacts.push(Contact {
                pubkey,
                out_path_len,
                out_path,
                name,
            });
            r.reply(vec![resp::OK]);
        }
        CMD_RESET_PATH if frame.len() >= 33 => {
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&frame[1..33]);
            if faults.ignore_reset_path {
                r.reply(vec![resp::OK]);
            } else if let Some(c) = r.contacts.iter_mut().find(|c| c.pubkey == pubkey) {
                c.out_path_len = 0xff;
                c.out_path.clear();
                r.reply(vec![resp::OK]);
            } else {
                r.reply(vec![resp::ERR, ERR_NOT_FOUND]);
            }
        }
        CMD_GET_CONTACTS => {
            let mut start = vec![RESP_CONTACTS_START, 0, 0, 0, 0];
            start[1..5].copy_from_slice(&(r.contacts.len() as u32).to_le_bytes());
            r.reply(start);
            let frames: Vec<Vec<u8>> = r.contacts.iter().map(|c| r.contact_frame(3, c)).collect();
            for f in frames {
                r.reply(f);
            }
            r.reply(vec![RESP_END_OF_CONTACTS, 0, 0, 0, 0]);
            if faults.leak_meshkeep {
                r.reply(vec![0x50, 0x01, 0, 0]);
            }
        }
        CMD_SEND_TXT_MSG if frame.len() >= 14 => {
            if frame[1] != 0 {
                r.reply(vec![resp::ERR, ERR_UNSUPPORTED]);
                return act;
            }
            let attempt = frame[2];
            let ts = frame[3..7].to_vec();
            let want = &frame[7..13];
            let Some(c) = r.contacts.iter().find(|c| c.pubkey[..6] == *want).cloned() else {
                r.reply(vec![resp::ERR, ERR_NOT_FOUND]);
                return act;
            };
            let text = &frame[13..];
            // Direct message envelope shape: dest hash, src hash, MAC, encrypted body.
            // The MAC and ciphertext depend only on the shared secret and plaintext, so
            // both directions match apart from the swapped destination and source hashes.
            let shared = fake_shared_secret(&c.pubkey, &r.pubkey);
            let mut payload = Vec::new();
            payload.push(c.pubkey[0]);
            payload.push(r.pubkey[0]);
            payload.extend_from_slice(&[shared[0] ^ 0x33, shared[1] ^ 0x44]);
            let mut plain = Vec::new();
            plain.extend_from_slice(&ts);
            plain.push(attempt);
            plain.extend_from_slice(text);
            payload.extend_from_slice(&fake_xor(&shared, &plain));
            // pad to a 16-byte boundary as upstream does
            while (payload.len() - 2) % 16 != 0 {
                payload.push(0);
            }
            if faults.corrupt_direct
                && let Some(last) = payload.last_mut()
            {
                *last ^= r.pubkey[0];
            }
            let flood = c.out_path_len == 0xff || (faults.flood_on_learned_path && r.mk.is_some());
            let route = if flood { Route::Flood } else { Route::Direct };
            let path = if flood {
                Path::empty(1)
            } else {
                Path::from_wire(c.out_path_len, &c.out_path).unwrap_or_else(|_| Path::empty(1))
            };
            let raw = RawPacket {
                route,
                payload_type: PT_TXT_MSG,
                path,
                payload: heapless::Vec::from_slice(&payload).expect("direct payload fits"),
            }
            .encode()
            .expect("direct packet encodes")
            .to_vec();
            let mut f = vec![resp::SENT, u8::from(flood)];
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&1000u32.to_le_bytes());
            r.reply(f);
            act.air.push(raw);
        }
        CMD_REBOOT if frame.len() >= 7 && &frame[1..7] == b"reboot" => {
            act.reboot = true;
        }
        CMD_GET_DEVICE_TIME => {
            let mut f = vec![resp::CURR_TIME];
            f.extend_from_slice(&1_800_000_000u32.to_le_bytes());
            r.reply(f);
        }
        CMD_SET_DEVICE_TIME if frame.len() >= 5 => {
            r.reply(vec![resp::OK]);
        }
        _ => {
            let _ = now_ms;
            r.reply(vec![resp::ERR, ERR_UNSUPPORTED]);
        }
    }
    act
}

#[derive(Default)]
struct State {
    radios: Vec<Radio>,
    air: VecDeque<(usize, Vec<u8>)>,
    clock: Option<FakeClock>,
    faults: FakeFaults,
    ticker_started: bool,
}

impl State {
    fn index(&self, name: &str) -> Option<usize> {
        self.radios.iter().position(|r| r.name == name)
    }

    fn now_ms(&self) -> u64 {
        self.clock.as_ref().map_or(0, |c| c.now_ms())
    }

    fn hard_reset(&mut self, i: usize) {
        let now = self.now_ms();
        let faults = self.faults;
        self.radios[i].queued_air.clear();
        if let Some(mk) = self.radios[i].mk.as_mut() {
            mk.reboot(now, faults);
        }
        self.radios[i].connected = false;
        self.radios[i].inbox.clear();
        self.radios[i].held.clear();
    }

    fn handle(&mut self, i: usize, frame: &[u8]) {
        self.radios[i].sent.push(frame.to_vec());
        if frame.is_empty() {
            return;
        }
        let now = self.now_ms();
        if self.radios[i].settings.is_none() || self.radios[i].cli.is_some() {
            // A depot: every stock frame is unsupported (meshkeep-firmware depot.cpp).
            self.radios[i].reply(vec![resp::ERR, ERR_UNSUPPORTED]);
            return;
        }
        let is_mk = self.radios[i].mk.is_some();
        let faults = self.faults;
        if is_mk {
            let rx = self.radios[i]
                .mk
                .as_mut()
                .unwrap()
                .server_rx(now, frame, faults);
            if rx == Rx::Meshkeep {
                let (air, app) = self.radios[i].mk.as_mut().unwrap().pump(now);
                for f in app {
                    self.radios[i].deliver_at(f, now);
                }
                for raw in self.mk_air(i, now, air) {
                    self.air.push_back((i, raw));
                }
                self.pump_air(now);
                return;
            }
        }
        let act = stock_handle(&mut self.radios[i], frame, faults, now);
        if act.reboot {
            if let Some(s) = self.radios[i].settings_on_reboot.take() {
                self.radios[i].settings_on_open = Some(s);
            }
            self.hard_reset(i);
            return;
        }
        for raw in act.air {
            self.radios[i].transmitted.push(raw.clone());
            self.air.push_back((i, raw));
        }
        if is_mk {
            let (air, app) = self.radios[i].mk.as_mut().unwrap().pump(now);
            for f in app {
                self.radios[i].deliver_at(f, now);
            }
            for raw in self.mk_air(i, now, air) {
                self.air.push_back((i, raw));
            }
            // A stock contact sync on our companion must see no Meshkeep code.
        }
        self.pump_air(now);
    }

    /// A Meshkeep radio's packets: on air now, returned, or held in its
    /// queue while it has an air delay.
    fn mk_air(&mut self, i: usize, now: u64, air: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let r = &mut self.radios[i];
        let delay = r.mk.as_ref().map_or(0, |m| m.air_delay_ms);
        if delay == 0 {
            r.transmitted.extend(air.iter().cloned());
            return air;
        }
        let at = now.saturating_add(delay);
        r.queued_air.extend(air.into_iter().map(|raw| (at, raw)));
        Vec::new()
    }

    fn is_announcement(raw: &[u8]) -> bool {
        let Ok(p) = RawPacket::decode(raw) else {
            return false;
        };
        p.payload_type == PT_RAW_CUSTOM
            && matches!(link::peek(&p.payload), Ok(h) if h.kind == LinkKind::Announce)
    }

    fn pump_air(&mut self, now: u64) {
        let mut guard = 0usize;
        while let Some((from, raw)) = self.air.pop_front() {
            guard += 1;
            if guard > 100_000 {
                break;
            }
            if self.faults.drop_announcements && Self::is_announcement(&raw) {
                continue;
            }
            let Some(s) = self.radios.get(from).and_then(|r| r.settings) else {
                continue;
            };
            let mut new_air: Vec<(usize, Vec<u8>)> = Vec::new();
            for j in 0..self.radios.len() {
                let Some(rs) = self.radios[j].settings else {
                    continue;
                };
                if j == from
                    || self.radios[j].deaf
                    || rs.freq_khz != s.freq_khz
                    || rs.bw_hz != s.bw_hz
                    || rs.sf != s.sf
                {
                    continue;
                }
                if raw.len() + 3 <= 176 {
                    let mut f = vec![push::LOG_RX_DATA, SNR_X4, RSSI as u8];
                    f.extend_from_slice(&raw);
                    self.radios[j].deliver(f);
                }
                if self.radios[j].cli.is_some() {
                    let mut out = cli_receive(&mut self.radios[j], &raw, now);
                    for o in out.drain(..) {
                        self.radios[j].transmitted.push(o.clone());
                        new_air.push((j, o));
                    }
                } else if self.radios[j].mk.is_some() {
                    let (air, app) =
                        self.radios[j]
                            .mk
                            .as_mut()
                            .unwrap()
                            .on_raw(now, &raw, SNR_X4 as i8, RSSI);
                    for f in app {
                        self.radios[j].deliver(f);
                    }
                    for o in self.mk_air(j, now, air) {
                        new_air.push((j, o));
                    }
                    for o in receive_stock_paths(&mut self.radios[j], &raw) {
                        self.radios[j].transmitted.push(o.clone());
                        new_air.push((j, o));
                    }
                } else {
                    for o in receive(&mut self.radios[j], &raw) {
                        self.radios[j].transmitted.push(o.clone());
                        new_air.push((j, o));
                    }
                }
            }
            for e in new_air {
                self.air.push_back(e);
            }
        }
    }

    fn advance(&mut self, now: u64) {
        let mut air: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut app: Vec<(usize, Vec<u8>)> = Vec::new();
        for i in 0..self.radios.len() {
            let queued = core::mem::take(&mut self.radios[i].queued_air);
            for (at, raw) in queued {
                if at > now {
                    self.radios[i].queued_air.push((at, raw));
                    continue;
                }
                self.radios[i].transmitted.push(raw.clone());
                let (more, more_app) = self.radios[i].mk.as_mut().unwrap().sent(now, &raw);
                air.push((i, raw));
                for f in more_app {
                    app.push((i, f));
                }
                for o in self.mk_air(i, now, more) {
                    air.push((i, o));
                }
            }
            if let Some(cli) = self.radios[i].cli.as_mut()
                && let Some(dep) = cli.depot.as_mut()
            {
                let due = dep.next_deadline().is_none_or(|d| d <= now);
                if due {
                    let outs = dep.on_tick(now);
                    for raw in outs {
                        self.radios[i].transmitted.push(raw.clone());
                        air.push((i, raw));
                    }
                }
            }
            if self.radios[i].mk.is_some() && self.radios[i].settings.is_some() {
                let (ma, ma_app) = self.radios[i].mk.as_mut().unwrap().tick(now);
                for raw in self.mk_air(i, now, ma) {
                    air.push((i, raw));
                }
                for f in ma_app {
                    app.push((i, f));
                }
            }
        }
        for (i, f) in app {
            self.radios[i].deliver_at(f, now);
        }
        for r in &mut self.radios {
            let held = core::mem::take(&mut r.held);
            for (at, f) in held {
                if at <= now {
                    r.deliver(f);
                } else {
                    r.held.push((at, f));
                }
            }
        }
        for (i, raw) in air {
            self.air.push_back((i, raw));
        }
        self.pump_air(now);
    }

    fn cli_line(&mut self, i: usize, line: &str) {
        let now = self.now_ms();
        let r = &mut self.radios[i];
        let s = r.settings.unwrap();
        let mut transmit = None;
        let reply = {
            let cli = r.cli.as_mut().unwrap();
            cli.lines.push(line.to_string());
            match line {
                "get radio" => format!(
                    "> {}.{:03},{}.{:03},{},{}",
                    s.freq_khz / 1000,
                    s.freq_khz % 1000,
                    s.bw_hz / 1000,
                    s.bw_hz % 1000,
                    s.sf,
                    s.cr
                ),
                "get tx" => format!("> {}", s.tx_dbm),
                "get repeat" => format!("> {}", if cli.repeat { "on" } else { "off" }),
                "get public.key" => {
                    let h: String = r.pubkey.iter().map(|b| format!("{b:02x}")).collect();
                    format!("> {h}")
                }
                "get name" => format!("> {}", r.name),
                "ver" => "v1.0-fake (Build: 17 Dec 2026)".to_string(),
                "neighbors" if cli.neighbors.is_empty() => "-none-".to_string(),
                "neighbors" => cli
                    .neighbors
                    .iter()
                    .map(|n| {
                        format!(
                            "{}:5:20",
                            n.iter().map(|b| format!("{b:02X}")).collect::<String>()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                "stats-packets" => {
                    format!("{{\"recv\":{},\"sent\":{}}}", cli.recv, r.transmitted.len())
                }
                "stats-radio" => {
                    let us: u64 = r
                        .transmitted
                        .iter()
                        .map(|t| super::airtime_us(t.len()))
                        .sum();
                    format!(
                        "{{\"noise_floor\":-110,\"last_rssi\":-50,\"last_snr\":10.00,\"tx_air_secs\":{},\"rx_air_secs\":0}}",
                        us * if cli.air_scale == 0 {
                            100
                        } else {
                            cli.air_scale
                        } / 100
                            / 1_000_000
                    )
                }
                "advert" | "advert.zerohop" => {
                    let ts = 1_766_000_000 + r.transmitted.len() as u32;
                    transmit = Some(fake_advert(line == "advert", &r.pubkey, ts, 0x82, &r.name));
                    "OK - Advert sent".to_string()
                }
                _ => "Unknown command".to_string(),
            }
        };
        let cli = r.cli.as_mut().unwrap();
        cli.out.push_back(line.to_string());
        for (k, l) in reply.split('\n').enumerate() {
            cli.out.push_back(if k == 0 {
                format!("  -> {l}")
            } else {
                l.to_string()
            });
        }
        if let Some(w) = cli.waker.take() {
            w.wake();
        }
        if let Some(raw) = transmit {
            r.transmitted.push(raw.clone());
            self.air.push_back((i, raw));
        }
        self.pump_air(now);
    }
}

/// What a fake repeater build puts on air for a packet it heard: a depot's
/// announcements and replies, then the relay or forward a repeater with repeat
/// on makes. Path hashes are one byte, the first byte of the key.
fn cli_receive(r: &mut Radio, raw: &[u8], now: u64) -> Vec<Vec<u8>> {
    let pubkey = r.pubkey;
    let pk0 = pubkey[0];
    let cli = r.cli.as_mut().unwrap();
    cli.recv += 1;
    let Ok(p) = RawPacket::decode(raw) else {
        return Vec::new();
    };
    let flood = p.route != meshkeep_core::Route::Direct;
    let hops = p.path.hops();
    let hs = usize::from(p.path.hash_size());
    if !flood
        && hops > 0
        && p.payload_type != PT_TRACE
        && p.path.bytes()[..hs.min(p.path.bytes().len())] != pubkey[..hs.min(pubkey.len())]
    {
        return Vec::new();
    }
    let mut key = vec![p.payload_type];
    key.extend_from_slice(&p.payload);
    if !cli.seen.insert(key) && !cli.no_dedup {
        return Vec::new();
    }
    let mut out = Vec::new();
    if p.payload_type == PT_ADVERT
        && hops == 0
        && p.payload.len() > 100
        && p.payload[100] & 0x0f == 2
    {
        let mut n = [0u8; 4];
        n.copy_from_slice(&p.payload[..4]);
        cli.neighbors.push(n);
    }
    if let Some(dep) = cli.depot.as_mut() {
        let mut d = dep.on_raw(now, raw);
        out.append(&mut d);
    }
    if !cli.repeat || hs > 2 {
        return out;
    }
    if let meshkeep_core::Route::ScopedFlood { codes } = p.route
        && !cli
            .regions
            .iter()
            .any(|k| meshkeep_core::transport_code(k, p.payload_type, &p.payload) == codes[0])
    {
        return out;
    }
    let at = if raw[0] & 3 == 0 { 5 } else { 1 };
    if flood && hops < 63 {
        let mut f = raw[..at].to_vec();
        f.push(raw[at] + 1);
        f.extend_from_slice(&raw[at + 1..at + 1 + hops * hs]);
        f.extend_from_slice(&pubkey[..hs]);
        f.extend_from_slice(&raw[at + 1 + hops * hs..]);
        if cli.corrupt {
            let n = f.len() - 1;
            f[n] ^= 1;
        }
        out.push(f);
    } else if !flood && p.payload_type == PT_TRACE && hs == 1 && p.payload.len() > 9 {
        let hashes = &p.payload[9..];
        if hops < hashes.len() && hashes[hops] == pk0 {
            let mut f = raw[..at].to_vec();
            f.push(raw[at] + 1);
            f.extend_from_slice(&raw[at + 1..at + 1 + hops]);
            f.push(0x28);
            f.extend_from_slice(&raw[at + 1 + hops..]);
            out.push(f);
        }
    } else if !flood
        && hops > 0
        && p.payload_type != PT_TRACE
        && p.path.bytes()[..hs] == pubkey[..hs]
    {
        let mut f = raw[..at].to_vec();
        f.push(raw[at] - 1);
        f.extend_from_slice(&raw[at + 1 + hs..]);
        out.push(f);
    }
    out
}

/// Header, path and payload of a raw packet: (route type, payload type, path_len byte, payload).
fn split(raw: &[u8]) -> Option<(u8, u8, u8, &[u8])> {
    let h = *raw.first()?;
    let route = h & 3;
    let mut at = 1;
    if route == 0 || route == 3 {
        at += 4;
    }
    let pl = *raw.get(at)?;
    let hops = usize::from(pl & 63);
    let size = usize::from(pl >> 6) + 1;
    let payload = raw.get(at + 1 + hops * size..)?;
    Some((route, (h >> 2) & 15, pl, payload))
}

fn path_packet(
    r: &Radio,
    to: &[u8; 32],
    route: Route,
    outer_path: Path,
    payload_path: &Path,
    extra_type: u8,
    extra: &[u8],
) -> Vec<u8> {
    let shared = fake_shared_secret(to, &r.pubkey);
    let mut data = Vec::new();
    data.push(payload_path.path_len_byte());
    data.extend_from_slice(payload_path.bytes());
    if extra.is_empty() {
        data.push(0xFF);
        data.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        data.push(extra_type);
        data.extend_from_slice(extra);
    }
    let mut payload = Vec::new();
    payload.push(to[0]);
    payload.push(r.pubkey[0]);
    payload.extend_from_slice(&[shared[0] ^ 0x33, shared[1] ^ 0x44]);
    payload.extend_from_slice(&fake_xor(&shared, &data));
    RawPacket {
        route,
        payload_type: PT_PATH,
        path: outer_path,
        payload: heapless::Vec::from_slice(&payload).expect("path payload fits"),
    }
    .encode()
    .expect("path packet encodes")
    .to_vec()
}

/// Stock direct-message and PATH handling: a flood direct message returns a
/// flood PATH packet, and a received PATH packet updates the contact's path
/// and, if it came by flood, answers with a direct reciprocal path.
fn receive_stock_paths(r: &mut Radio, raw: &[u8]) -> Vec<Vec<u8>> {
    let Ok(p) = RawPacket::decode(raw) else {
        return Vec::new();
    };
    if p.payload_type != PT_TXT_MSG && p.payload_type != PT_PATH {
        return Vec::new();
    }
    let mut key = vec![p.payload_type];
    key.extend_from_slice(&p.payload);
    if !r.seen.insert(key) {
        return Vec::new();
    }
    let mut replies = Vec::new();
    if p.payload_type == PT_TXT_MSG && p.route == Route::Flood && p.payload.len() >= 2 {
        let dest = p.payload[0];
        let src = p.payload[1];
        if dest == r.pubkey[0]
            && let Some(c) = r.contacts.iter().find(|c| c.pubkey[0] == src).cloned()
        {
            replies.push(path_packet(
                r,
                &c.pubkey,
                Route::Flood,
                Path::empty(1),
                &p.path,
                3,
                &[0u8; 6],
            ));
        }
    } else if p.payload_type == PT_PATH && p.payload.len() >= 4 {
        let dest = p.payload[0];
        let src = p.payload[1];
        if dest == r.pubkey[0]
            && let Some(idx) = r.contacts.iter().position(|c| c.pubkey[0] == src)
        {
            let contact = r.contacts[idx].clone();
            let shared = fake_shared_secret(&contact.pubkey, &r.pubkey);
            let data = fake_xor(&shared, &p.payload[4..]);
            if let Some(path_len) = data.first().copied() {
                let hash_size = usize::from(path_len >> 6) + 1;
                let hops = usize::from(path_len & 0x3f);
                let n = hash_size * hops;
                if hash_size <= 3
                    && data.len() > n
                    && let Ok(learned) = Path::from_wire(path_len, &data[1..1 + n])
                {
                    r.contacts[idx].out_path_len = path_len;
                    r.contacts[idx].out_path = data[1..1 + n].to_vec();
                    let mut push = vec![0x81];
                    push.extend_from_slice(&contact.pubkey);
                    r.deliver(push);
                    if p.route == Route::Flood {
                        replies.push(path_packet(
                            r,
                            &contact.pubkey,
                            Route::Direct,
                            learned,
                            &p.path,
                            0xFF,
                            &[],
                        ));
                    }
                }
            }
        }
    }
    replies
}

fn receive(r: &mut Radio, raw: &[u8]) -> Vec<Vec<u8>> {
    let Some((route, ptype, pl, payload)) = split(raw) else {
        return Vec::new();
    };
    if ptype == PT_TXT_MSG || ptype == PT_PATH {
        return receive_stock_paths(r, raw);
    }
    let flood = route == 0 || route == 1;
    if ptype == PT_ADVERT && payload.len() >= 32 {
        let mut f = vec![push::ADVERT];
        f.extend_from_slice(&payload[..32]);
        r.deliver(f);
        return Vec::new();
    }
    if ptype == PT_TRACE && !flood && payload.len() > 9 {
        let hashes = &payload[9..];
        if usize::from(pl & 63) == hashes.len() {
            let mut f = vec![push::TRACE_DATA, 0, hashes.len() as u8, payload[8]];
            f.extend_from_slice(&payload[..8]);
            f.extend_from_slice(hashes);
            f.extend_from_slice(&vec![0x28; hashes.len()]);
            f.push(0x28);
            r.deliver(f);
        }
        return Vec::new();
    }
    if !flood && pl & 63 != 0 {
        return Vec::new();
    }
    if ptype == PT_GRP_DATA {
        for (slot, _, secret) in &r.channels {
            let keys = MemberKeys::derive(&ChannelSecret(*secret));
            if payload.first() != Some(&keys.channel_hash) {
                continue;
            }
            let Ok(record) = channel::open(&keys, payload) else {
                continue;
            };
            let mut f = vec![
                resp::CHANNEL_DATA_RECV,
                SNR_X4,
                0,
                0,
                *slot,
                if flood { pl } else { 0xFF },
            ];
            f.extend_from_slice(&channel::DATA_TYPE.to_le_bytes());
            f.push(record.len() as u8);
            f.extend_from_slice(&record);
            r.queue.push_back(f);
            r.deliver(vec![push::MSG_WAITING]);
            return Vec::new();
        }
    } else if ptype == PT_RAW_CUSTOM && !flood {
        let mut f = vec![push::RAW_DATA, SNR_X4, RSSI as u8, 0xFF];
        f.extend_from_slice(payload);
        r.deliver(f);
    }
    Vec::new()
}

/// A shared fake channel and its radios. Cloning shares the same channel.
#[derive(Clone, Default)]
pub struct FakeAir {
    state: Arc<Mutex<State>>,
}

impl FakeAir {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a radio, named as its bench file node, reporting `settings`.
    pub fn add(&self, name: &str, settings: FakeSettings) {
        self.add_with_key(name, settings, [0xAB; 32]);
    }

    /// Adds a stock companion with a chosen public key.
    pub fn add_with_key(&self, name: &str, settings: FakeSettings, pubkey: [u8; 32]) {
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            advert_name: name.to_string(),
            settings: Some(settings),
            pubkey,
            ..Radio::default()
        });
    }

    /// Adds our Meshkeep companion with a fixed seed for its RNGs and key.
    pub fn add_mkcompanion(&self, name: &str, settings: FakeSettings, seed: u8) {
        let pubkey = [seed; 32];
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            advert_name: name.to_string(),
            settings: Some(settings),
            pubkey,
            mk: Some(MkRadio::new(pubkey, u64::from(seed) << 8 | 0x18)),
            ..Radio::default()
        });
    }

    /// Sets the fake clock the radios run on and starts their background ticker.
    pub fn set_clock(&self, clock: FakeClock) {
        let mut st = self.state.lock().unwrap();
        st.clock = Some(clock);
        st.ticker_started = false;
    }

    /// Drops every announcement before any radio hears it.
    pub fn drop_announcements(&self) {
        self.state.lock().unwrap().faults.drop_announcements = true;
    }

    /// Queues two messages for every accepted Send.
    pub fn duplicate_messages(&self) {
        self.state.lock().unwrap().faults.duplicate_messages = true;
    }

    /// Applies `fault` to this Meshkeep radio's journal at its next reboot.
    pub fn fault_journal_on_reboot(&self, name: &str, fault: JournalFault) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i]
            .mk
            .as_mut()
            .expect("a Meshkeep radio")
            .journal_fault = Some(fault);
    }

    /// Makes STATUS report these fault bits and last error.
    pub fn set_status_faults(&self, name: &str, faults: u8, last_error: i32) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        let mk = st.radios[i].mk.as_mut().expect("a Meshkeep radio");
        mk.status_faults = faults;
        mk.status_last_error = last_error;
    }

    /// Gives this fake radio a serial line whose RTS can hardware-reset it.
    pub fn enable_rts_line(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].rts_line = true;
    }

    /// Makes this radio's RTS line a no-op: the pulse succeeds but nothing resets.
    pub fn make_rts_inert(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].rts_inert = true;
    }

    /// Makes this radio's port a native USB CDC device, where RTS resets nothing.
    pub fn enable_native_usb_cdc(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].native_usb_cdc = true;
    }

    /// Spaces the Meshkeep frames this radio pushes to the app by `gap_ms` each, so a
    /// command takes time and a reset can land inside it.
    pub fn push_gap_ms(&self, name: &str, gap_ms: u64) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].push_gap_ms = gap_ms;
    }

    /// Times this fake radio was reset over its serial RTS line.
    pub fn rts_resets(&self, name: &str) -> u32 {
        self.with(name, |r| r.rts_resets)
    }

    /// Leaks a Meshkeep code frame into a stock contact sync.
    pub fn leak_meshkeep(&self) {
        self.state.lock().unwrap().faults.leak_meshkeep = true;
    }

    /// Accepts CMD_RESET_PATH without clearing a learned path.
    pub fn ignore_reset_path(&self) {
        self.state.lock().unwrap().faults.ignore_reset_path = true;
    }

    /// Makes the two directions of a stock direct message differ in the payload.
    pub fn corrupt_direct(&self) {
        self.state.lock().unwrap().faults.corrupt_direct = true;
    }

    /// Makes the Meshkeep companion flood even with a learned path.
    pub fn flood_on_learned_path(&self) {
        self.state.lock().unwrap().faults.flood_on_learned_path = true;
    }

    /// Holds the Meshkeep radio `name`'s packets `ms` in its transmit queue,
    /// reporting each transmit when it leaves, so a reboot soon after a send
    /// loses them. Other radios are not delayed.
    pub fn delay_mk_air(&self, name: &str, ms: u64) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("radio");
        st.radios[i]
            .mk
            .as_mut()
            .expect("a Meshkeep radio")
            .air_delay_ms = ms;
    }

    /// Adds a repeater build on its CLI: a stock repeater, or with `depot` a Meshkeep depot that
    /// admits records of that channel and announces them. Its key is `[seed; 32]`. With `repeat`
    /// it relays floods and forwards direct packets and traces addressed to it.
    pub fn add_cli(
        &self,
        name: &str,
        settings: FakeSettings,
        seed: u8,
        repeat: bool,
        depot: Option<[u8; 16]>,
    ) {
        let keys = depot.map(|secret| {
            let mk = MemberKeys::derive(&ChannelSecret(secret));
            DepotChannelKeys::for_depot(&mk, DepotId([seed; 4]))
        });
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            advert_name: name.to_string(),
            settings: Some(settings),
            pubkey: [seed; 32],
            cli: Some(CliState {
                repeat,
                depot: keys.map(|k| FakeDepot::new(k, u64::from(seed) | 0xd0_0000)),
                ..CliState::default()
            }),
            ..Radio::default()
        });
    }

    /// Gives a repeater build the regions with these names (each starts with `#`).
    pub fn set_regions(&self, name: &str, regions: &[&str]) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").regions = regions
            .iter()
            .map(|r| meshkeep_core::identity::region_key(r).expect("region name"))
            .collect();
    }

    /// Makes a repeater build handle a repeated packet again.
    pub fn forget_duplicates(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").no_dedup = true;
    }

    /// Makes a repeater build report `percent` of its real transmit time.
    pub fn scale_reported_airtime(&self, name: &str, percent: u64) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").air_scale = percent;
    }

    /// Makes a repeater build flip a bit in each flood it relays.
    pub fn corrupt_relays(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").corrupt = true;
    }

    /// Every CLI line the host sent to this repeater build.
    pub fn cli_lines(&self, name: &str) -> Vec<String> {
        self.with(name, |r| {
            r.cli.as_ref().map(|c| c.lines.clone()).unwrap_or_default()
        })
    }

    /// Adds a Meshkeep depot: it answers every stock command as unsupported and hears nothing.
    pub fn add_depot(&self, name: &str) {
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            advert_name: name.to_string(),
            ..Radio::default()
        });
    }

    /// Makes a radio hear nothing on air.
    pub fn deafen(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].deaf = true;
    }

    fn with<R>(&self, name: &str, f: impl FnOnce(&Radio) -> R) -> R {
        let st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        f(&st.radios[i])
    }

    /// Every frame the host wrote to this radio.
    pub fn sent(&self, name: &str) -> Vec<Vec<u8>> {
        self.with(name, |r| r.sent.clone())
    }

    /// Every raw packet this radio put on air.
    pub fn transmitted(&self, name: &str) -> Vec<Vec<u8>> {
        self.with(name, |r| r.transmitted.clone())
    }

    /// How many times the host opened this radio.
    pub fn opens(&self, name: &str) -> u32 {
        self.with(name, |r| r.opens)
    }

    /// Changes what a radio reports, as if someone changed it from another app.
    pub fn set_settings(&self, name: &str, settings: FakeSettings) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].settings = Some(settings);
    }

    /// Makes this radio come back from its next reboot reporting `settings`
    /// when its link is next opened.
    pub fn set_settings_on_reboot(&self, name: &str, settings: FakeSettings) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].settings_on_reboot = Some(settings);
    }

    /// Starts a task that advances the fake radios whenever the fake clock moves.
    pub fn start_ticker(&self) {
        let (clock, spawn) = {
            let mut st = self.state.lock().unwrap();
            let spawn = !st.ticker_started && st.clock.is_some();
            if spawn {
                st.ticker_started = true;
            }
            (st.clock.clone(), spawn)
        };
        let Some(clock) = clock else {
            return;
        };
        if !spawn {
            return;
        }
        let state = self.state.clone();
        tokio::spawn(async move {
            loop {
                clock.sleep_ms(10).await;
                let now = clock.now_ms();
                if let Ok(mut st) = state.lock() {
                    st.advance(now);
                }
            }
        });
    }
}

/// The link to one fake radio. Dropping it disconnects the app.
pub struct FakeLink {
    state: Arc<Mutex<State>>,
    i: usize,
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap();
        let r = &mut st.radios[self.i];
        r.connected = false;
        r.inbox.clear();
        if let Some(mk) = r.mk.as_mut() {
            mk.session_end();
        }
    }
}

impl Transport for FakeLink {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.is_empty() {
            return Ok(());
        }
        self.state.lock().unwrap().handle(self.i, frame);
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        poll_fn(|cx| {
            let mut st = self.state.lock().unwrap();
            let r = &mut st.radios[self.i];
            match r.inbox.pop_front() {
                Some(f) => Poll::Ready(Ok(f)),
                None => {
                    r.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    async fn reset_pulse(&mut self, hold_ms: u64) -> io::Result<bool> {
        let (clock, enabled) = {
            let st = self.state.lock().unwrap();
            (st.clock.clone(), st.radios[self.i].rts_line)
        };
        if !enabled {
            return Ok(false);
        }
        if let Some(clock) = clock {
            clock.sleep_ms(hold_ms).await;
        }
        let mut st = self.state.lock().unwrap();
        if st.radios[self.i].rts_inert {
            return Ok(true);
        }
        st.hard_reset(self.i);
        st.radios[self.i].rts_resets += 1;
        Ok(true)
    }
}

impl Connector for FakeAir {
    type T = FakeLink;
    type Cli = FakeCliLink;
    fn set_fake_clock(&mut self, clock: FakeClock) {
        self.set_clock(clock);
    }
    fn has_rts(&self, node: &NodeSpec) -> bool {
        let st = self.state.lock().unwrap();
        st.index(&node.name)
            .is_some_and(|i| st.radios[i].rts_line && !st.radios[i].native_usb_cdc)
    }
    fn native_usb_cdc(&self, node: &NodeSpec) -> bool {
        let st = self.state.lock().unwrap();
        st.index(&node.name)
            .is_some_and(|i| st.radios[i].native_usb_cdc)
    }
    async fn open_cli(&mut self, node: &NodeSpec) -> io::Result<FakeCliLink> {
        self.start_ticker();
        let mut st = self.state.lock().unwrap();
        let now = st.now_ms();
        let faults = st.faults;
        let i = st
            .index(&node.name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such fake radio"))?;
        let r = &mut st.radios[i];
        r.opens += 1;
        if let Some(s) = r.settings_on_open.take() {
            r.settings = Some(s);
        }
        if let Some(mk) = r.mk.as_mut()
            && !mk.booted
        {
            mk.boot(now, faults);
        }
        r.cli
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not a repeater build"))?
            .out
            .clear();
        Ok(FakeCliLink {
            state: self.state.clone(),
            i,
        })
    }
    async fn open(&mut self, node: &NodeSpec) -> io::Result<FakeLink> {
        self.start_ticker();
        let mut st = self.state.lock().unwrap();
        let now = st.now_ms();
        let faults = st.faults;
        let i = st
            .index(&node.name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such fake radio"))?;
        let r = &mut st.radios[i];
        r.connected = true;
        r.inbox.clear();
        r.opens += 1;
        if let Some(s) = r.settings_on_open.take() {
            r.settings = Some(s);
        }
        if let Some(mk) = r.mk.as_mut()
            && !mk.booted
        {
            mk.boot(now, faults);
        }
        Ok(FakeLink {
            state: self.state.clone(),
            i,
        })
    }
}

/// The CLI link to one fake repeater build.
pub struct FakeCliLink {
    state: Arc<Mutex<State>>,
    i: usize,
}

impl CliLink for FakeCliLink {
    async fn send_line(&mut self, line: &str) -> io::Result<()> {
        self.state.lock().unwrap().cli_line(self.i, line);
        Ok(())
    }

    async fn recv_line(&mut self) -> io::Result<String> {
        poll_fn(|cx| {
            let mut st = self.state.lock().unwrap();
            let cli = st.radios[self.i].cli.as_mut().unwrap();
            match cli.out.pop_front() {
                Some(l) => Poll::Ready(Ok(l)),
                None => {
                    cli.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

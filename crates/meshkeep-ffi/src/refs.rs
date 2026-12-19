//! Per-channel client references (`MK_CLASS_REFS`, class 9) and the
//! metadata `ReportState` needs for outbox messages (D4).

use alloc::string::String;
use alloc::vec::Vec;

use meshkeep_core::outbox::OutboxState;
use meshkeep_core::{DepotId, MessageId, RecordKey};

use crate::MK_CLASS_REFS;

/// Most references kept for a channel.
const MAX_REFS: usize = 32;
const VERSION: u8 = 1;
const REF_LEN: usize = 12;
const ID_LEN: usize = 18;
const ENTRY_LEN: usize = REF_LEN + ID_LEN;

/// One client reference and the message it queued.
#[derive(Clone, Debug)]
pub struct RefEntry {
    pub reference: [u8; 12],
    pub id: MessageId,
    /// Last state reported for this message, while this boot knows it.
    pub state: Option<OutboxState>,
}

/// What `ReportState` and a repeated `Send` need to know about an outbox
/// message: the class 2 record carries this.
#[derive(Clone, Debug)]
pub struct MessageMeta {
    pub id: MessageId,
    pub sender_ts: u32,
    pub text: String,
}

/// Per-channel bookkeeping carried by the node beside one member.
#[derive(Default, Clone)]
pub struct Aux {
    pub hash: u8,
    /// Oldest first, at most [`MAX_REFS`].
    pub refs: Vec<RefEntry>,
    /// Outbox message metadata, as restored or seen in class 2 records.
    pub messages: Vec<MessageMeta>,
    /// Latest `CheckedAt` per depot.
    pub checked: Vec<(DepotId, Option<u32>)>,
    /// Depots currently showing "earlier messages on the depot".
    pub earlier: Vec<DepotId>,
    /// Depots currently showing "not storing".
    pub not_storing: Vec<DepotId>,
    /// The reference list changed and its record has not been queued yet.
    pub dirty: bool,
    /// References of refused sends, in the order their events were emitted.
    pub refused: Vec<[u8; 12]>,
}

impl Aux {
    pub fn new(hash: u8) -> Self {
        Self {
            hash,
            ..Self::default()
        }
    }

    pub fn find_ref(&self, reference: &[u8; 12]) -> Option<&RefEntry> {
        self.refs.iter().find(|e| e.reference == *reference)
    }

    pub fn ref_for_id(&self, id: &MessageId) -> [u8; 12] {
        self.refs
            .iter()
            .find(|e| e.id == *id)
            .map_or([0; 12], |e| e.reference)
    }

    pub fn add_ref(&mut self, reference: [u8; 12], id: MessageId) {
        self.refs.retain(|e| e.reference != reference);
        self.refs.push(RefEntry {
            reference,
            id,
            state: Some(OutboxState::Queued),
        });
        if self.refs.len() > MAX_REFS {
            let drop = self.refs.len() - MAX_REFS;
            self.refs.drain(..drop);
        }
    }

    pub fn set_ref_state(&mut self, id: &MessageId, state: OutboxState) {
        for e in &mut self.refs {
            if e.id == *id {
                e.state = Some(state);
            }
        }
    }

    pub fn upsert_message(&mut self, meta: MessageMeta) {
        if let Some(m) = self.messages.iter_mut().find(|m| m.id == meta.id) {
            *m = meta;
        } else {
            self.messages.push(meta);
        }
    }

    pub fn remove_message_key(&mut self, key: &RecordKey) {
        // Class 2 keys carry sender epoch, sequence and digest, not the
        // sender prefix.
        let mut epoch = [0u8; 2];
        epoch.copy_from_slice(&key.id[0..2]);
        let epoch = u16::from_le_bytes(epoch);
        let mut seq = [0u8; 4];
        seq.copy_from_slice(&key.id[2..6]);
        let sequence = u32::from_le_bytes(seq);
        let mut digest = [0u8; 8];
        digest.copy_from_slice(&key.id[6..14]);
        self.messages.retain(|m| {
            !(m.id.sender_epoch == epoch && m.id.sequence == sequence && m.id.digest == digest)
        });
    }

    pub fn set_checked(&mut self, depot: DepotId, unix: Option<u32>) {
        if let Some(e) = self.checked.iter_mut().find(|(d, _)| *d == depot) {
            e.1 = unix;
        } else {
            self.checked.push((depot, unix));
        }
    }

    pub fn set_earlier(&mut self, depot: DepotId, earlier: bool) {
        self.earlier.retain(|d| *d != depot);
        if earlier {
            self.earlier.push(depot);
        }
    }

    pub fn set_not_storing(&mut self, depot: DepotId, showing: bool) {
        self.not_storing.retain(|d| *d != depot);
        if showing {
            self.not_storing.push(depot);
        }
    }
}

/// Class 9 key: zeros with the channel hash in id byte 15.
pub fn record_key(hash: u8) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = MK_CLASS_REFS;
    k[16] = hash;
    k
}

/// Version 1, count, then `ref, id` each, oldest first.
pub fn encode(entries: &[RefEntry]) -> Vec<u8> {
    let n = entries.len().min(MAX_REFS);
    let mut v = Vec::with_capacity(2 + n * ENTRY_LEN);
    v.push(VERSION);
    v.push(n as u8);
    for e in &entries[..n] {
        v.extend_from_slice(&e.reference);
        put_id(&mut v, &e.id);
    }
    v
}

pub enum DecodeError {
    Newer,
    Invalid,
}

pub fn decode(value: &[u8]) -> Result<Vec<RefEntry>, DecodeError> {
    if value.len() < 2 {
        return Err(DecodeError::Invalid);
    }
    let version = value[0];
    if version > VERSION {
        return Err(DecodeError::Newer);
    }
    if version == 0 {
        return Err(DecodeError::Invalid);
    }
    let n = usize::from(value[1]);
    if n > MAX_REFS || value.len() != 2 + n * ENTRY_LEN {
        return Err(DecodeError::Invalid);
    }
    let mut out = Vec::with_capacity(n);
    let mut at = 2;
    for _ in 0..n {
        let mut reference = [0u8; 12];
        reference.copy_from_slice(&value[at..at + REF_LEN]);
        at += REF_LEN;
        let id = get_id(&value[at..at + ID_LEN]);
        at += ID_LEN;
        out.push(RefEntry {
            reference,
            id,
            state: None,
        });
    }
    Ok(out)
}

/// Reads the identity, timestamp and text from a class 2 outbox record.
/// Only the prefix is needed; the rest describes pieces and custody.
pub fn parse_message(value: &[u8]) -> Option<MessageMeta> {
    if value.len() < 26 {
        return None;
    }
    let version = value[0];
    if version == 0 || version > 2 {
        return None;
    }
    let id = get_id(&value[2..20]);
    let sender_ts = u32::from_le_bytes([value[20], value[21], value[22], value[23]]);
    let len = usize::from(u16::from_le_bytes([value[24], value[25]]));
    if value.len() < 26 + len {
        return None;
    }
    let text = core::str::from_utf8(&value[26..26 + len]).ok()?;
    Some(MessageMeta {
        id,
        sender_ts,
        text: String::from(text),
    })
}

fn put_id(v: &mut Vec<u8>, id: &MessageId) {
    v.extend_from_slice(&id.sender_prefix);
    v.extend_from_slice(&id.sender_epoch.to_le_bytes());
    v.extend_from_slice(&id.sequence.to_le_bytes());
    v.extend_from_slice(&id.digest);
}

fn get_id(b: &[u8]) -> MessageId {
    let mut sender_prefix = [0u8; 4];
    sender_prefix.copy_from_slice(&b[0..4]);
    let sender_epoch = u16::from_le_bytes([b[4], b[5]]);
    let sequence = u32::from_le_bytes([b[6], b[7], b[8], b[9]]);
    let mut digest = [0u8; 8];
    digest.copy_from_slice(&b[10..18]);
    MessageId {
        sender_prefix,
        sender_epoch,
        sequence,
        digest,
    }
}

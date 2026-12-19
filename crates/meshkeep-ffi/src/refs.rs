//! Per-channel client references (`MK_CLASS_REFS`, class 9) and the
//! metadata `ReportState` needs for outbox messages (D4).

use alloc::vec::Vec;

use meshkeep_core::outbox::OutboxState;
use meshkeep_core::{DepotId, MessageId};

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

/// Per-channel bookkeeping carried by the node beside one member.
#[derive(Default, Clone)]
pub struct Aux {
    pub hash: u8,
    /// Oldest first, at most [`MAX_REFS`].
    pub refs: Vec<RefEntry>,
    /// Latest `CheckedAt` per depot, learned from the member's events.
    pub checked: Vec<(DepotId, Option<u32>)>,
    /// The reference list changed and its record has not been queued yet.
    pub dirty: bool,
    /// Messages whose class 2 record must become durable before the updated
    /// reference list may be written.
    pub pending_ref_ids: Vec<MessageId>,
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
        if !self.pending_ref_ids.contains(&id) {
            self.pending_ref_ids.push(id);
        }
    }

    pub fn set_ref_state(&mut self, id: &MessageId, state: OutboxState) {
        for e in &mut self.refs {
            if e.id == *id {
                e.state = Some(state);
            }
        }
    }

    /// Notes that `id`'s own class 2 record is durable. True when no other
    /// new reference message still waits for its record.
    pub fn ref_message_durable(&mut self, id: &MessageId) -> bool {
        self.pending_ref_ids.retain(|p| p != id);
        self.pending_ref_ids.is_empty()
    }

    pub fn set_checked(&mut self, depot: DepotId, unix: Option<u32>) {
        if let Some(e) = self.checked.iter_mut().find(|(d, _)| *d == depot) {
            e.1 = unix;
        } else {
            self.checked.push((depot, unix));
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

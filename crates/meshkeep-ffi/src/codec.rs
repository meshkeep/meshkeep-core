//! Adapter between the node's member events and the core's `api` encodings.
//!
//! The core defines the byte layouts in `meshkeep_core::api`. The node still
//! emits format 1 events until it takes the member role, so this module maps
//! `MemberEvent` to `api::Event` and writes the format 1 layout.

use alloc::vec::Vec;

use meshkeep_core::api::{Event, FORMAT_1, MAX_TEXT};
use meshkeep_core::depot::DepotState;
use meshkeep_core::outbox::{OutboxState, Refusal};
use meshkeep_core::{MemberEvent, ReceiveSource};

pub use crate::MK_FORMAT as FORMAT;
use crate::{
    MK_EV_CHECKED_AT as EV_CHECKED_AT, MK_EV_DEPOT_NOT_STORING as EV_DEPOT_NOT_STORING,
    MK_EV_DEPOT_STATE as EV_DEPOT_STATE, MK_EV_DEPOT_STORING as EV_DEPOT_STORING,
    MK_EV_EARLIER_ON_DEPOT as EV_EARLIER_ON_DEPOT, MK_EV_GAP as EV_GAP, MK_EV_HEARD as EV_HEARD,
    MK_EV_INVITE_UPDATE as EV_INVITE_UPDATE, MK_EV_MESSAGE as EV_MESSAGE,
    MK_EV_QUEUED as EV_QUEUED, MK_EV_REFUSED as EV_REFUSED, MK_EV_STATE as EV_STATE,
    MK_EV_STORAGE_FAULT as EV_STORAGE_FAULT, MK_EV_STORAGE_RECOVERED as EV_STORAGE_RECOVERED,
};

fn put_id(out: &mut Vec<u8>, id: &meshkeep_core::MessageId) {
    out.extend_from_slice(&id.sender_prefix);
    out.extend_from_slice(&id.sender_epoch.to_le_bytes());
    out.extend_from_slice(&id.sequence.to_le_bytes());
    out.extend_from_slice(&id.digest);
}

fn put_text(out: &mut Vec<u8>, s: &str) {
    let mut n = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    out.extend_from_slice(&s.as_bytes()[..n]);
}

fn state_code(s: OutboxState) -> (u8, u8) {
    match s {
        OutboxState::Queued => (0, 0),
        OutboxState::Sent => (1, 0),
        OutboxState::Waiting => (2, 0),
        OutboxState::Checking => (3, 0),
        OutboxState::Held => (4, 0),
        OutboxState::Stored(n) => (5, n),
        OutboxState::Retired { expired } => (6, u8::from(expired)),
        OutboxState::Discarded => (7, 0),
    }
}

fn encode_v1(e: &Event) -> Vec<u8> {
    let mut v = Vec::with_capacity(32);
    v.push(FORMAT_1);
    match e {
        Event::Queued {
            id,
            sender_ts,
            text,
            ..
        } => {
            v.push(EV_QUEUED);
            put_id(&mut v, id);
            v.extend_from_slice(&sender_ts.to_le_bytes());
            put_text(&mut v, text);
        }
        Event::State { id, state, .. } => {
            v.push(EV_STATE);
            put_id(&mut v, id);
            let (code, arg) = state_code(*state);
            v.push(code);
            v.push(arg);
        }
        Event::Refused { reason, .. } => {
            v.push(EV_REFUSED);
            v.push(match reason {
                Refusal::TooLong => 0,
                Refusal::Full => 1,
                Refusal::StreamSpent => 2,
            });
        }
        Event::DepotNotStoring { depot, .. } => {
            v.push(EV_DEPOT_NOT_STORING);
            v.extend_from_slice(&depot.0);
        }
        Event::DepotStoring { depot, .. } => {
            v.push(EV_DEPOT_STORING);
            v.extend_from_slice(&depot.0);
        }
        Event::Heard {
            received, payload, ..
        } => {
            v.push(EV_HEARD);
            v.extend_from_slice(&received.to_le_bytes());
            v.extend_from_slice(payload);
        }
        Event::Message {
            id,
            sender_ts,
            source,
            rx,
            text,
            ..
        } => {
            v.push(EV_MESSAGE);
            put_id(&mut v, id);
            v.extend_from_slice(&sender_ts.to_le_bytes());
            v.push(match source {
                ReceiveSource::Live => 0,
                ReceiveSource::Depot => 1,
                ReceiveSource::CompanionQueue => 2,
            });
            match rx {
                Some(m) => {
                    v.push(1);
                    v.push(m.snr_x4 as u8);
                    v.push(m.rssi as u8);
                }
                None => v.extend_from_slice(&[0, 0, 0]),
            }
            put_text(&mut v, text);
        }
        Event::Gap {
            sender_prefix,
            epoch,
            sequence,
            ..
        } => {
            v.push(EV_GAP);
            v.extend_from_slice(sender_prefix);
            v.extend_from_slice(&epoch.to_le_bytes());
            v.extend_from_slice(&sequence.to_le_bytes());
        }
        Event::InviteUpdate {
            version,
            valid_until,
            depots,
            ..
        } => {
            v.push(EV_INVITE_UPDATE);
            v.extend_from_slice(&version.to_le_bytes());
            v.extend_from_slice(&valid_until.to_le_bytes());
            let n = depots.len().min(u8::MAX as usize);
            v.push(n as u8);
            for d in &depots[..n] {
                v.extend_from_slice(&d.0);
            }
        }
        Event::CheckedAt { depot, unix, .. } => {
            v.push(EV_CHECKED_AT);
            v.extend_from_slice(&depot.0);
            v.extend_from_slice(&unix.unwrap_or(0).to_le_bytes());
        }
        Event::StorageFault => v.push(EV_STORAGE_FAULT),
        Event::StorageRecovered => v.push(EV_STORAGE_RECOVERED),
        Event::DepotState { channel, state } => {
            v.push(EV_DEPOT_STATE);
            v.push(channel.unwrap_or(0));
            v.push(match state {
                DepotState::Running => 0,
                DepotState::Full => 1,
                DepotState::Stuck => 2,
            });
        }
        Event::EarlierOnDepot { depot, earlier, .. } => {
            v.push(EV_EARLIER_ON_DEPOT);
            v.extend_from_slice(&depot.0);
            v.push(u8::from(*earlier));
        }
        _ => {}
    }
    v
}

/// The event for a depot state change.
pub fn depot_state_event(channel_hash: u8, s: DepotState) -> Vec<u8> {
    encode_v1(&Event::DepotState {
        channel: Some(channel_hash),
        state: s,
    })
}

/// The encoded form of a member event, or `None` for one the C ABI does not
/// carry yet.
pub fn member_event(e: &MemberEvent) -> Option<Vec<u8>> {
    Some(encode_v1(&Event::from(e)))
}

#[cfg(test)]
pub fn encode_send(text: &str) -> Vec<u8> {
    meshkeep_core::api::Command::Send {
        channel: None,
        reference: [0; 12],
        text,
    }
    .encode(FORMAT)
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshkeep_core::MemberEvent;

    #[test]
    fn send_round_trips() {
        let b = encode_send("hello");
        match meshkeep_core::api::Command::decode(&b) {
            Ok(meshkeep_core::api::Command::Send { text, .. }) => assert_eq!(text, "hello"),
            _ => panic!("not a send"),
        }
    }

    #[test]
    fn newer_version_and_unknown_kind_are_refused() {
        use crate::node::code;
        use meshkeep_core::api::Command;
        let map = |b: &[u8]| Command::decode(b).map(|_| ()).map_err(|e| code(&e));
        assert_eq!(map(&[2, 1]).err(), Some(crate::MK_ERR_VERSION));
        assert_eq!(map(&[1, 1]).err(), Some(crate::MK_ERR_VERSION));
        assert_eq!(map(&[FORMAT, 99]).err(), Some(crate::MK_ERR_INPUT));
        assert_eq!(map(&[]).err(), Some(crate::MK_ERR_INPUT));
        assert_eq!(map(&[FORMAT, 2, 0]).err(), Some(crate::MK_ERR_INPUT));
    }

    #[test]
    fn earlier_on_depot_is_an_event() {
        let depot = meshkeep_core::DepotId([1, 2, 3, 4]);
        for (earlier, flag) in [(true, 1), (false, 0)] {
            let e = MemberEvent::EarlierOnDepot { depot, earlier };
            assert_eq!(
                member_event(&e),
                Some(alloc::vec![FORMAT, 14, 1, 2, 3, 4, flag])
            );
        }
    }
}

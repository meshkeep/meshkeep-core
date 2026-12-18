//! Byte encodings of commands and events across the ABI.
//!
//! Both start with a format version byte, then a kind byte; integers are
//! little-endian. Readers refuse a newer version and skip kinds they do not
//! know. These are hand-written until the core defines its own encodings.

use alloc::vec::Vec;

use meshkeep_core::depot::DepotState;
use meshkeep_core::outbox::{OutboxState, Refusal};
use meshkeep_core::{DepotId, MemberEvent, MessageId, ReceiveSource};

use crate::{MK_ERR_INPUT, MK_ERR_VERSION};

pub use crate::MK_FORMAT as FORMAT;
use crate::{
    MK_CMD_DISCARD as CMD_DISCARD, MK_CMD_FETCH_OLDER as CMD_FETCH_OLDER,
    MK_CMD_RETRY as CMD_RETRY, MK_CMD_SEND as CMD_SEND, MK_CMD_TRANSMITTED as CMD_TRANSMITTED,
    MK_EV_CHECKED_AT as EV_CHECKED_AT, MK_EV_DEPOT_NOT_STORING as EV_DEPOT_NOT_STORING,
    MK_EV_DEPOT_STATE as EV_DEPOT_STATE, MK_EV_DEPOT_STORING as EV_DEPOT_STORING,
    MK_EV_EARLIER_ON_DEPOT as EV_EARLIER_ON_DEPOT, MK_EV_GAP as EV_GAP, MK_EV_HEARD as EV_HEARD,
    MK_EV_INVITE_UPDATE as EV_INVITE_UPDATE, MK_EV_MESSAGE as EV_MESSAGE,
    MK_EV_QUEUED as EV_QUEUED, MK_EV_REFUSED as EV_REFUSED, MK_EV_STATE as EV_STATE,
    MK_EV_STORAGE_FAULT as EV_STORAGE_FAULT, MK_EV_STORAGE_RECOVERED as EV_STORAGE_RECOVERED,
};

/// A command from the user interface.
pub enum Command<'a> {
    Send(&'a str),
    Discard(MessageId),
    Retry(MessageId),
    FetchOlder(DepotId),
    /// The firmware confirms an outbox packet went on air.
    Transmitted(u32),
}

/// Longest text an event carries; the rest is cut at a character boundary.
const MAX_TEXT: usize = 600;

fn id_bytes(out: &mut Vec<u8>, id: &MessageId) {
    out.extend_from_slice(&id.sender_prefix);
    out.extend_from_slice(&id.sender_epoch.to_le_bytes());
    out.extend_from_slice(&id.sequence.to_le_bytes());
    out.extend_from_slice(&id.digest);
}

fn read_id(b: &[u8]) -> Option<MessageId> {
    if b.len() != 18 {
        return None;
    }
    let mut digest = [0u8; 8];
    digest.copy_from_slice(&b[10..18]);
    Some(MessageId {
        sender_prefix: [b[0], b[1], b[2], b[3]],
        sender_epoch: u16::from_le_bytes([b[4], b[5]]),
        sequence: u32::from_le_bytes([b[6], b[7], b[8], b[9]]),
        digest,
    })
}

fn text(out: &mut Vec<u8>, s: &str) {
    let mut n = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    out.extend_from_slice(&s.as_bytes()[..n]);
}

/// Parses a command. Errors are `MK_ERR_*` codes.
pub fn decode_command(b: &[u8]) -> Result<Command<'_>, i32> {
    let (&version, rest) = b.split_first().ok_or(MK_ERR_INPUT)?;
    // Any other tag is another encoding or a newer one of this.
    if version != FORMAT {
        return Err(MK_ERR_VERSION);
    }
    let (&kind, body) = rest.split_first().ok_or(MK_ERR_INPUT)?;
    match kind {
        CMD_SEND => core::str::from_utf8(body)
            .map(Command::Send)
            .map_err(|_| MK_ERR_INPUT),
        CMD_DISCARD => read_id(body).map(Command::Discard).ok_or(MK_ERR_INPUT),
        CMD_RETRY => read_id(body).map(Command::Retry).ok_or(MK_ERR_INPUT),
        CMD_FETCH_OLDER => match body {
            [a, b, c, d] => Ok(Command::FetchOlder(DepotId([*a, *b, *c, *d]))),
            _ => Err(MK_ERR_INPUT),
        },
        CMD_TRANSMITTED => match body {
            [a, b, c, d] => Ok(Command::Transmitted(u32::from_le_bytes([*a, *b, *c, *d]))),
            _ => Err(MK_ERR_INPUT),
        },
        _ => Err(MK_ERR_INPUT),
    }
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

fn start(kind: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(32);
    v.push(FORMAT);
    v.push(kind);
    v
}

/// The event for a depot state change.
pub fn depot_state_event(channel_hash: u8, s: DepotState) -> Vec<u8> {
    let mut v = start(EV_DEPOT_STATE);
    v.push(channel_hash);
    v.push(match s {
        DepotState::Running => 0,
        DepotState::Full => 1,
        DepotState::Stuck => 2,
    });
    v
}

/// The encoded form of a member event, or `None` for one the C ABI does not
/// carry yet.
pub fn member_event(e: &MemberEvent) -> Option<Vec<u8>> {
    Some(match e {
        MemberEvent::Queued {
            message,
            sender_ts,
            text: t,
        } => {
            let mut v = start(EV_QUEUED);
            id_bytes(&mut v, message);
            v.extend_from_slice(&sender_ts.to_le_bytes());
            text(&mut v, t);
            v
        }
        MemberEvent::State { message, state } => {
            let mut v = start(EV_STATE);
            id_bytes(&mut v, message);
            let (code, arg) = state_code(*state);
            v.push(code);
            v.push(arg);
            v
        }
        MemberEvent::Refused { reason } => {
            let mut v = start(EV_REFUSED);
            v.push(match reason {
                Refusal::TooLong => 0,
                Refusal::Full => 1,
                Refusal::StreamSpent => 2,
            });
            v
        }
        MemberEvent::DepotNotStoring { depot } => {
            let mut v = start(EV_DEPOT_NOT_STORING);
            v.extend_from_slice(&depot.0);
            v
        }
        MemberEvent::DepotStoring { depot } => {
            let mut v = start(EV_DEPOT_STORING);
            v.extend_from_slice(&depot.0);
            v
        }
        MemberEvent::Heard { payload, received } => {
            let mut v = start(EV_HEARD);
            v.extend_from_slice(&received.to_le_bytes());
            v.extend_from_slice(payload);
            v
        }
        MemberEvent::Message {
            id,
            sender_ts,
            text: t,
            source,
            rx,
        } => {
            let mut v = start(EV_MESSAGE);
            id_bytes(&mut v, id);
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
            text(&mut v, t);
            v
        }
        MemberEvent::Gap { stream, sequence } => {
            let mut v = start(EV_GAP);
            v.extend_from_slice(&stream.0);
            v.extend_from_slice(&stream.1.to_le_bytes());
            v.extend_from_slice(&sequence.to_le_bytes());
            v
        }
        MemberEvent::InviteUpdate(u) => {
            let mut v = start(EV_INVITE_UPDATE);
            v.extend_from_slice(&u.invite_version.to_le_bytes());
            v.extend_from_slice(&u.valid_until.to_le_bytes());
            v.push(u.depots.len() as u8);
            for d in &u.depots {
                v.extend_from_slice(&d.0);
            }
            v
        }
        MemberEvent::CheckedAt { depot, unix } => {
            let mut v = start(EV_CHECKED_AT);
            v.extend_from_slice(&depot.0);
            v.extend_from_slice(&unix.unwrap_or(0).to_le_bytes());
            v
        }
        MemberEvent::StorageFault => start(EV_STORAGE_FAULT),
        MemberEvent::StorageRecovered => start(EV_STORAGE_RECOVERED),
        MemberEvent::EarlierOnDepot { depot, earlier } => {
            let mut v = start(EV_EARLIER_ON_DEPOT);
            v.extend_from_slice(&depot.0);
            v.push(u8::from(*earlier));
            v
        }
    })
}

#[cfg(test)]
pub fn encode_send(text: &str) -> Vec<u8> {
    let mut v = alloc::vec![FORMAT, CMD_SEND];
    v.extend_from_slice(text.as_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_round_trips() {
        let b = encode_send("hello");
        match decode_command(&b) {
            Ok(Command::Send(t)) => assert_eq!(t, "hello"),
            _ => panic!("not a send"),
        }
    }

    #[test]
    fn newer_version_and_unknown_kind_are_refused() {
        assert_eq!(decode_command(&[2, CMD_SEND]).err(), Some(MK_ERR_VERSION));
        // The core's future postcard encodings start at 1.
        assert_eq!(decode_command(&[1, CMD_SEND]).err(), Some(MK_ERR_VERSION));
        assert_eq!(decode_command(&[FORMAT, 99]).err(), Some(MK_ERR_INPUT));
        assert_eq!(decode_command(&[]).err(), Some(MK_ERR_INPUT));
        assert_eq!(
            decode_command(&[FORMAT, CMD_DISCARD, 0]).err(),
            Some(MK_ERR_INPUT)
        );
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

    #[test]
    fn long_text_is_cut_on_a_character() {
        let s: alloc::string::String = core::iter::repeat_n('\u{e9}', 400).collect();
        let mut v = Vec::new();
        text(&mut v, &s);
        assert!(v.len() <= MAX_TEXT);
        assert!(core::str::from_utf8(&v).is_ok());
    }
}

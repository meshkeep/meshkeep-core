//! Adapter between the node's member events and the core's `api` encodings.
//!
//! The core defines both formats in `meshkeep_core::api`. The node still
//! emits format 1 events until it takes the member role, so this module maps
//! `MemberEvent` to `api::Event` and asks `api` for the format 1 bytes.

use alloc::vec::Vec;

use meshkeep_core::MemberEvent;
use meshkeep_core::api::{Event, FORMAT_1};
use meshkeep_core::depot::DepotState;

pub use crate::MK_FORMAT as FORMAT;

/// The event for a depot state change.
pub fn depot_state_event(channel_hash: u8, s: DepotState) -> Vec<u8> {
    Event::DepotState {
        channel: Some(channel_hash),
        state: s,
    }
    .encode_at(FORMAT_1)
    .expect("DepotState has a format 1 layout")
}

/// The encoded form of a member event, or `None` for one the C ABI does not
/// carry in format 1.
pub fn member_event(e: &MemberEvent) -> Option<Vec<u8>> {
    Event::from(e).encode_at(FORMAT_1).ok()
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

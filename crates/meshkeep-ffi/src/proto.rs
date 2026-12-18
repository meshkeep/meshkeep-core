//! The node as the companion sub-protocol server's backend: what `HELLO`,
//! `DEPOT_INFO` and the depot ops read and change. No decisions here.

use alloc::vec::Vec;

use meshkeep_core::Now;
use meshkeep_core::proto::{Backend, ChannelRead, DepotInfo, HelloInfo};
use rand_core::RngCore;

use crate::node::Node;
use crate::{MK_CAP_DEPOT, MK_CAP_MEMBER_SYNC, MK_CAP_OUTBOX, codec, mk_abi_version};

/// Capability bits of a node with these roles.
pub fn capabilities(roles: u8) -> u64 {
    let mut caps = 0;
    if roles & 1 != 0 {
        caps |= MK_CAP_OUTBOX | MK_CAP_MEMBER_SYNC;
    }
    if roles & 2 != 0 {
        caps |= MK_CAP_DEPOT;
    }
    caps
}

impl<R: RngCore> Node<R> {
    /// Bit 0: the member's storage fault.
    pub fn faults(&self) -> u8 {
        u8::from(self.member_status().is_some_and(|m| m.storage_fault))
    }
}

impl<R: RngCore> Backend for Node<R> {
    fn hello(&self) -> HelloInfo {
        // The event journal and the Meshkeep clock come with #75: until then
        // the journal reads as empty and the clock as unset.
        HelloInfo {
            abi_version: mk_abi_version(),
            capabilities: capabilities(self.roles()),
            command_version: codec::FORMAT,
            event_version: codec::FORMAT,
            roles: self.roles(),
            faults: self.faults(),
            clock: 0,
            journal_id: 0,
            first_sequence: 0,
            next_sequence: 0,
        }
    }

    fn depot_info(&self) -> DepotInfo {
        let d = self.depot_summary();
        DepotInfo {
            channels: self.depot_count(),
            store_state: d.state,
            store_bytes: d.store_bytes,
            store_used: d.store_used,
            running_s: d.running_s,
            faults: self.faults(),
        }
    }

    fn configure(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        // The server takes the depot kinds only.
        Node::configure_depot(self, now, kind, bytes)
    }

    fn depot_channel(&self, index: u8) -> Option<ChannelRead> {
        let i = Node::depot_channel(self, index)?;
        Some(ChannelRead {
            hash: i.hash,
            depot_id: i.id,
            epoch: i.epoch,
            held: i.held,
            oldest_s: i.oldest_s,
            path_count: i.path_count,
            digest: i.digest,
        })
    }

    fn depot_announcements(&self, index: u8, out: &mut Vec<u8>) {
        if let Some(log) = Node::depot_announcements(self, index) {
            out.push(log.len() as u8);
            for a in &log {
                out.extend_from_slice(&a.depot_time.to_le_bytes());
                out.extend_from_slice(&[a.kind, a.where_, a.prefixes]);
            }
        }
    }
}

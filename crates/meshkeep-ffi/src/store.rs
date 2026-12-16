//! One depot log shared by every channel of the depot.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use meshkeep_core::depot::store::{
    Dropped, Fault, MemStore, Raised, Recovery, Slot, Store, StoreError,
};
use meshkeep_core::time::Millis;
use meshkeep_core::types::{PacketHash, Path, Prefix, StoreEpoch};

/// A handle to the shared log. Each channel's depot holds one.
#[derive(Clone)]
pub struct Shared(pub Rc<RefCell<MemStore>>);

impl Store for Shared {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.0.borrow_mut().add_channel(slot, epoch)
    }
    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.0.borrow_mut().remove_channel(slot)
    }
    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        self.0.borrow_mut().reset_epoch(slot, epoch)
    }
    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        self.0.borrow().epoch(slot)
    }
    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        self.0.borrow_mut().contains(slot, hash)
    }
    fn append(
        &mut self,
        slot: Slot,
        hash: PacketHash,
        payload: &[u8],
        path: &Path,
        now: Millis,
    ) -> Result<u32, StoreError> {
        self.0.borrow_mut().append(slot, hash, payload, path, now)
    }
    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError> {
        self.0.borrow_mut().get_by_prefix(slot, prefix, buf)
    }
    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError> {
        self.0.borrow_mut().list_since(slot, since, max)
    }
    fn newest_index(&self, slot: Slot) -> u32 {
        self.0.borrow().newest_index(slot)
    }
    fn held(&self, slot: Slot) -> u32 {
        self.0.borrow().held(slot)
    }
    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        self.0.borrow().oldest_arrival(slot)
    }
    fn fingerprint(&self, slot: Slot) -> u32 {
        self.0.borrow().fingerprint(slot)
    }
    fn is_full(&self, slot: Slot) -> bool {
        self.0.borrow().is_full(slot)
    }
    fn usage_permille(&self) -> u16 {
        self.0.borrow().usage_permille()
    }
    fn drain_evictions(&mut self) -> Vec<Dropped> {
        self.0.borrow_mut().drain_evictions()
    }
    fn send_ceiling(&self, slot: Slot) -> u32 {
        self.0.borrow().send_ceiling(slot)
    }
    fn restart_point(&self) -> u32 {
        self.0.borrow().restart_point()
    }
    fn time_ceiling(&self) -> u32 {
        self.0.borrow().time_ceiling()
    }
    fn raise_ceilings(&mut self, time: bool, slot: Option<Slot>) -> Result<Raised, StoreError> {
        self.0.borrow_mut().raise_ceilings(time, slot)
    }
    fn fault(&self) -> Option<Fault> {
        self.0.borrow().fault()
    }
    fn recover(&mut self) -> Result<Recovery, StoreError> {
        self.0.borrow_mut().recover()
    }
}

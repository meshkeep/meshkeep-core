//! One depot log shared by every channel of the depot.
//!
//! On the platform's block device ([`CStorage`] under the core's `BlockStore`)
//! when it gives read, program, erase and sync callbacks; in RAM (`MemStore`)
//! when it gives only a geometry.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ffi::c_void;

use meshkeep_core::depot::blockstore::{
    BlockStore, CeilingCopies, Geometry, Storage, StorageError,
};
use meshkeep_core::depot::store::{
    Dropped, Fault, MemStore, Raised, Recovery, Slot, Store, StoreError,
};
use meshkeep_core::time::Millis;
use meshkeep_core::types::{PacketHash, Path, Prefix, StoreEpoch};

use crate::rt::PlatformRng;

pub type ReadFn = unsafe extern "C" fn(*mut c_void, u32, u32, *mut u8, usize) -> i32;
pub type ProgFn = unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, usize) -> i32;
pub type EraseFn = unsafe extern "C" fn(*mut c_void, u32) -> i32;
pub type SyncFn = unsafe extern "C" fn(*mut c_void) -> i32;
pub type BlankFn = unsafe extern "C" fn(*mut c_void, u32, u32, u32) -> i32;

/// The platform's block device, through the `mk_storage_ops` callbacks.
/// Copied at `mk_init`, so the platform's struct need not outlive the call.
pub struct CStorage {
    pub ctx: *mut c_void,
    pub geo: Geometry,
    pub read: ReadFn,
    pub prog: ProgFn,
    pub erase: EraseFn,
    pub sync: SyncFn,
    pub blank: Option<BlankFn>,
}

fn status(r: i32) -> Result<(), StorageError> {
    if r == 0 { Ok(()) } else { Err(StorageError) }
}

impl Storage for CStorage {
    fn geometry(&self) -> Geometry {
        self.geo
    }
    fn read(&mut self, block: u32, off: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        if buf.is_empty() {
            return Ok(());
        }
        // SAFETY: the platform's callback, given a valid buffer and length.
        status(unsafe { (self.read)(self.ctx, block, off, buf.as_mut_ptr(), buf.len()) })
    }
    /// The platform's `blank` if it has one; else a range is blank when it
    /// reads as erased, all 0xFF, which is exact on NOR flash.
    fn blank(&mut self, block: u32, off: u32, len: u32) -> Result<bool, StorageError> {
        if let Some(f) = self.blank {
            // SAFETY: the platform's callback.
            let r = unsafe { f(self.ctx, block, off, len) };
            return if r < 0 { Err(StorageError) } else { Ok(r != 0) };
        }
        let mut buf = [0u8; 64];
        let mut at = off;
        let end = off + len;
        while at < end {
            let n = (end - at).min(buf.len() as u32) as usize;
            self.read(block, at, &mut buf[..n])?;
            if buf[..n].iter().any(|&b| b != 0xff) {
                return Ok(false);
            }
            at += n as u32;
        }
        Ok(true)
    }
    fn prog(&mut self, block: u32, off: u32, data: &[u8]) -> Result<(), StorageError> {
        // SAFETY: the platform's callback, given a valid buffer and length.
        status(unsafe { (self.prog)(self.ctx, block, off, data.as_ptr(), data.len()) })
    }
    fn erase(&mut self, block: u32) -> Result<(), StorageError> {
        // SAFETY: the platform's callback.
        status(unsafe { (self.erase)(self.ctx, block) })
    }
    fn sync(&mut self) -> Result<(), StorageError> {
        // SAFETY: the platform's callback.
        status(unsafe { (self.sync)(self.ctx) })
    }
}

/// The platform's keyed ceiling copies, through the `mk_ceiling_ops` callbacks.
pub struct CCeilings {
    pub ctx: *mut c_void,
    pub time: unsafe extern "C" fn(*mut c_void) -> u32,
    pub send: unsafe extern "C" fn(*mut c_void, u8, u16) -> u32,
    pub save: unsafe extern "C" fn(*mut c_void, u32, u8, u8, u16, u32) -> i32,
}

impl CeilingCopies for CCeilings {
    fn time(&mut self) -> u32 {
        // SAFETY: the platform's callback.
        unsafe { (self.time)(self.ctx) }
    }
    fn send(&mut self, slot: Slot, epoch: StoreEpoch) -> u32 {
        // SAFETY: the platform's callback.
        unsafe { (self.send)(self.ctx, slot, epoch.0) }
    }
    fn save(
        &mut self,
        time: u32,
        send: Option<(Slot, StoreEpoch, u32)>,
    ) -> Result<(), StorageError> {
        let (has, slot, epoch, ceiling) = match send {
            Some((s, e, v)) => (1, s, e.0, v),
            None => (0, 0, 0, 0),
        };
        // SAFETY: the platform's callback.
        status(unsafe { (self.save)(self.ctx, time, has, slot, epoch, ceiling) })
    }
}

/// The depot log: on the device, or in RAM.
pub enum Log {
    Mem(MemStore),
    Block(Box<BlockStore<CStorage, PlatformRng>>),
}

macro_rules! each {
    ($s:expr, $l:ident => $e:expr) => {
        match $s {
            Log::Mem($l) => $e,
            Log::Block($l) => $e,
        }
    };
}

impl Log {
    /// Bytes of log space.
    pub fn capacity_bytes(&self) -> u32 {
        match self {
            Log::Mem(m) => m.capacity_bytes(),
            Log::Block(b) => {
                let g = b.device().geometry();
                g.block_count.saturating_mul(g.block_size)
            }
        }
    }

    /// Bytes in live segments.
    pub fn live_bytes(&self) -> u32 {
        match self {
            Log::Mem(m) => m.live_bytes(),
            Log::Block(b) => b
                .live_segments()
                .saturating_mul(b.device().geometry().block_size),
        }
    }
}

impl Store for Log {
    fn add_channel(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        each!(self, l => l.add_channel(slot, epoch))
    }
    fn remove_channel(&mut self, slot: Slot) -> Result<(), StoreError> {
        each!(self, l => l.remove_channel(slot))
    }
    fn reset_epoch(&mut self, slot: Slot, epoch: StoreEpoch) -> Result<(), StoreError> {
        each!(self, l => l.reset_epoch(slot, epoch))
    }
    fn epoch(&self, slot: Slot) -> Option<StoreEpoch> {
        each!(self, l => l.epoch(slot))
    }
    fn contains(&mut self, slot: Slot, hash: &PacketHash) -> Result<bool, StoreError> {
        each!(self, l => l.contains(slot, hash))
    }
    fn append(
        &mut self,
        slot: Slot,
        hash: PacketHash,
        payload: &[u8],
        path: &Path,
        now: Millis,
    ) -> Result<u32, StoreError> {
        each!(self, l => l.append(slot, hash, payload, path, now))
    }
    fn get_by_prefix(
        &mut self,
        slot: Slot,
        prefix: &Prefix,
        buf: &mut [u8],
    ) -> Result<Option<usize>, StoreError> {
        each!(self, l => l.get_by_prefix(slot, prefix, buf))
    }
    fn list_since(
        &mut self,
        slot: Slot,
        since: u32,
        max: u8,
    ) -> Result<(Vec<(u32, Prefix)>, bool), StoreError> {
        each!(self, l => l.list_since(slot, since, max))
    }
    fn newest_index(&self, slot: Slot) -> u32 {
        each!(self, l => l.newest_index(slot))
    }
    fn held(&self, slot: Slot) -> u32 {
        each!(self, l => l.held(slot))
    }
    fn oldest_arrival(&self, slot: Slot) -> Option<Millis> {
        each!(self, l => l.oldest_arrival(slot))
    }
    fn fingerprint(&self, slot: Slot) -> u32 {
        each!(self, l => l.fingerprint(slot))
    }
    fn is_full(&self, slot: Slot) -> bool {
        each!(self, l => l.is_full(slot))
    }
    fn usage_permille(&self) -> u16 {
        each!(self, l => l.usage_permille())
    }
    fn drain_evictions(&mut self) -> Vec<Dropped> {
        each!(self, l => l.drain_evictions())
    }
    fn send_ceiling(&self, slot: Slot) -> u32 {
        each!(self, l => l.send_ceiling(slot))
    }
    fn restart_point(&self) -> u32 {
        each!(self, l => l.restart_point())
    }
    fn time_ceiling(&self) -> u32 {
        each!(self, l => l.time_ceiling())
    }
    fn raise_ceilings(&mut self, time: bool, slot: Option<Slot>) -> Result<Raised, StoreError> {
        each!(self, l => l.raise_ceilings(time, slot))
    }
    fn fault(&self) -> Option<Fault> {
        each!(self, l => l.fault())
    }
    fn recover(&mut self) -> Result<Recovery, StoreError> {
        each!(self, l => l.recover())
    }
}

/// A handle to the shared log. Each channel's depot holds one.
#[derive(Clone)]
pub struct Shared(pub Rc<RefCell<Log>>);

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

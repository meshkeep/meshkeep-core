//! The C store adapter for the event journal: the four `mk_journal_ops`
//! callbacks over the two files, as the core's `JournalStore`
//! (`meshkeep-spec docs/companion-protocol.md`, "Journal format").

use core::ffi::c_void;

use meshkeep_core::proto::journal::JournalStore;

pub type LenFn = unsafe extern "C" fn(*mut c_void, u8) -> i32;
pub type ReadFn = unsafe extern "C" fn(*mut c_void, u8, u32, *mut u8, usize) -> i32;
pub type AppendFn = unsafe extern "C" fn(*mut c_void, u8, *const u8, usize) -> i32;
pub type ResetFn = unsafe extern "C" fn(*mut c_void, u8) -> i32;

/// The platform's two journal files, through the `mk_journal_ops` callbacks.
/// Copied at `mk_init`, so the platform's struct need not outlive the call.
pub struct CJournal {
    pub ctx: *mut c_void,
    pub len: LenFn,
    pub read: ReadFn,
    pub append: AppendFn,
    pub reset: ResetFn,
}

impl JournalStore for CJournal {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        // SAFETY: the platform's callback.
        let r = unsafe { (self.len)(self.ctx, file) };
        if r < 0 { Err(()) } else { Ok(r as u32) }
    }

    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        if buf.is_empty() {
            return Ok(());
        }
        // SAFETY: the platform's callback, given a valid buffer and length.
        let r = unsafe { (self.read)(self.ctx, file, off, buf.as_mut_ptr(), buf.len()) };
        if r == 0 { Ok(()) } else { Err(()) }
    }

    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        // SAFETY: the platform's callback, given a valid buffer and length.
        let r = unsafe { (self.append)(self.ctx, file, bytes.as_ptr(), bytes.len()) };
        if r == 0 { Ok(()) } else { Err(()) }
    }

    fn reset(&mut self, file: u8) -> Result<(), ()> {
        // SAFETY: the platform's callback.
        let r = unsafe { (self.reset)(self.ctx, file) };
        if r == 0 { Ok(()) } else { Err(()) }
    }
}

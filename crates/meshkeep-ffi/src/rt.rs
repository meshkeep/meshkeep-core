//! Runtime glue: the platform hooks, the global allocator, the panic
//! handler and the random source. One instance per image, single-threaded.

// The allocator is installed only in the abort build; see lib.rs.
#![cfg_attr(not(all(panic = "abort", not(test))), allow(dead_code))]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ffi::{c_char, c_void};
use core::fmt::Write;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};

use rand_core::{CryptoRng, Error as RandError, RngCore};

pub type RandomFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize);
pub type AllocFn = unsafe extern "C" fn(*mut c_void, usize, usize) -> *mut c_void;
pub type FreeFn = unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize);
pub type ReallocFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize, usize) -> *mut c_void;
pub type LogFn = unsafe extern "C" fn(*mut c_void, u8, *const c_char, usize);
pub type PanicFn = unsafe extern "C" fn(*mut c_void, *const c_char, usize);

/// The hooks the host gave `mk_init`, copied.
#[derive(Clone, Copy)]
pub struct Hooks {
    pub ctx: *mut c_void,
    pub random: Option<RandomFn>,
    pub alloc: Option<AllocFn>,
    pub free: Option<FreeFn>,
    pub realloc: Option<ReallocFn>,
    pub log: Option<LogFn>,
    pub panic: Option<PanicFn>,
}

const NO_HOOKS: Hooks = Hooks {
    ctx: core::ptr::null_mut(),
    random: None,
    alloc: None,
    free: None,
    realloc: None,
    log: None,
    panic: None,
};

/// A cell for state touched only from the one thread that calls the ABI.
pub struct Racy<T>(UnsafeCell<T>);

// SAFETY: the ABI contract is a single owner thread; nothing here is shared.
unsafe impl<T> Sync for Racy<T> {}

impl<T> Racy<T> {
    pub const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }
    pub fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Room for one value. Unlike `Option<T>`, empty is all zero bytes, so a
/// static `Slot` is zero-filled at boot instead of copied from flash.
pub struct Slot<T> {
    live: bool,
    v: MaybeUninit<T>,
}

impl<T> Slot<T> {
    pub const fn empty() -> Self {
        Self {
            live: false,
            v: MaybeUninit::zeroed(),
        }
    }

    /// Drops the value, if any.
    pub fn clear(&mut self) {
        if self.live {
            self.live = false;
            // SAFETY: `live` was set, so `v` holds a value, dropped once.
            unsafe { self.v.assume_init_drop() };
        }
    }

    /// Drops any value, then stores `v`.
    pub fn insert(&mut self, v: T) -> &mut T {
        self.clear();
        let r = self.v.write(v);
        self.live = true;
        r
    }

    pub fn get_mut(&mut self) -> Option<&mut T> {
        // SAFETY: `live` is set only while `v` holds a value.
        self.live.then(|| unsafe { self.v.assume_init_mut() })
    }
}

static HOOKS: Racy<Hooks> = Racy::new(NO_HOOKS);
static BUDGET: AtomicUsize = AtomicUsize::new(0);
static USED: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

pub fn set_hooks(h: Hooks, budget: usize) {
    // SAFETY: single-threaded contract, see `Racy`.
    unsafe { *HOOKS.get() = h };
    BUDGET.store(budget, Ordering::Relaxed);
    USED.store(0, Ordering::Relaxed);
    PEAK.store(0, Ordering::Relaxed);
}

fn hooks() -> Hooks {
    // SAFETY: single-threaded contract, see `Racy`.
    unsafe { *HOOKS.get() }
}

/// Bytes held now, the most held at once, and the budget (0 is none).
pub fn heap() -> (usize, usize, usize) {
    (
        USED.load(Ordering::Relaxed),
        PEAK.load(Ordering::Relaxed),
        BUDGET.load(Ordering::Relaxed),
    )
}

/// Calls the platform log with one plain-ASCII line.
pub fn log(level: u8, args: core::fmt::Arguments<'_>) {
    let h = hooks();
    let Some(f) = h.log else { return };
    let mut s = heapless::String::<120>::new();
    let _ = s.write_fmt(args);
    // SAFETY: the host gave this hook; the buffer is valid for its length.
    unsafe { f(h.ctx, level, s.as_ptr().cast(), s.len()) };
}

/// The platform's hardware random source as a core RNG.
pub struct PlatformRng;

impl RngCore for PlatformRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let h = hooks();
        if let Some(f) = h.random {
            // SAFETY: the host gave this hook; the buffer is valid.
            unsafe { f(h.ctx, dest.as_mut_ptr(), dest.len()) };
        } else {
            panic!("no random hook");
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for PlatformRng {}

/// Rust's heap, on the platform's allocator, within the budget.
pub struct PlatformAlloc;

// SAFETY: forwards to the platform allocator, which must honour size and
// alignment; failure is reported as null.
unsafe impl GlobalAlloc for PlatformAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let h = hooks();
        let Some(f) = h.alloc else {
            return core::ptr::null_mut();
        };
        let budget = BUDGET.load(Ordering::Relaxed);
        let used = USED.load(Ordering::Relaxed);
        if budget != 0 && used.saturating_add(l.size()) > budget {
            return core::ptr::null_mut();
        }
        // SAFETY: the host gave this hook.
        let p = unsafe { f(h.ctx, l.size(), l.align()) } as *mut u8;
        if !p.is_null() {
            let now = USED.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            // Load and store, not `fetch_max`: Espressif's LLVM (Rust 1.93)
            // drops a branch label when it expands an atomic max on Xtensa
            // ("Undefined temporary symbol"). One thread calls the ABI.
            if now > PEAK.load(Ordering::Relaxed) {
                PEAK.store(now, Ordering::Relaxed);
            }
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let h = hooks();
        if let Some(f) = h.free {
            USED.fetch_sub(l.size(), Ordering::Relaxed);
            // SAFETY: `p` came from the matching alloc hook.
            unsafe { f(h.ctx, p as *mut c_void, l.size(), l.align()) };
        }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        let h = hooks();
        let Some(f) = h.realloc else {
            // SAFETY: the caller's contract is `GlobalAlloc::realloc`'s; the
            // new layout is valid because `GlobalAlloc` promised it.
            return unsafe {
                let new = Layout::from_size_align_unchecked(new_size, l.align());
                let q = self.alloc(new);
                if !q.is_null() {
                    core::ptr::copy_nonoverlapping(p, q, l.size().min(new_size));
                    self.dealloc(p, l);
                }
                q
            };
        };
        let budget = BUDGET.load(Ordering::Relaxed);
        let used = USED.load(Ordering::Relaxed);
        if budget != 0 && new_size > l.size() && used.saturating_add(new_size - l.size()) > budget {
            return core::ptr::null_mut();
        }
        // SAFETY: the host gave this hook; `p` came from its alloc hook.
        let q = unsafe { f(h.ctx, p as *mut c_void, l.size(), l.align(), new_size) } as *mut u8;
        if !q.is_null() {
            let now = used - l.size() + new_size;
            USED.store(now, Ordering::Relaxed);
            if now > PEAK.load(Ordering::Relaxed) {
                PEAK.store(now, Ordering::Relaxed);
            }
        }
        q
    }
}

#[cfg(all(panic = "abort", not(test)))]
#[global_allocator]
static ALLOC: PlatformAlloc = PlatformAlloc;

#[cfg(all(panic = "abort", not(test)))]
#[panic_handler]
fn on_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let h = hooks();
    let mut s = heapless::String::<120>::new();
    let _ = write!(s, "{info}");
    if let Some(f) = h.panic {
        // SAFETY: the host gave this hook; the buffer is valid.
        unsafe { f(h.ctx, s.as_ptr().cast(), s.len()) };
    }
    loop {
        core::hint::spin_loop();
    }
}

//! Host harness: peak heap per case, measured with a counting allocator.
//! Byte counts only, no timing.
use raptorq_embedded_spike::{CASES, run_case};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let c = CUR.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(c, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            CUR.fetch_sub(l.size(), Relaxed);
            let c = CUR.fetch_add(n, Relaxed) + n;
            PEAK.fetch_max(c, Relaxed);
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

fn main() {
    let mut failed = false;
    println!("pointer_width_bits={}", usize::BITS);
    for case in CASES {
        // Loss patterns: none dropped, and first K/2 source packets dropped
        // with enough repair to recover.
        for (drop, repair) in [(0, 0), (case.k / 2, case.k)] {
            let base = CUR.load(Relaxed);
            PEAK.store(base, Relaxed);
            let ok = run_case(case, drop, repair);
            failed |= !ok;
            let peak = PEAK.load(Relaxed) - base;
            println!(
                "K={} T={} drop={} repair={} ok={} peak_heap_bytes={}",
                case.k, case.t, drop, repair, ok, peak
            );
        }
    }
    if failed {
        std::process::exit(1);
    }
}

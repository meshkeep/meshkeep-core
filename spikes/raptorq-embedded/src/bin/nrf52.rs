//! nRF52840 (thumbv7em-none-eabihf) build target. Not run on hardware.
#![no_std]
#![no_main]

use cortex_m_rt::entry;
use embedded_alloc::LlffHeap as Heap;
use panic_halt as _;
use raptorq_embedded_spike::{CASES, run_case};

#[global_allocator]
static HEAP: Heap = Heap::empty();

/// Heap size; subtract from .bss to get static RAM.
const HEAP_SIZE: usize = 192 * 1024;

#[entry]
fn main() -> ! {
    {
        use core::mem::MaybeUninit;
        static mut MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        unsafe { HEAP.init(&raw mut MEM as usize, HEAP_SIZE) }
    }
    let mut all_ok = true;
    for case in CASES {
        all_ok &= run_case(case, case.k / 2, case.k);
    }
    // Keep the result observable so nothing is optimised away.
    let r = core::hint::black_box(all_ok);
    loop {
        cortex_m::asm::wfi();
        let _ = r;
    }
}

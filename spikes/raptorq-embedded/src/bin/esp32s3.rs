//! ESP32-S3 (xtensa-esp32s3-none-elf) build target. Not run on hardware.
#![no_std]
#![no_main]

use embedded_alloc::LlffHeap as Heap;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

use raptorq_embedded_spike::{CASES, run_case};

esp_bootloader_esp_idf::esp_app_desc!();

#[global_allocator]
static HEAP: Heap = Heap::empty();

/// Heap size; subtract from .bss to get static RAM.
const HEAP_SIZE: usize = 192 * 1024;

#[esp_hal::main]
fn main() -> ! {
    {
        use core::mem::MaybeUninit;
        static mut MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        unsafe { HEAP.init(&raw mut MEM as usize, HEAP_SIZE) }
    }
    let _p = esp_hal::init(esp_hal::Config::default());
    let mut all_ok = true;
    for case in CASES {
        all_ok &= run_case(case, case.k / 2, case.k);
    }
    let r = core::hint::black_box(all_ok);
    loop {
        let _ = r;
    }
}

//! RaptorQ build spike: encode, drop symbols, decode, compare.
//!
//! `no_std` with `alloc`. The caller provides the global allocator.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use raptorq::{Decoder, Encoder, ObjectTransmissionInformation};

/// One test case: K source symbols of T bytes each.
#[derive(Clone, Copy)]
pub struct Case {
    pub k: u32,
    pub t: u16,
}

pub const CASES: [Case; 2] = [Case { k: 4, t: 90 }, Case { k: 32, t: 148 }];

/// Fixed seed for the payload generator.
pub const SEED: u32 = 0x4d4b_0034;

fn xorshift(state: &mut u32) -> u32 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x
}

/// Encode K*T bytes, drop the first `drop` source packets (a loss pattern that
/// forces repair symbols into the solve), decode, and compare.
/// Returns true when the decoded object equals the input.
pub fn run_case(case: Case, drop: u32, repair: u32) -> bool {
    let len = case.k as usize * case.t as usize;
    let mut state = SEED;
    let data: Vec<u8> = (0..len).map(|_| xorshift(&mut state) as u8).collect();

    // Z=1 source block, N=1 sub-block, Al=1.
    let config = ObjectTransmissionInformation::new(len as u64, case.t, 1, 1, 1);
    let encoder = Encoder::new(&data, config);
    let packets = encoder.get_encoded_packets(repair);

    let mut decoder = Decoder::new(config);
    let mut out = None;
    for (i, p) in packets.into_iter().enumerate() {
        if (i as u32) < drop {
            continue;
        }
        out = decoder.decode(p);
        if out.is_some() {
            break;
        }
    }
    matches!(out, Some(d) if d == data)
}

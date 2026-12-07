//! Meshkeep alone at the RFC maximum, K' = 56403: a round trip through the
//! wrapper with the first quarter of the source symbols lost. Not checked
//! against OpenRQ, which takes hours at this size (see README.md).
//!
//! This suite may not be weakened, skipped or deleted without a new ADR in
//! meshkeep-spec.

use meshkeep_core::fec::{Decoder, Encoder, Oti, Symbol};
use meshkeep_rfc6330_conformance::Rng;

#[test]
fn round_trip_at_kprime_max() {
    let k: u32 = 56_403;
    let oti = Oti::new(u64::from(k) * 4 - 3, 4, 1, 1, 1).unwrap();
    let mut rng = Rng::new(0x6330_e403);
    let data: Vec<u8> = (0..oti.transfer_length())
        .map(|_| rng.next_u32() as u8)
        .collect();
    let drop = k / 4;
    let symbols = Encoder::new(&data, oti).unwrap().symbols(drop + 2).unwrap();
    let mut dec = Decoder::new(oti);
    for s in symbols.into_iter().filter(|s: &Symbol| s.esi >= drop) {
        if dec.push(s).unwrap().is_some() {
            break;
        }
    }
    assert_eq!(dec.object(), Some(&data[..]));
}

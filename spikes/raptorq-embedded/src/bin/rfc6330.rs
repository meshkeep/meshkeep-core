//! Host check of RFC 6330 parameter coverage: Z, N, Al and K' up to 56403.
//! Round trip with the first K/4 source packets dropped.
use raptorq::{Decoder, Encoder, ObjectTransmissionInformation};

fn round_trip(label: &str, f: u64, t: u16, z: u8, n: u16, al: u8) -> bool {
    let mut s: u32 = 0x6330_0001;
    let data: Vec<u8> = (0..f)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            s as u8
        })
        .collect();
    let cfg = ObjectTransmissionInformation::new(f, t, z, n, al);
    let enc = Encoder::new(&data, cfg);
    let kt = f.div_ceil(t as u64);
    let drop = (kt / 4 / z as u64) as usize;
    // Z blocks, source packets first, then repair. Drop `drop` per block.
    let packets = enc.get_encoded_packets(drop as u32 + 2);
    let mut per_block = std::collections::HashMap::<u8, usize>::new();
    let mut dec = Decoder::new(cfg);
    let mut out = None;
    for p in packets {
        let b = p.payload_id().source_block_number();
        let c = per_block.entry(b).or_insert(0);
        let is_source = (p.payload_id().encoding_symbol_id() as u64) < kt.div_ceil(z as u64);
        if is_source && *c < drop {
            *c += 1;
            continue;
        }
        if let Some(d) = dec.decode(p) {
            out = Some(d);
            break;
        }
    }
    let ok = out.as_deref() == Some(&data[..]);
    println!("{label}: F={f} T={t} Z={z} N={n} Al={al} ok={ok}");
    ok
}

fn main() {
    let mut ok = true;
    ok &= round_trip("small", 4 * 90, 90, 1, 1, 1);
    ok &= round_trip("multi-block", 600 * 40, 40, 3, 1, 1);
    ok &= round_trip("sub-blocks", 200 * 64, 64, 1, 4, 8);
    ok &= round_trip("align4", 100 * 20, 20, 1, 1, 4);
    ok &= round_trip("multi-block+sub-blocks", 900 * 32, 32, 2, 2, 4);
    if std::env::args().any(|a| a == "--max") {
        // K' = 56403, the RFC maximum, one source block.
        ok &= round_trip("k-prime-max", 56403 * 4, 4, 1, 1, 1);
    }
    if !ok {
        std::process::exit(1);
    }
}

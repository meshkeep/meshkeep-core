//! RFC 6330 conformance suite for `meshkeep_core::fec` (ADR 0028).
//!
//! Every Meshkeep-side encode and decode here goes through the wrapper in
//! `meshkeep_core::fec`. The independent implementation is OpenRQ, driven by
//! `openrq/Harness.java`; its output is committed under `vectors/`.
//!
//! This suite may not be weakened, skipped or deleted without a new ADR in
//! meshkeep-spec.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use meshkeep_core::fec::{Decoder, Encoder, Oti};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Groups whose vectors are committed and checked on every push to `main`.
pub const COMMITTED_GROUPS: &[&str] = &["long-messages", "area-pushes", "rfc-coverage", "spread"];

/// Group generated and checked in CI on `v*` tags only (OpenRQ takes minutes).
pub const RELEASE_GROUP: &str = "release";

/// One test case: object parameters, which symbols to compare and which
/// symbol sets to decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub group: &'static str,
    pub name: String,
    pub f: u64,
    pub t: u16,
    pub z: u8,
    pub n: u16,
    pub al: u8,
    pub seed: u32,
    /// (sbn, first ESI, end ESI exclusive).
    pub encode: Vec<(u8, u32, u32)>,
    /// (name, symbols as (sbn, esi)).
    pub decode: Vec<(String, Vec<(u8, u32)>)>,
}

/// xorshift32. Seeds are fixed per case before the test is run.
pub struct Rng(u32);

impl Rng {
    pub fn new(seed: u32) -> Self {
        Self(seed | 1)
    }

    pub fn next_u32(&mut self) -> u32 {
        let mut s = self.0;
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        self.0 = s;
        s
    }

    pub fn below(&mut self, n: u32) -> u32 {
        self.next_u32() % n
    }
}

/// FNV-1a of the case name: each case's fixed seed.
fn seed_for(name: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h | 1
}

impl Case {
    pub fn oti(&self) -> Oti {
        Oti::new(self.f, self.t, self.z, self.n, self.al).expect("case parameters are valid")
    }

    /// The object: the low byte of each xorshift32 state from the seed.
    pub fn data(&self) -> Vec<u8> {
        let mut r = Rng::new(self.seed);
        (0..self.f).map(|_| r.next_u32() as u8).collect()
    }

    pub fn k(&self, sbn: u8) -> u32 {
        self.oti().source_symbols(sbn).expect("block exists")
    }

    /// Every (sbn, esi) this case names, in encode order then decode order.
    pub fn named_symbols(&self) -> Vec<(u8, u32)> {
        let mut out = Vec::new();
        for &(sbn, a, b) in &self.encode {
            out.extend((a..b).map(|e| (sbn, e)));
        }
        for (_, set) in &self.decode {
            out.extend(set.iter().copied());
        }
        out
    }

    /// Meshkeep's symbols for every (sbn, esi) this case names, encoded
    /// through the wrapper.
    pub fn meshkeep_symbols(&self) -> BTreeMap<(u8, u32), Vec<u8>> {
        let named = self.named_symbols();
        let repair = named
            .iter()
            .map(|&(sbn, esi)| (esi + 1).saturating_sub(self.k(sbn)))
            .max()
            .unwrap_or(0);
        let enc = Encoder::new(&self.data(), self.oti()).expect("encoder");
        let mut all: BTreeMap<(u8, u32), Vec<u8>> = enc
            .symbols(repair)
            .expect("symbols")
            .into_iter()
            .map(|s| ((s.sbn, s.esi), s.data))
            .collect();
        let wanted: std::collections::BTreeSet<_> = named.into_iter().collect();
        all.retain(|k, _| wanted.contains(k));
        all
    }

    fn with_sets(mut self, small: bool) -> Self {
        let blocks: Vec<(u8, u32)> = (0..self.z).map(|b| (b, self.k(b))).collect();
        for &(b, k) in &blocks {
            self.encode.push((b, 0, 2 * k + 2));
        }
        if small {
            let mut repair_only = Vec::new();
            for &(b, k) in &blocks {
                repair_only.extend((k..2 * k + 2).map(|e| (b, e)));
            }
            self.decode.push(("repair-only".into(), repair_only));
            let mut rng = Rng::new(self.seed ^ 0x5eed_0001);
            let mut mixed = Vec::new();
            for &(b, k) in &blocks {
                // Drop about half the source symbols, at least one, then add
                // distinct repair symbols from ESI K to 5K+15 up to K+2 in all.
                let mut keep: Vec<u32> = (0..k).filter(|_| rng.below(2) == 0).collect();
                if keep.len() as u32 == k {
                    keep.remove(rng.below(k) as usize);
                }
                let mut repair: Vec<u32> = Vec::new();
                while (keep.len() + repair.len()) as u32 <= k + 1 {
                    let e = k + rng.below(4 * k + 16);
                    if !repair.contains(&e) {
                        repair.push(e);
                    }
                }
                mixed.extend(keep.into_iter().chain(repair).map(|e| (b, e)));
            }
            self.decode.push(("mixed".into(), mixed));
            self.add_k_sets(&blocks);
        }
        self
    }

    /// Decode sets at exactly K and K+1 received symbols per block, with
    /// several loss patterns. Sets below K+2 fail now and then; OpenRQ records
    /// whether each decodes and Meshkeep must agree.
    fn add_k_sets(&mut self, blocks: &[(u8, u32)]) {
        // Repair symbols only, the first K and K+1 of them.
        for (tag, extra) in [("k", 0), ("k1", 1)] {
            let set = blocks
                .iter()
                .flat_map(|&(b, k)| (k..2 * k + extra).map(move |e| (b, e)))
                .collect();
            self.decode.push((format!("repair-only-{tag}"), set));
        }
        // Random source loss, padded with random repair symbols, at K and K+1.
        let patterns = [("mixed-k", 0, 0x5eed_0002), ("mixed-k1", 1, 0x5eed_0003)];
        for (name, extra, salt) in patterns {
            let mut rng = Rng::new(self.seed ^ salt);
            let mut set = Vec::new();
            for &(b, k) in blocks {
                let mut keep: Vec<u32> = (0..k).filter(|_| rng.below(2) == 0).collect();
                if keep.len() as u32 == k {
                    keep.remove(rng.below(k) as usize);
                }
                let mut repair: Vec<u32> = Vec::new();
                while ((keep.len() + repair.len()) as u32) < k + extra {
                    let e = k + rng.below(4 * k + 16);
                    if !repair.contains(&e) {
                        repair.push(e);
                    }
                }
                set.extend(keep.into_iter().chain(repair).map(|e| (b, e)));
            }
            self.decode.push((name.into(), set));
        }
        // Two more random patterns at exactly K: K distinct ESIs from 0 to 2K+1.
        for (name, salt) in [("random-k-a", 0x5eed_0004), ("random-k-b", 0x5eed_0005)] {
            let mut rng = Rng::new(self.seed ^ salt);
            let mut set = Vec::new();
            for &(b, k) in blocks {
                let mut chosen: Vec<u32> = Vec::new();
                while (chosen.len() as u32) < k {
                    let e = rng.below(2 * k + 2);
                    if !chosen.contains(&e) {
                        chosen.push(e);
                    }
                }
                set.extend(chosen.into_iter().map(|e| (b, e)));
            }
            self.decode.push((name.into(), set));
        }
        // A burst of lost source symbols (a quarter of K, at least one),
        // replaced by the first repair symbols: exactly K received.
        let mut rng = Rng::new(self.seed ^ 0x5eed_0006);
        let mut set = Vec::new();
        for &(b, k) in blocks {
            let len = (k / 4).max(1);
            let start = rng.below(k - len + 1);
            set.extend(
                (0..k)
                    .filter(|e| *e < start || *e >= start + len)
                    .map(|e| (b, e)),
            );
            set.extend((k..k + len).map(|e| (b, e)));
        }
        self.decode.push(("burst-k".into(), set));
    }
}

fn case(group: &'static str, name: String, f: u64, t: u16, z: u8, n: u16, al: u8) -> Case {
    let seed = seed_for(&name);
    Case {
        group,
        name,
        f,
        t,
        z,
        n,
        al,
        seed,
        encode: Vec::new(),
        decode: Vec::new(),
    }
}

/// Every committed case.
pub fn cases() -> Vec<Case> {
    let mut v = Vec::new();

    // Long messages (wire format): T 90, Z 1, N 1, Al 1, K 1 to 4.
    for k in 1..=4u64 {
        for (tag, f) in [("full", 90 * k), ("short", 90 * k - 89)] {
            let mut c =
                case("long-messages", format!("long-k{k}-{tag}"), f, 90, 1, 1, 1).with_sets(true);
            // K+1 pieces are sent (ESI 0 to K); any one lost leaves exactly K.
            let k = k as u32;
            for lost in 0..=k {
                let set = (0..=k).filter(|e| *e != lost).map(|e| (0, e)).collect();
                c.decode.push((format!("lose-{lost}-of-k1"), set));
            }
            v.push(c);
        }
    }

    // Area pushes (wire format): Z 1, N 1, Al 1, K 1 to 32, every T from 2 to 148.
    for t in 2..=148u16 {
        let k = u64::from((t - 2) % 32 + 1);
        let f = k * u64::from(t) - u64::from(t / 3);
        let small = (t - 2) % 8 == 0;
        v.push(case("area-pushes", format!("area-t{t}-k{k}"), f, t, 1, 1, 1).with_sets(small));
    }
    // F = K*T, as area pushes are sent on the wire.
    for t in 2..=148u16 {
        let k = u64::from((t + 13) % 32 + 1);
        let small = (t - 2) % 8 == 4;
        let f = k * u64::from(t);
        v.push(case("area-pushes", format!("area-t{t}-k{k}-full"), f, t, 1, 1, 1).with_sets(small));
    }
    for t in [2u16, 148] {
        for k in 1..=32u64 {
            let f = k * u64::from(t) - 1;
            let small = t == 2 || [1, 2, 3, 4, 8, 16, 31, 32].contains(&k);
            v.push(
                case(
                    "area-pushes",
                    format!("area-sweep-t{t}-k{k}"),
                    f,
                    t,
                    1,
                    1,
                    1,
                )
                .with_sets(small),
            );
        }
    }
    // ESI up to 65535, the 16-bit ESI field's limit.
    for (t, k) in [(2u16, 32u64), (148, 1)] {
        let mut c = case(
            "area-pushes",
            format!("area-esi-max-t{t}-k{k}"),
            k * u64::from(t),
            t,
            1,
            1,
            1,
        );
        let k = k as u32;
        c.encode.push((0, 0, k));
        c.encode.push((0, 65536 - (k + 2) - 4, 65536));
        c.decode.push((
            "repair-high".into(),
            (65536 - (k + 2)..65536).map(|e| (0, e)).collect(),
        ));
        v.push(c);
    }

    // Full RFC coverage.
    let rfc = |name: &str, kt: u64, t: u16, z: u8, n: u16, al: u8, short: u64| {
        case(
            "rfc-coverage",
            name.into(),
            kt * u64::from(t) - short,
            t,
            z,
            n,
            al,
        )
        .with_sets(true)
    };
    v.push(rfc("z3-even", 600, 8, 3, 1, 1, 0));
    v.push(rfc("z3-uneven", 601, 8, 3, 1, 1, 3));
    v.push(rfc("z5-uneven-k1", 7, 8, 5, 1, 1, 1));
    v.push(rfc("n4-even", 50, 64, 1, 4, 1, 11));
    v.push(rfc("n3-uneven", 40, 10, 1, 3, 1, 4));
    v.push(rfc("n-max", 20, 12, 1, 12, 1, 0));
    v.push(rfc("z2-n3-uneven", 101, 10, 2, 3, 1, 5));
    v.push(rfc("al2-n1", 25, 6, 1, 1, 2, 1));
    v.push(rfc("al4-n1", 25, 20, 1, 1, 4, 3));
    v.push(rfc("al4-n4-uneven", 30, 24, 1, 4, 4, 7));
    v.push(rfc("al8-n3-uneven", 10, 64, 1, 3, 8, 9));
    v.push(rfc("al4-n-max", 12, 16, 1, 4, 4, 0));
    v.push(rfc("al2-z2-n3-uneven", 41, 14, 2, 3, 2, 1));
    v.push(rfc("al4-z3-n2", 95, 16, 3, 2, 4, 6));
    // K' at its smallest values, with and without padding (K' - K).
    for k in [1u64, 2, 9, 10, 11, 12, 13, 17, 18, 19, 20, 21, 26, 27] {
        v.push(rfc(&format!("kprime-k{k}"), k, 16, 1, 1, 1, 5));
    }

    // A spread of larger K, up to about K' = 1000.
    for k in [33u64, 64, 101, 160, 256, 400, 640, 1000] {
        v.push(case("spread", format!("spread-k{k}"), k * 4 - 1, 4, 1, 1, 1).with_sets(true));
    }
    v
}

/// Larger K up to about K' = 16000, for `v*` tags only. One encode and one
/// K+2 mixed decode each: OpenRQ's cost grows roughly as K cubed.
pub fn release_cases() -> Vec<Case> {
    [2000u32, 4000, 8000, 16000]
        .into_iter()
        .map(|k| {
            let mut c = case(
                RELEASE_GROUP,
                format!("release-k{k}"),
                u64::from(k) * 4 - 3,
                4,
                1,
                1,
                1,
            );
            c.encode = vec![(0, 0, 8), (0, k - 8, k + 8)];
            let drop = k / 4;
            let set = (drop..k).chain(k..k + drop + 2).map(|e| (0, e)).collect();
            c.decode = vec![("mixed".into(), set)];
            c
        })
        .collect()
}

/// Cases in the harness's line format.
pub fn case_lines(cases: &[Case]) -> String {
    let mut s = String::new();
    for c in cases {
        writeln!(
            s,
            "case {} {} {} {} {} {} {} {}",
            c.group, c.name, c.f, c.t, c.z, c.n, c.al, c.seed
        )
        .unwrap();
        for &(sbn, a, b) in &c.encode {
            writeln!(s, "enc {sbn} {a} {b}").unwrap();
        }
        for (name, set) in &c.decode {
            write!(s, "dec {name}").unwrap();
            for &(sbn, esi) in set {
                write!(s, " {sbn}:{esi}").unwrap();
            }
            s.push('\n');
        }
        s.push_str("end\n");
    }
    s
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

pub fn sha256_hex(chunks: impl IntoIterator<Item = impl AsRef<[u8]>>) -> String {
    let mut h = Sha256::new();
    for c in chunks {
        h.update(c.as_ref());
    }
    hex(&h.finalize())
}

/// One vector file, as written by the harness.
#[derive(Deserialize)]
pub struct VectorFile {
    pub generator: String,
    pub openrq_commit: String,
    pub group: String,
    pub cases: Vec<Vector>,
}

#[derive(Deserialize)]
pub struct Vector {
    pub name: String,
    #[serde(rename = "F")]
    pub f: u64,
    #[serde(rename = "T")]
    pub t: u16,
    #[serde(rename = "Z")]
    pub z: u8,
    #[serde(rename = "N")]
    pub n: u16,
    #[serde(rename = "Al")]
    pub al: u8,
    pub seed: u32,
    pub data_sha256: String,
    pub encode: Vec<(u8, u32, u32)>,
    pub encode_sha256: String,
    pub symbols: Vec<(u8, u32, String)>,
    pub decode: Vec<DecodeSet>,
}

#[derive(Deserialize)]
pub struct DecodeSet {
    pub name: String,
    pub decodable: bool,
    pub symbols: Vec<(u8, u32)>,
}

/// Checks Meshkeep against one OpenRQ vector. Returns a list of failures.
pub fn check_vector(c: &Case, v: &Vector) -> Vec<String> {
    let mut fail = Vec::new();
    let params = (v.f, v.t, v.z, v.n, v.al, v.seed);
    if params != (c.f, c.t, c.z, c.n, c.al, c.seed) || v.encode != c.encode {
        fail.push(format!(
            "{}: vector parameters differ from the case; regenerate vectors",
            c.name
        ));
        return fail;
    }
    let sets: Vec<_> = v
        .decode
        .iter()
        .map(|d| (d.name.clone(), d.symbols.clone()))
        .collect();
    if sets != c.decode {
        fail.push(format!(
            "{}: vector decode sets differ from the case; regenerate vectors",
            c.name
        ));
        return fail;
    }
    let data = c.data();
    if sha256_hex([&data]) != v.data_sha256 {
        fail.push(format!("{}: object bytes differ from OpenRQ's", c.name));
        return fail;
    }

    // Encoding: byte-for-byte equality with OpenRQ.
    let mk = c.meshkeep_symbols();
    let stream = c
        .encode
        .iter()
        .flat_map(|&(sbn, a, b)| (a..b).map(move |e| (sbn, e)))
        .map(|k| mk[&k].as_slice());
    if sha256_hex(stream) != v.encode_sha256 {
        fail.push(format!("{}: encoded symbols differ from OpenRQ", c.name));
    }
    let mut openrq = BTreeMap::new();
    for (sbn, esi, h) in &v.symbols {
        let theirs = unhex(h);
        if mk.get(&(*sbn, *esi)) != Some(&theirs) {
            fail.push(format!(
                "{}: symbol {sbn}:{esi} differs from OpenRQ",
                c.name
            ));
        }
        openrq.insert((*sbn, *esi), theirs);
    }

    // Decoding OpenRQ's symbols through the wrapper.
    for d in &v.decode {
        let mut dec = Decoder::new(c.oti());
        for k in &d.symbols {
            let Some(bytes) = openrq.get(k) else {
                fail.push(format!("{}/{}: vector lacks symbol {k:?}", c.name, d.name));
                break;
            };
            let sym = meshkeep_core::fec::Symbol {
                sbn: k.0,
                esi: k.1,
                data: bytes.clone(),
            };
            dec.push(sym).expect("valid symbol");
        }
        match (dec.object(), d.decodable) {
            (Some(o), true) if o == data.as_slice() => {}
            (Some(_), true) => fail.push(format!("{}/{}: decoded wrong data", c.name, d.name)),
            (None, false) => {}
            (got, want) => fail.push(format!(
                "{}/{}: decoded {} but OpenRQ {}",
                c.name,
                d.name,
                got.is_some(),
                want
            )),
        }
    }
    fail
}

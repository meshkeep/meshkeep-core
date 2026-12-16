//! Area push batches (wire format section 6, "Area push").
//!
//! A batch is K stored packets of one channel, K at most 32, coded as one
//! RFC 6330 object with T = 1 + the largest stored payload, Z = N = Al = 1
//! and F = K T. Source symbol i is `length (1) || stored payload i || zero
//! padding to T`. Stored payloads are in canonical form, the outer MAC field
//! zeroed, and prefixes are content hashes (ADR 0032). A listener that holds
//! packet i already knows source symbol i, whatever MAC bytes its copy has:
//! both sides zero them.
//!
//! All RaptorQ goes through [`super::Encoder`] and [`super::Decoder`], the
//! full object-level interface (ADR 0028).

use alloc::vec::Vec;

use super::{Decoder, Encoder, Oti, Symbol};
use crate::error::Error;
use crate::identity::{canonicalize, content_hash};
use crate::link::batch::{MAX_K, MAX_T, MIN_T, check_k_t};
use crate::link::{Batch, PushSymbol};
use crate::types::Prefix;

/// Longest stored payload in a batch: T at most 148, less the length byte.
pub const MAX_PAYLOAD: usize = MAX_T - 1;

/// Largest ESI a push symbol carries (16 bits).
const MAX_ESI: u32 = u16::MAX as u32;

/// Repair ESIs a listener takes: K to K + 255. A depot sends at most 17
/// packets per request and answers at most 3 needs per batch, so every
/// honest repair ESI is below K + 68.
pub const REPAIR_WINDOW: u32 = 256;

/// Most unchecked symbols a decoder keeps: about 14 KB at T = 148. Honest
/// repairs with the batch packet stay below 68.
pub const MAX_HEARD: usize = 96;

/// Most decodes in one search, which starts afresh when a symbol arrives: K
/// plus this. One forged symbol needs at most 1 + (symbols one decode uses)
/// decodes, and a decode uses at most about K + 2.
pub const SEARCH_EXTRA: usize = 3;

/// Most decodes per batch. Past this the decoder is spent and the listener
/// falls back to gets.
pub const MAX_DECODES: u16 = 256;

fn oti(k: u8, t: u8) -> Result<Oti, Error> {
    check_k_t(k, t)?;
    Oti::new(u64::from(k) * u64::from(t), u16::from(t), 1, 1, 1)
}

fn prefix_of(payload: &[u8]) -> Prefix {
    content_hash(payload).prefix()
}

/// Source symbol bytes: length, payload in canonical form, zero padding to
/// `t`.
fn source_bytes(payload: &[u8], t: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(t);
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
    out.resize(t, 0);
    canonicalize_symbol(&mut out);
    out
}

/// Zeroes the MAC field of the payload inside a source symbol, as its
/// length byte gives it. Anything too short to have one is left alone.
fn canonicalize_symbol(symbol: &mut [u8]) {
    let len = usize::from(symbol.first().copied().unwrap_or(0));
    if let Some(payload) = symbol.get_mut(1..1 + len) {
        canonicalize(payload);
    }
}

/// Encodes a batch of stored packets.
pub struct BatchEncoder {
    k: u8,
    t: u8,
    inner: Encoder,
    /// The K source symbols, concatenated.
    object: Vec<u8>,
    /// Repair symbols handed out so far; the next repair has ESI K + this.
    issued: u32,
}

impl BatchEncoder {
    /// `stored_payloads` are the K stored packets in source order. K is 1 to
    /// 32 and each payload 1 to 147 bytes; anything else is
    /// [`Error::Invalid`]. T is 1 + the longest payload. A payload's MAC
    /// field is zeroed in its source symbol, so the batch carries the
    /// canonical form whatever is passed.
    ///
    /// Returns the encoder and the [`Batch`] to send as a link kind 6 packet.
    pub fn new(batch_id: u16, stored_payloads: &[&[u8]]) -> Result<(Self, Batch), Error> {
        let k = stored_payloads.len();
        if k == 0 || k > MAX_K {
            return Err(Error::Invalid("batch K out of range"));
        }
        let mut longest = 0;
        for payload in stored_payloads {
            if payload.is_empty() {
                return Err(Error::Invalid("empty stored payload"));
            }
            longest = longest.max(payload.len());
        }
        if longest > MAX_PAYLOAD {
            return Err(Error::TooLong);
        }
        let t = longest + 1;
        debug_assert!(t >= MIN_T);

        let mut object = Vec::with_capacity(k * t);
        let mut prefixes = heapless::Vec::new();
        for payload in stored_payloads {
            object.extend_from_slice(&source_bytes(payload, t));
            // K is at most 32.
            prefixes.push(prefix_of(payload)).unwrap();
        }
        let (k8, t8) = (k as u8, t as u8);
        let inner = Encoder::new(&object, oti(k8, t8)?)?;
        let batch = Batch {
            batch_id,
            k: k8,
            t: t8,
            prefixes,
        };
        Ok((
            Self {
                k: k8,
                t: t8,
                inner,
                object,
                issued: 0,
            },
            batch,
        ))
    }

    /// Source symbol `esi` (below K), as a push symbol carries it. An ESI of
    /// K or more gives an empty vector; use [`Self::repair_symbols`].
    pub fn source_symbol(&self, esi: u16) -> Vec<u8> {
        let t = usize::from(self.t);
        let at = usize::from(esi) * t;
        match self.object.get(at..at + t) {
            Some(bytes) if esi < u16::from(self.k) => bytes.to_vec(),
            _ => Vec::new(),
        }
    }

    /// The next `count` repair symbols with their ESIs, K upwards. A call
    /// continues where the last stopped. Stops at ESI 65535, so it can return
    /// fewer than `count`.
    pub fn repair_symbols(&mut self, count: u8) -> Vec<(u16, Vec<u8>)> {
        let room = (MAX_ESI + 1 - u32::from(self.k)).saturating_sub(self.issued);
        let count = u32::from(count).min(room);
        if count == 0 {
            return Vec::new();
        }
        let Ok(all) = self.inner.symbols(self.issued + count) else {
            return Vec::new();
        };
        let first = u32::from(self.k) + self.issued;
        let out: Vec<(u16, Vec<u8>)> = all
            .into_iter()
            .filter(|s| s.esi >= first)
            .map(|s| (s.esi as u16, s.data))
            .collect();
        self.issued += out.len() as u32;
        out
    }
}

/// Decodes a batch on the listener's side.
///
/// Push symbols carry no MAC, so anyone in range can inject one, and a
/// forged symbol must not cost the batch. A source symbol heard with the
/// batch packet is checked against its prefix before it is used; everything
/// else is kept as a candidate, several per ESI if they differ. A decode is
/// accepted only when every recovered packet checks out; otherwise the
/// decoder retries, leaving out candidates the failed decode used, a few
/// decodes per call so that no call blocks for long.
pub struct BatchDecoder {
    batch_id: u16,
    k: u8,
    t: u8,
    /// Prefixes from the batch packet, when it was heard.
    prefixes: Option<heapless::Vec<Prefix, MAX_K>>,
    /// Source symbols known to be genuine, by index: held copies and, with
    /// the batch packet, received source symbols that match their prefix.
    trusted: Vec<Option<Vec<u8>>>,
    /// Symbols nothing vouches for, in arrival order: repairs, and source
    /// symbols heard without the batch packet. Distinct by ESI and bytes.
    heard: Vec<(u16, Vec<u8>)>,
    /// The current search: sets of indices into `heard` to leave out, in the
    /// order to try them, at most K + [`SEARCH_EXTRA`].
    sets: Vec<Vec<usize>>,
    /// Next set to try.
    next: usize,
    /// A symbol arrived since the search started.
    fresh: bool,
    /// Decodes run for this batch.
    spent: u16,
    done: Option<Vec<Vec<u8>>>,
}

/// Outcome of one decode attempt.
enum Attempt {
    /// Every recovered packet checks out.
    Recovered(Vec<Vec<u8>>),
    /// Too few symbols to decode.
    Short,
    /// Decoded, but a packet failed its checks. Holds the indices into
    /// `heard` of the candidates the decode used.
    Bad(Vec<usize>),
}

impl BatchDecoder {
    /// With the batch packet: pre-fills the source symbol of every prefix the
    /// listener holds. `held` returns the listener's copy for a prefix, with
    /// any MAC bytes: its canonical form is used. A payload whose content
    /// hash does not start with the prefix, or that is too long for T, is
    /// ignored. A batch with K or T out of range gives a decoder
    /// that never decodes.
    pub fn with_batch(batch: &Batch, held: impl Fn(&Prefix) -> Option<Vec<u8>>) -> Self {
        let mut dec = Self::new(batch.batch_id, batch.k, batch.t);
        dec.prefixes = Some(batch.prefixes.clone());
        for (i, prefix) in batch.prefixes.iter().enumerate().take(dec.trusted.len()) {
            if let Some(payload) = held(prefix)
                && !payload.is_empty()
                && payload.len() < usize::from(batch.t)
                && prefix_of(&payload) == *prefix
            {
                dec.trusted[i] = Some(source_bytes(&payload, usize::from(batch.t)));
            }
        }
        dec
    }

    /// Without the batch packet: K and T from the first symbol.
    pub fn from_symbol(batch_id: u16, k: u8, t: u8) -> Self {
        Self::new(batch_id, k, t)
    }

    fn new(batch_id: u16, k: u8, t: u8) -> Self {
        let valid = check_k_t(k, t).is_ok();
        Self {
            batch_id,
            k,
            t,
            prefixes: None,
            trusted: alloc::vec![None; if valid { usize::from(k) } else { 0 }],
            heard: Vec::new(),
            sets: Vec::new(),
            next: 0,
            fresh: false,
            spent: 0,
            done: None,
        }
    }

    pub fn batch_id(&self) -> u16 {
        self.batch_id
    }

    /// Adds one symbol heard as a push symbol. Ignored: a wrong length, a
    /// source symbol that is not well formed, with the batch packet a source
    /// symbol that does not match its prefix, a repair ESI of K +
    /// [`REPAIR_WINDOW`] or more, a copy of a symbol already held, and
    /// anything past [`MAX_HEARD`] candidates.
    pub fn add_symbol(&mut self, esi: u16, symbol: &[u8]) {
        if self.trusted.is_empty() || symbol.len() != usize::from(self.t) {
            return;
        }
        let i = usize::from(esi);
        let sym = if i < self.trusted.len() {
            if self.trusted[i].is_some() || !well_formed(symbol) {
                return;
            }
            let mut sym = symbol.to_vec();
            canonicalize_symbol(&mut sym);
            if let Some(prefixes) = &self.prefixes {
                if prefixes.get(i) == Some(&prefix_of(payload_of(&sym))) {
                    self.trusted[i] = Some(sym);
                    self.fresh = true;
                }
                return;
            }
            sym
        } else {
            if u32::from(esi) >= u32::from(self.k) + REPAIR_WINDOW {
                return;
            }
            symbol.to_vec()
        };
        if self.heard.len() < MAX_HEARD && !self.heard.iter().any(|(e, s)| *e == esi && *s == sym) {
            self.heard.push((esi, sym));
            self.fresh = true;
        }
    }

    /// Source symbols known, plus distinct ESIs among the candidates.
    fn held_symbols(&self) -> usize {
        let mut esis: Vec<u16> = self.heard.iter().map(|(e, _)| *e).collect();
        esis.sort_unstable();
        esis.dedup();
        self.trusted.iter().flatten().count() + esis.len()
    }

    /// Bit i set when source symbol i is not held (a 32-bit little-endian
    /// bitmap on air, as in a need op). Zero without the batch packet: the
    /// listener then does not know what it holds.
    pub fn missing_bitmap(&self) -> u32 {
        if self.prefixes.is_none() {
            return 0;
        }
        let mut map = 0u32;
        for (i, slot) in self.trusted.iter().enumerate() {
            if slot.is_none() {
                map |= 1 << i;
            }
        }
        map
    }

    /// The count for a need op. With the batch packet, the symbols still
    /// lacking: K less the source and repair symbols held. Without it, K + 2.
    /// An invalid K gives 0.
    pub fn needed(&self) -> u8 {
        if self.trusted.is_empty() {
            return 0;
        }
        if self.prefixes.is_none() {
            return self.k.saturating_add(2);
        }
        (self.trusted.len().saturating_sub(self.held_symbols())) as u8
    }

    /// Unchecked symbols held.
    pub fn heard(&self) -> usize {
        self.heard.len()
    }

    /// The unchecked symbols, in arrival order.
    pub fn heard_symbols(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.heard.iter().map(|(e, s)| (*e, s.as_slice()))
    }

    /// K and T, as this decoder was made with.
    pub fn k_t(&self) -> (u8, u8) {
        (self.k, self.t)
    }

    /// True once the batch packet was heard.
    pub fn has_batch(&self) -> bool {
        self.prefixes.is_some()
    }

    /// Decoding not yet recovered: the search has decodes left to run, or a
    /// symbol arrived that starts a new one.
    pub fn busy(&self) -> bool {
        self.done.is_none()
            && self.spent < MAX_DECODES
            && self.held_symbols() >= self.trusted.len()
            && !self.trusted.is_empty()
            && (self.fresh || self.next < self.sets.len())
    }

    /// Decodes run so far.
    pub fn decodes(&self) -> u16 {
        self.spent
    }

    /// The batch was not recovered within [`MAX_DECODES`] decodes.
    pub fn spent(&self) -> bool {
        self.done.is_none() && self.spent >= MAX_DECODES
    }

    /// Decodes until the batch is recovered or there is nothing left to try,
    /// accepting every payload: without the batch packet, nothing then checks
    /// what a decode recovers.
    pub fn decode(&mut self) -> Option<Vec<Vec<u8>>> {
        self.decode_with(|_| true, usize::MAX)
    }

    /// Runs at most `max_decodes` decodes of the search, then returns all K
    /// stored payloads in canonical form, in source order, once the batch is
    /// recovered. [`Self::busy`] says whether calling again would do more.
    ///
    /// Each payload not held or matched to its prefix beforehand must be well
    /// formed and, with the batch packet, match its prefix; without it, pass
    /// `accept` (run only once every payload is well formed). A decode that
    /// fails is retried leaving out candidates it used, at most K +
    /// [`SEARCH_EXTRA`] decodes per search and [`MAX_DECODES`] per batch, so
    /// a forged symbol cannot stop the genuine ones rebuilding the batch.
    pub fn decode_with(
        &mut self,
        mut accept: impl FnMut(&[u8]) -> bool,
        max_decodes: usize,
    ) -> Option<Vec<Vec<u8>>> {
        let Ok(oti) = oti(self.k, self.t) else {
            return None;
        };
        let cap = self.trusted.len() + SEARCH_EXTRA;
        let mut runs = 0;
        while self.busy() && runs < max_decodes {
            if self.fresh {
                // Breadth first over sets to leave out, starting with none.
                self.fresh = false;
                self.sets.clear();
                self.sets.push(Vec::new());
                self.next = 0;
            }
            let leave_out = core::mem::take(&mut self.sets[self.next]);
            self.next += 1;
            runs += 1;
            self.spent += 1;
            match self.attempt(oti, &leave_out, &mut accept) {
                Attempt::Recovered(out) => self.done = Some(out),
                Attempt::Short => {}
                Attempt::Bad(used) => {
                    // A failed decode adds each set one larger by a
                    // candidate it used.
                    for c in used {
                        if self.sets.len() >= cap {
                            break;
                        }
                        let mut set = leave_out.clone();
                        set.push(c);
                        set.sort_unstable();
                        if !self.sets.contains(&set) {
                            self.sets.push(set);
                        }
                    }
                }
            }
        }
        self.done.clone()
    }

    /// Decodes from the trusted symbols and the candidates not left out, at
    /// most one per ESI, then checks the result.
    fn attempt(
        &self,
        oti: Oti,
        leave_out: &[usize],
        accept: &mut impl FnMut(&[u8]) -> bool,
    ) -> Attempt {
        let k = usize::from(self.k);
        let t = usize::from(self.t);
        let mut dec = Decoder::new(oti);
        let mut object = None;
        let mut feed = |esi: u16, data: &[u8]| {
            let sym = Symbol {
                sbn: 0,
                esi: u32::from(esi),
                data: data.to_vec(),
            };
            match dec.push(sym) {
                Ok(Some(done)) => Some(done.to_vec()),
                _ => None,
            }
        };
        for (i, s) in self.trusted.iter().enumerate() {
            if let Some(s) = s
                && object.is_none()
            {
                object = feed(i as u16, s);
            }
        }
        let mut used = Vec::new();
        let mut esis: Vec<u16> = Vec::new();
        for (n, (esi, s)) in self.heard.iter().enumerate() {
            if object.is_some() {
                break;
            }
            let i = usize::from(*esi);
            if leave_out.contains(&n)
                || esis.contains(esi)
                || self.trusted.get(i).is_some_and(|s| s.is_some())
            {
                continue;
            }
            esis.push(*esi);
            used.push(n);
            object = feed(*esi, s);
        }
        let Some(object) = object else {
            return Attempt::Short;
        };
        if object.len() != k * t {
            return Attempt::Bad(used);
        }
        let mut out = Vec::with_capacity(k);
        for (i, sym) in object.chunks_exact(t).enumerate() {
            let checked = self.trusted[i].is_some();
            if !checked && !well_formed(sym) {
                return Attempt::Bad(used);
            }
            let mut payload = payload_of(sym).to_vec();
            canonicalize(&mut payload);
            if !checked
                && let Some(prefixes) = &self.prefixes
                && prefixes.get(i) != Some(&prefix_of(&payload))
            {
                return Attempt::Bad(used);
            }
            out.push(payload);
        }
        // The caller's check is dearer: only without the batch packet, and
        // only once everything else passed.
        if self.prefixes.is_none()
            && out
                .iter()
                .enumerate()
                .any(|(i, p)| self.trusted[i].is_none() && !accept(p))
        {
            return Attempt::Bad(used);
        }
        Attempt::Recovered(out)
    }
}

/// A source symbol as an encoder makes one: a length byte from 1 to T - 1
/// and zero padding after the payload.
fn well_formed(symbol: &[u8]) -> bool {
    let len = usize::from(symbol.first().copied().unwrap_or(0));
    len != 0 && len < symbol.len() && symbol[1 + len..].iter().all(|&b| b == 0)
}

/// The payload inside a well-formed source symbol.
fn payload_of(symbol: &[u8]) -> &[u8] {
    let len = usize::from(symbol.first().copied().unwrap_or(0));
    symbol.get(1..1 + len).unwrap_or(&[])
}

/// A push symbol for `esi` of this encoder, for sealing as link kind 7.
pub fn push_symbol(batch: &Batch, esi: u16, symbol: Vec<u8>) -> Option<PushSymbol> {
    let mut sym = heapless::Vec::new();
    sym.extend_from_slice(&symbol).ok()?;
    Some(PushSymbol {
        batch_id: batch.batch_id,
        esi,
        k: batch.k,
        t: batch.t,
        symbol: sym,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{ChannelSecret, LinkKeys, MemberKeys};
    use crate::link::{open_batch, open_push_symbol, seal_batch, seal_push_symbol};
    use crate::types::{DepotId, StoreEpoch};
    use alloc::vec;

    const DEPOT: DepotId = DepotId([1, 2, 3, 4]);
    const EPOCH: StoreEpoch = StoreEpoch(0x1234);
    const SEND_COUNTER: u32 = 0x0003_0102;
    const BATCH_ID: u16 = 0x0102;

    // Expected values from tools/crosscheck/push.py: prefixes and link packets
    // from the wire format, repair symbols from the plain RFC 6330 encoder
    // in conformance/rfc6330/reference.
    const PREFIXES: [&str; 3] = ["3dc88227", "8cfbe823", "a7b7d970"];
    const SOURCE: [&str; 3] = [
        "28000000151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11",
        "19010000161d242b323940474e555c636a71787f868d949ba2a9000000000000000000000000000000",
        "21020000171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe200000000000000",
    ];
    const REPAIR: [&str; 3] = [
        "f9f60000960280af9703dce8da0050addb0159b69206183793079843fdd90556acd2e7eef5fc030a11",
        "f46700008eb5b543e5de3ab29f633795f4087a503f049761546f3b5789bf18ec7e3fb65d7d964aa181",
        "9f450000703d8714f8b53746e33035196bb884796a27bc2fe2af5c14a9eef3086206f764cc5fe370d8",
    ];
    const BATCH_PACKET: &str =
        "6b1601020304341202010300ec4fa9f9a21075d2dfe72b272665c84c88a6546a2bbddeb1";
    const SOURCE_PACKET: &str = "6b1701020304341202010100e1fad5dc20041da62da769d2386c4943f45dda6c9cef2b02d58c2f2f5760db658f33c9cbe4971560a04e81";
    const REPAIR_PACKET: &str = "6b170102030434120201030039d50370fcd539792a8b80e9491b6ed6cf9b194b7b7338492ca36b9dffea8d0f311a6f9c2f217682a90a2d";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn keys() -> LinkKeys {
        let secret = ChannelSecret(core::array::from_fn(|i| i as u8));
        MemberKeys::derive(&secret).link(DEPOT)
    }

    /// Each payload in canonical form: what a decoder returns.
    fn canon(p: &[Vec<u8>]) -> Vec<Vec<u8>> {
        p.iter()
            .map(|v| {
                let mut c = v.clone();
                canonicalize(&mut c);
                c
            })
            .collect()
    }

    /// The three payloads tools/crosscheck/push.py pins, as heard: their MAC
    /// fields are not zero.
    fn payloads() -> Vec<Vec<u8>> {
        [40usize, 25, 33]
            .iter()
            .enumerate()
            .map(|(j, &n)| (0..n).map(|i| ((7 * i + j) & 0xff) as u8).collect())
            .collect()
    }

    fn refs(p: &[Vec<u8>]) -> Vec<&[u8]> {
        p.iter().map(|v| v.as_slice()).collect()
    }

    fn encoder(p: &[Vec<u8>]) -> (BatchEncoder, Batch) {
        BatchEncoder::new(BATCH_ID, &refs(p)).unwrap()
    }

    /// Deterministic payloads for the large cases: a fixed LCG seed.
    fn lcg_payloads(k: usize, len: usize) -> Vec<Vec<u8>> {
        let mut s: u32 = 0x1234_5678;
        (0..k)
            .map(|i| {
                // One payload is the full length, so T is as asked.
                let n = if i == 0 { len } else { 1 + (i * 37) % len };
                (0..n)
                    .map(|_| {
                        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        (s >> 24) as u8
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn k3_vector_matches_python_crosscheck() {
        let p = payloads();
        let (mut enc, batch) = encoder(&p);
        assert_eq!((batch.batch_id, batch.k, batch.t), (BATCH_ID, 3, 41));
        for (i, want) in PREFIXES.iter().enumerate() {
            assert_eq!(batch.prefixes[i].0.to_vec(), hex(want), "prefix {i}");
        }
        for (i, want) in SOURCE.iter().enumerate() {
            assert_eq!(enc.source_symbol(i as u16), hex(want), "source {i}");
        }
        let repairs = enc.repair_symbols(3);
        for (i, want) in REPAIR.iter().enumerate() {
            assert_eq!(repairs[i].0, 3 + i as u16);
            assert_eq!(repairs[i].1, hex(want), "repair {i}");
        }

        let keys = keys();
        let batch_packet = seal_batch(&keys, DEPOT, EPOCH, SEND_COUNTER, &batch, 0).unwrap();
        assert_eq!(batch_packet.as_slice(), hex(BATCH_PACKET).as_slice());
        assert_eq!(batch_packet.len(), 24 + 4 * 3);
        let (hdr, opened) = open_batch(&keys, &batch_packet).unwrap();
        assert_eq!(opened, batch);
        assert_eq!(hdr.n, SEND_COUNTER.to_le_bytes());

        let sym = push_symbol(&batch, 1, enc.source_symbol(1)).unwrap();
        let packet = seal_push_symbol(&keys, DEPOT, EPOCH, &sym, 0).unwrap();
        assert_eq!(packet.as_slice(), hex(SOURCE_PACKET).as_slice());
        assert_eq!(packet.len(), 14 + 41);
        assert_eq!(open_push_symbol(&keys, &packet).unwrap().1, sym);

        let sym = push_symbol(&batch, 3, repairs[0].1.clone()).unwrap();
        let packet = seal_push_symbol(&keys, DEPOT, EPOCH, &sym, 0).unwrap();
        assert_eq!(packet.as_slice(), hex(REPAIR_PACKET).as_slice());
        assert_eq!(open_push_symbol(&keys, &packet).unwrap().1, sym);
    }

    #[test]
    fn repair_symbols_continue_where_they_stopped() {
        let p = payloads();
        let (mut a, _) = encoder(&p);
        let (mut b, _) = encoder(&p);
        let mut two = a.repair_symbols(2);
        two.extend(a.repair_symbols(2));
        assert_eq!(two, b.repair_symbols(4));
        assert_eq!(two[3].0, 6);
    }

    #[test]
    fn one_stored_packet_missing_decodes_from_its_source_symbol() {
        let p = payloads();
        let (enc, batch) = encoder(&p);
        let held = |prefix: &Prefix| {
            (*prefix != batch.prefixes[1])
                .then(|| p.iter().find(|v| prefix_of(v) == *prefix).cloned().unwrap())
        };
        let mut dec = BatchDecoder::with_batch(&batch, held);
        assert_eq!(dec.missing_bitmap(), 0b010);
        assert_eq!(dec.needed(), 1);
        assert_eq!(dec.decode(), None);
        dec.add_symbol(1, &enc.source_symbol(1));
        assert_eq!(dec.missing_bitmap(), 0);
        assert_eq!(dec.needed(), 0);
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn a_listener_holding_copies_with_other_mac_bytes_decodes() {
        let p = payloads();
        let (mut enc, batch) = encoder(&canon(&p));
        // The listener heard packets 0 and 2 with MAC bytes that are neither
        // the depot's zeros nor what the sender sent.
        let variant = |i: usize| {
            let mut v = p[i].clone();
            v[1] ^= 0x5a;
            v[2] = 0xff;
            v
        };
        let held = |prefix: &Prefix| {
            let i = batch.prefixes.iter().position(|x| x == prefix).unwrap();
            (i != 1).then(|| variant(i))
        };
        let mut dec = BatchDecoder::with_batch(&batch, held);
        assert_eq!(dec.missing_bitmap(), 0b010);
        for (esi, sym) in enc.repair_symbols(1) {
            dec.add_symbol(esi, &sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn source_symbols_are_canonical_whatever_the_encoder_is_given() {
        let p = payloads();
        let (a, ba) = encoder(&p);
        let (b, bb) = encoder(&canon(&p));
        assert_eq!(ba, bb);
        for esi in 0..3 {
            assert_eq!(a.source_symbol(esi), b.source_symbol(esi));
            assert_eq!(&a.source_symbol(esi)[2..4], &[0, 0]);
        }
        // A source symbol heard with its MAC field flipped decodes the same.
        let mut dec = BatchDecoder::with_batch(&ba, |_| None);
        let mut flipped = a.source_symbol(0);
        flipped[2] ^= 0x33;
        dec.add_symbol(0, &flipped);
        dec.add_symbol(1, &a.source_symbol(1));
        dec.add_symbol(2, &a.source_symbol(2));
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn one_stored_packet_missing_decodes_from_a_repair_symbol() {
        let p = payloads();
        let (mut enc, batch) = encoder(&p);
        let held = |prefix: &Prefix| {
            (*prefix != batch.prefixes[2])
                .then(|| p.iter().find(|v| prefix_of(v) == *prefix).cloned().unwrap())
        };
        let mut dec = BatchDecoder::with_batch(&batch, held);
        assert_eq!(dec.missing_bitmap(), 0b100);
        for (esi, sym) in enc.repair_symbols(1) {
            dec.add_symbol(esi, &sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn batch_packet_missing_needs_k_plus_2_and_decodes_from_any_k() {
        let p = payloads();
        let (mut enc, _) = encoder(&p);
        let mut dec = BatchDecoder::from_symbol(BATCH_ID, 3, 41);
        assert_eq!(dec.needed(), 5);
        assert_eq!(dec.missing_bitmap(), 0);
        let repairs = enc.repair_symbols(5);
        dec.add_symbol(0, &enc.source_symbol(0));
        dec.add_symbol(repairs[0].0, &repairs[0].1);
        assert_eq!(dec.decode(), None);
        dec.add_symbol(repairs[3].0, &repairs[3].1);
        assert_eq!(dec.decode(), Some(canon(&p)));

        // Repairs alone decode too.
        let mut dec = BatchDecoder::from_symbol(BATCH_ID, 3, 41);
        for (esi, sym) in &repairs[..3] {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn k32_t148_decodes_with_five_missing_and_count_plus_2_repairs() {
        let p = lcg_payloads(32, 147);
        let (mut enc, batch) = encoder(&p);
        assert_eq!((batch.k, batch.t), (32, 148));
        let missing = [3usize, 9, 10, 20, 31];
        let held = |prefix: &Prefix| {
            let i = batch.prefixes.iter().position(|x| x == prefix).unwrap();
            (!missing.contains(&i)).then(|| p[i].clone())
        };
        let mut dec = BatchDecoder::with_batch(&batch, held);
        assert_eq!(dec.needed(), 5);
        assert_eq!(dec.missing_bitmap().count_ones(), 5);
        let repairs = enc.repair_symbols(dec.needed() + 2);
        assert_eq!(repairs.len(), 7);
        for (esi, sym) in &repairs {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn sizes_on_air() {
        let keys = keys();
        for k in 1..=32usize {
            let p = lcg_payloads(k, 10);
            let (_, batch) = encoder(&p);
            let packet = seal_batch(&keys, DEPOT, EPOCH, 5, &batch_with_id(&batch, 5), 0).unwrap();
            assert_eq!(packet.len(), 24 + 4 * k, "K {k}");
        }
        for t in 2..=148usize {
            let p = lcg_payloads(2, t - 1);
            let (enc, batch) = encoder(&p);
            assert_eq!(usize::from(batch.t), t);
            let sym = push_symbol(&batch, 0, enc.source_symbol(0)).unwrap();
            let packet = seal_push_symbol(&keys, DEPOT, EPOCH, &sym, 0).unwrap();
            assert_eq!(packet.len(), 14 + t, "T {t}");
        }
        // 162 bytes along 10 path bytes fits; 11 does not.
        let p = lcg_payloads(2, 147);
        let (enc, batch) = encoder(&p);
        let sym = push_symbol(&batch, 0, enc.source_symbol(0)).unwrap();
        assert_eq!(
            seal_push_symbol(&keys, DEPOT, EPOCH, &sym, 10)
                .unwrap()
                .len(),
            162
        );
        assert_eq!(
            seal_push_symbol(&keys, DEPOT, EPOCH, &sym, 11),
            Err(Error::TooLong)
        );
    }

    fn batch_with_id(batch: &Batch, id: u16) -> Batch {
        Batch {
            batch_id: id,
            ..batch.clone()
        }
    }

    #[test]
    fn a_batch_whose_prefix_matches_nothing_never_decodes() {
        let p = payloads();
        let (mut enc, mut batch) = encoder(&p);
        batch.prefixes[1] = Prefix([0xde, 0xad, 0xbe, 0xef]);
        let mut dec = BatchDecoder::with_batch(&batch, |_| None);
        for esi in 0..3 {
            dec.add_symbol(esi, &enc.source_symbol(esi));
        }
        // Source symbol 1 does not match its prefix, so it is not taken.
        assert_eq!(dec.missing_bitmap(), 0b010);
        assert_eq!(dec.decode(), None);
        // Nor does any decode that recovers it.
        for (esi, sym) in enc.repair_symbols(4) {
            dec.add_symbol(esi, &sym);
        }
        assert_eq!(dec.decode(), None);

        // A held payload that does not match its prefix is not trusted.
        let held = |prefix: &Prefix| (*prefix == batch.prefixes[1]).then(|| p[0].clone());
        let dec = BatchDecoder::with_batch(&batch, held);
        assert_eq!(dec.missing_bitmap(), 0b111);
    }

    #[test]
    fn a_forged_source_symbol_is_refused_and_the_genuine_one_taken() {
        let p = payloads();
        let (enc, batch) = encoder(&p);
        let mut dec = BatchDecoder::with_batch(&batch, |_| None);
        let mut forged = enc.source_symbol(0);
        forged[5] ^= 0xff;
        dec.add_symbol(0, &forged);
        dec.add_symbol(1, &enc.source_symbol(1));
        dec.add_symbol(2, &enc.source_symbol(2));
        assert_eq!(dec.missing_bitmap(), 0b001);
        assert_eq!(dec.decode(), None);
        dec.add_symbol(0, &enc.source_symbol(0));
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    /// The listener of the K = 32 case: five packets missing, so it needs
    /// five symbols and the depot sends seven repairs.
    fn k32_listener() -> (Vec<Vec<u8>>, BatchEncoder, BatchDecoder) {
        let p = lcg_payloads(32, 147);
        let (enc, batch) = encoder(&p);
        let missing = [3usize, 9, 10, 20, 31];
        let held = |prefix: &Prefix| {
            let i = batch.prefixes.iter().position(|x| x == prefix).unwrap();
            (!missing.contains(&i)).then(|| p[i].clone())
        };
        let dec = BatchDecoder::with_batch(&batch, held);
        (p, enc, dec)
    }

    /// What an outsider can inject: a genuine symbol with bits flipped
    /// (AES-CTR passes the flips through to the plaintext).
    fn flipped(sym: &[u8]) -> Vec<u8> {
        let mut f = sym.to_vec();
        f[0] ^= 0x01;
        f[40] ^= 0x80;
        f
    }

    #[test]
    fn a_forged_repair_heard_first_does_not_cost_the_batch() {
        let (p, mut enc, mut dec) = k32_listener();
        let repairs = enc.repair_symbols(7);
        // The forgery is heard before the genuine symbol for its ESI.
        dec.add_symbol(repairs[0].0, &flipped(&repairs[0].1));
        for (esi, sym) in &repairs {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn a_forged_repair_at_an_esi_never_sent_does_not_cost_the_batch() {
        let (p, mut enc, mut dec) = k32_listener();
        let repairs = enc.repair_symbols(5);
        dec.add_symbol(32 + 40, &[0x5a; 148]);
        for (esi, sym) in &repairs {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn two_forged_repairs_do_not_cost_the_batch() {
        let (p, mut enc, mut dec) = k32_listener();
        let repairs = enc.repair_symbols(7);
        dec.add_symbol(repairs[1].0, &flipped(&repairs[1].1));
        dec.add_symbol(repairs[4].0, &flipped(&repairs[4].1));
        for (esi, sym) in &repairs {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn without_the_batch_packet_accept_rejects_a_forged_decode() {
        let p = payloads();
        let (mut enc, _) = encoder(&p);
        let c = canon(&p);
        // The caller's check: the trailer and inner tag in a listener; here,
        // being one of the genuine payloads.
        let genuine = |x: &[u8]| c.iter().any(|g| g == x);
        let repairs = enc.repair_symbols(5);
        let mut dec = BatchDecoder::from_symbol(BATCH_ID, 3, 41);
        dec.add_symbol(repairs[0].0, &flipped(&repairs[0].1));
        for (esi, sym) in &repairs[..3] {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode_with(genuine, usize::MAX), Some(c.clone()));

        // A forged source symbol too.
        let mut dec = BatchDecoder::from_symbol(BATCH_ID, 3, 41);
        dec.add_symbol(1, &flipped(&enc.source_symbol(1)));
        dec.add_symbol(0, &enc.source_symbol(0));
        dec.add_symbol(1, &enc.source_symbol(1));
        dec.add_symbol(repairs[0].0, &repairs[0].1);
        assert_eq!(dec.decode_with(genuine, usize::MAX), Some(c));
    }

    #[test]
    fn a_failed_search_is_not_repeated_until_a_symbol_arrives() {
        let (p, mut enc, mut dec) = k32_listener();
        let repairs = enc.repair_symbols(6);
        // Five symbols, one forged: nothing checks out.
        dec.add_symbol(repairs[0].0, &flipped(&repairs[0].1));
        for (esi, sym) in &repairs[1..5] {
            dec.add_symbol(*esi, sym);
        }
        assert_eq!(dec.decode(), None);
        assert!(!dec.busy());
        // A copy of a symbol held is not a new symbol.
        dec.add_symbol(repairs[1].0, &repairs[1].1);
        assert!(!dec.busy());
        dec.add_symbol(repairs[5].0, &repairs[5].1);
        assert!(dec.busy());
        assert_eq!(dec.decode(), Some(canon(&p)));
    }

    #[test]
    fn decodes_are_spread_over_calls_and_bounded_per_batch() {
        let (p, mut enc, mut dec) = k32_listener();
        let repairs = enc.repair_symbols(7);
        dec.add_symbol(repairs[0].0, &flipped(&repairs[0].1));
        for (esi, sym) in &repairs {
            dec.add_symbol(*esi, sym);
        }
        // One decode per call: the first fails, the second leaves out the
        // forgery and the genuine symbol for its ESI takes its place.
        assert_eq!(dec.decode_with(|_| true, 1), None);
        assert!(dec.busy());
        assert_eq!(dec.spent, 1);
        assert_eq!(dec.decode_with(|_| true, 1), Some(canon(&p)));
        assert_eq!(dec.spent, 2);
        assert!(!dec.busy());

        // A search stops after K + SEARCH_EXTRA decodes, and a batch after
        // MAX_DECODES: then it is spent.
        let (_, mut enc, mut dec) = k32_listener();
        let repairs = enc.repair_symbols(5);
        for (esi, sym) in &repairs {
            dec.add_symbol(*esi, &flipped(sym));
        }
        assert_eq!(dec.decode(), None);
        assert!(dec.spent <= 32 + SEARCH_EXTRA as u16);
        let mut noise = 0x10u8;
        while !dec.spent() {
            noise += 1;
            dec.add_symbol(32 + 10, &[noise; 148]);
            assert_eq!(dec.decode(), None);
            assert!(noise < 0xff, "never spent");
        }
        assert_eq!(dec.spent, MAX_DECODES);
        assert!(!dec.busy());
    }

    #[test]
    fn encoder_refuses_bad_batches() {
        assert!(BatchEncoder::new(1, &[]).is_err());
        let one: &[u8] = &[1];
        let many = vec![one; 33];
        assert!(BatchEncoder::new(1, &many).is_err());
        let empty: &[u8] = &[];
        assert!(BatchEncoder::new(1, &[one, empty]).is_err());
        let long = [0u8; 148];
        assert_eq!(BatchEncoder::new(1, &[&long]).err(), Some(Error::TooLong));
        let ok = [0u8; 147];
        assert!(BatchEncoder::new(1, &[&ok]).is_ok());
        let (enc, _) = BatchEncoder::new(1, &[one]).unwrap();
        assert!(enc.source_symbol(1).is_empty());
        assert!(enc.source_symbol(u16::MAX).is_empty());
    }

    #[test]
    fn repair_stops_at_esi_65535() {
        let (mut enc, _) = BatchEncoder::new(1, &[&[1, 2][..]]).unwrap();
        enc.issued = 65_532;
        let r = enc.repair_symbols(10);
        assert_eq!(r.len(), 3);
        assert_eq!(r.last().unwrap().0, u16::MAX);
        assert!(enc.repair_symbols(1).is_empty());
    }

    #[test]
    fn hostile_input_is_ignored_and_memory_is_bounded() {
        let p = payloads();
        let (enc, _) = encoder(&p);
        let mut dec = BatchDecoder::from_symbol(BATCH_ID, 3, 41);
        dec.add_symbol(0, &[0u8; 40]);
        dec.add_symbol(0, &[0u8; 42]);
        dec.add_symbol(0, &[]);
        // A length byte above T - 1 is not a source symbol.
        dec.add_symbol(0, &[200u8; 41]);
        assert_eq!(dec.held_symbols(), 0);
        // Repair ESIs from K + 256 up are ignored.
        dec.add_symbol(3 + 256, &[1u8; 41]);
        dec.add_symbol(u16::MAX, &[1u8; 41]);
        assert_eq!(dec.held_symbols(), 0);
        for esi in 3..=u16::MAX {
            dec.add_symbol(esi, &[1u8; 41]);
        }
        // Past MAX_HEARD candidates nothing more is kept.
        assert_eq!(dec.heard.len(), MAX_HEARD);
        dec.add_symbol(3, &[2u8; 41]);
        assert_eq!(dec.heard.len(), MAX_HEARD);
        // Copies do not count twice; different symbols for one ESI are both
        // kept, but count once towards the symbols held.
        let mut dec = BatchDecoder::from_symbol(BATCH_ID, 3, 41);
        dec.add_symbol(1, &enc.source_symbol(1));
        dec.add_symbol(1, &enc.source_symbol(1));
        dec.add_symbol(7, &[1u8; 41]);
        dec.add_symbol(7, &[2u8; 41]);
        dec.add_symbol(7, &[2u8; 41]);
        assert_eq!(dec.heard.len(), 3);
        assert_eq!(dec.held_symbols(), 2);

        // Out of range K or T give a decoder that does nothing.
        for (k, t) in [(0u8, 41u8), (33, 41), (3, 0), (3, 1), (3, 149), (255, 255)] {
            let mut dec = BatchDecoder::from_symbol(1, k, t);
            dec.add_symbol(0, &vec![0u8; usize::from(t)]);
            assert_eq!(dec.needed(), 0);
            assert_eq!(dec.missing_bitmap(), 0);
            assert_eq!(dec.decode(), None);
        }
    }
}

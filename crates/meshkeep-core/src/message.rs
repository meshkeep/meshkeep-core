//! Message identity, attempts and stream gaps (wire format section 3,
//! "Message identity" and "Retries", and section 4).
//!
//! A message is `(sender prefix, sender epoch, sequence, digest)`. Another
//! attempt, a copy or another piece has the same four values and is shown
//! once; the same slot with a different digest is a conflict and both are
//! kept. Each `(prefix, epoch)` pair is a stream that starts at sequence 0,
//! and gaps are tracked per stream within 32 of the highest sequence seen.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use rand_core::RngCore;

use crate::channel;
use crate::error::Error;
use crate::identity::content_hash;
use crate::keys::MemberKeys;
use crate::record::{RecordHeader, set_attempt};
use crate::types::{PacketHash, Prefix};

/// A receiver chases gaps only this far above the highest sequence seen.
const GAP_WINDOW: i64 = 32;

/// Attempt values per piece: 0 to 15.
const ATTEMPTS: u8 = 16;

/// Shortest record: fixed header (16) and tag (8).
const MIN_RECORD: usize = 24;

/// The four values that identify a message.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct MessageId {
    pub sender_prefix: [u8; 4],
    pub sender_epoch: u16,
    pub sequence: u32,
    /// The tag for text and invite updates; the object digest for coded
    /// symbols.
    pub digest: [u8; 8],
}

impl MessageId {
    /// The identity of a record with this header and digest.
    pub fn from_header(hdr: &RecordHeader, digest: [u8; 8]) -> Self {
        Self {
            sender_prefix: hdr.sender_prefix,
            sender_epoch: hdr.sender_epoch,
            sequence: hdr.sequence,
            digest,
        }
    }

    fn slot(&self) -> ([u8; 4], u16, u32) {
        (self.sender_prefix, self.sender_epoch, self.sequence)
    }
}

/// A sender's counter for one channel: a random epoch and the next sequence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SenderStream {
    pub epoch: u16,
    pub next_sequence: u32,
}

impl SenderStream {
    /// A new counter at sequence 0 with a random epoch that is not in
    /// `avoid`, the epochs this client remembers using.
    ///
    /// Loops until it draws a free value, so `avoid` must not hold all
    /// 65536 epochs.
    pub fn new(rng: &mut impl RngCore, avoid: &[u16]) -> Self {
        loop {
            let epoch = (rng.next_u32() >> 16) as u16;
            if !avoid.contains(&epoch) {
                return Self {
                    epoch,
                    next_sequence: 0,
                };
            }
        }
    }

    /// The next sequence number. Stays at `u32::MAX` once spent; a client
    /// that gets there makes a new stream.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u32 {
        let sequence = self.next_sequence;
        self.next_sequence = sequence.saturating_add(1);
        sequence
    }
}

/// The `GRP_DATA` payload and content hash of one attempt value of a record.
///
/// Only the attempt byte differs between attempts, so the tag and body are
/// the same and the hash is new. The payload carries the real outer MAC; the
/// hash is the [content hash](crate::identity::content_hash), which ignores
/// it (wire format section 4).
///
/// Errors: `BadLength` for a record under 24 bytes, `TooLong` over 125, and
/// `Invalid` for an attempt over 15.
pub fn attempt(
    keys: &MemberKeys,
    record: &[u8],
    attempt: u8,
) -> Result<(heapless::Vec<u8, 184>, PacketHash), Error> {
    if attempt >= ATTEMPTS {
        return Err(Error::Invalid("attempt is 0 to 15"));
    }
    if record.len() < MIN_RECORD {
        return Err(Error::BadLength);
    }
    let mut copy = heapless::Vec::<u8, { channel::MAX_RECORD }>::new();
    copy.extend_from_slice(record).map_err(|_| Error::TooLong)?;
    set_attempt(&mut copy, attempt);
    let payload = channel::seal(keys, &copy)?;
    let hash = content_hash(&payload);
    Ok((payload, hash))
}

/// The content hash prefixes of attempts 0 to 15, in attempt order. A member
/// holding a record ignores these in announcements.
///
/// Errors as [`attempt`] for the record.
pub fn attempt_prefixes(keys: &MemberKeys, record: &[u8]) -> Result<[Prefix; 16], Error> {
    let mut out = [Prefix([0; 4]); 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = attempt(keys, record, i as u8)?.1.prefix();
    }
    Ok(out)
}

/// What an index made of a message it was given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seen {
    /// Not seen before, and its slot was empty.
    New,
    /// The same four values as one already held.
    Duplicate,
    /// Its slot holds a message with another digest. Both are kept.
    Conflict,
}

/// Every message seen, by slot. A slot holds each digest claimed for it.
#[derive(Clone, Default, Debug)]
pub struct MessageIndex {
    slots: BTreeMap<([u8; 4], u16, u32), Vec<[u8; 8]>>,
    /// Long messages already decoded and reported, so a late repair piece
    /// never reports one twice after the small shown list has moved on.
    long_done: BTreeSet<([u8; 4], u16, u32, [u8; 8])>,
}

impl MessageIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks a long message as decoded and reported.
    pub fn mark_long_done(&mut self, id: &MessageId) {
        self.long_done
            .insert((id.sender_prefix, id.sender_epoch, id.sequence, id.digest));
    }

    /// True if this long message was already decoded and reported.
    pub fn long_done(&self, id: &MessageId) -> bool {
        self.long_done
            .contains(&(id.sender_prefix, id.sender_epoch, id.sequence, id.digest))
    }

    /// Records a message. A digest that conflicts with one held is kept as
    /// well and reports `Conflict` once; the same four values again are
    /// `Duplicate`.
    pub fn insert(&mut self, id: MessageId) -> Seen {
        let digests = self.slots.entry(id.slot()).or_default();
        if digests.contains(&id.digest) {
            Seen::Duplicate
        } else {
            digests.push(id.digest);
            if digests.len() == 1 {
                Seen::New
            } else {
                Seen::Conflict
            }
        }
    }

    /// True if this exact message is held.
    pub fn contains(&self, id: &MessageId) -> bool {
        self.slots
            .get(&id.slot())
            .is_some_and(|d| d.contains(&id.digest))
    }

    /// Digests held for a slot: more than one is a conflict.
    pub fn digests(&self, prefix: [u8; 4], epoch: u16, sequence: u32) -> &[[u8; 8]] {
        self.slots
            .get(&(prefix, epoch, sequence))
            .map_or(&[], Vec::as_slice)
    }
}

/// A change to what a stream is known to lack.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GapChange {
    /// This sequence is below one seen and has not arrived.
    Missing(u32),
    /// A missing sequence arrived.
    Filled(u32),
    /// The sequence jumped over 32 above the highest seen: an unknown number
    /// are missing, to be resolved by a list from a depot.
    UnknownMissing,
}

/// Gap tracking for one stream, a `(prefix, epoch)` pair. Keep one per
/// stream. Fixed size: it chases gaps only in the 32 sequences below the
/// highest seen, and a gap that falls out of that window is no longer chased.
#[derive(Clone, Copy, Default, Debug)]
pub struct StreamGaps {
    highest: Option<u32>,
    /// Bit k set: sequence `highest - 1 - k` is missing.
    missing: u32,
    unknown: bool,
}

impl StreamGaps {
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes that a message of this sequence arrived and returns what
    /// changed. The first sequence seen counts from 0, so a missing start is
    /// reported.
    pub fn on_sequence(&mut self, seq: u32) -> Vec<GapChange> {
        let mut changes = Vec::new();
        // Distance above the highest seen; the first sequence counts as
        // above -1.
        let highest = self.highest.map_or(-1, i64::from);
        let d = i64::from(seq) - highest;

        if d >= 1 {
            if d > GAP_WINDOW {
                self.unknown = true;
                self.missing = 0;
                changes.push(GapChange::UnknownMissing);
            } else {
                // d is 1 to 32, so the shift is under 64 and the cast fits.
                let shifted = (u64::from(self.missing) << d) as u32;
                let fresh = (1u64 << (d - 1)) as u32 - 1;
                self.missing = shifted | fresh;
                for s in (highest + 1)..i64::from(seq) {
                    changes.push(GapChange::Missing(s as u32));
                }
            }
            self.highest = Some(seq);
        } else if d < 0 {
            let k = -d - 1;
            if k < GAP_WINDOW && self.missing & (1 << k) != 0 {
                self.missing &= !(1 << k);
                changes.push(GapChange::Filled(seq));
            }
        }
        changes
    }

    /// The highest sequence seen.
    pub fn highest(&self) -> Option<u32> {
        self.highest
    }

    /// Sequences known missing and still chased, ascending.
    pub fn missing(&self) -> impl Iterator<Item = u32> + '_ {
        let highest = self.highest;
        (0..32u32).rev().filter_map(move |k| {
            if self.missing & (1 << k) != 0 {
                highest.map(|h| h - 1 - k)
            } else {
                None
            }
        })
    }

    /// True once a jump of more than 32 has been seen.
    pub fn has_unknown_missing(&self) -> bool {
        self.unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;
    use alloc::collections::BTreeSet;
    use alloc::vec;

    /// A fixed-seed xorshift generator, so tests repeat exactly.
    struct Xorshift(u64);

    impl RngCore for Xorshift {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest {
                *b = self.next_u32() as u8;
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn keys() -> MemberKeys {
        MemberKeys::derive(&ChannelSecret(core::array::from_fn(|i| i as u8)))
    }

    /// The text record of tools/crosscheck/record.py.
    fn record() -> Vec<u8> {
        hex(concat!(
            "11001122334434120700000000f153655ec0c5b8d94426ee37b43fc109ad71cb",
            "103db5747353c9644662cfb265"
        ))
    }

    const TAG: &str = "53c9644662cfb265";
    const ATTEMPT_0: (&str, &str) = (
        "be2a52a825952abc5abf6cd053817044af71bac8007652d88afcf699b2eba77e655576b7b012083afd1154b46650c3a0d9f9f172cd34f698b525189d33ed1f57821403",
        "9afae5a424c4b055",
    );
    const ATTEMPT_1: (&str, &str) = (
        "be47e3a772fa056a78b3c9a96b9d92b963ede7c8007652d88afcf699b2eba77e655576b7b012083afd1154b46650c3a0d9f9f1f5c978179906089d29e1674c75dc79e3",
        "c35f52c659eef250",
    );
    const ATTEMPT_15: (&str, &str) = (
        "be99b77c0f8b685a1d819f77d5ebfe8e67f141c8007652d88afcf699b2eba77e655576b7b012083afd1154b46650c3a0d9f9f123fbb23d6008bf7270ff5954a58101d3",
        "d4b4a8a2156beca2",
    );

    #[test]
    fn attempts_match_python_crosscheck() {
        for (n, (payload, hash)) in [(0, ATTEMPT_0), (1, ATTEMPT_1), (15, ATTEMPT_15)] {
            let (p, h) = attempt(&keys(), &record(), n).unwrap();
            assert_eq!(p.as_slice(), hex(payload).as_slice(), "attempt {n}");
            assert_eq!(h.0.as_slice(), hex(hash).as_slice(), "attempt {n}");
        }
    }

    #[test]
    fn attempt_1_has_same_tag_and_body_and_a_new_hash() {
        let k = keys();
        let rec = record();
        let (p0, h0) = attempt(&k, &rec, 0).unwrap();
        let (p1, h1) = attempt(&k, &rec, 1).unwrap();
        assert_ne!(h0, h1);
        assert_ne!(p0, p1);
        let r0 = channel::open(&k, &p0).unwrap();
        let r1 = channel::open(&k, &p1).unwrap();
        assert_eq!(r0[1], 0);
        assert_eq!(r1[1], 1);
        assert_eq!(r0[..1], r1[..1]);
        assert_eq!(r0[2..], r1[2..]);
        assert_eq!(hex(TAG).as_slice(), &r1[r1.len() - 8..]);
    }

    #[test]
    fn attempt_ignores_the_attempt_byte_already_in_the_record() {
        let k = keys();
        let mut rec = record();
        rec[1] = 9;
        assert_eq!(
            attempt(&k, &rec, 0).unwrap(),
            attempt(&k, &record(), 0).unwrap()
        );
    }

    #[test]
    fn prefixes_cover_sixteen_distinct_attempts() {
        let k = keys();
        let prefixes = attempt_prefixes(&k, &record()).unwrap();
        assert_eq!(prefixes[0], PacketHash(hex_array(ATTEMPT_0.1)).prefix());
        assert_eq!(prefixes[1], PacketHash(hex_array(ATTEMPT_1.1)).prefix());
        assert_eq!(prefixes[15], PacketHash(hex_array(ATTEMPT_15.1)).prefix());
        let distinct: BTreeSet<[u8; 4]> = prefixes.iter().map(|p| p.0).collect();
        assert_eq!(distinct.len(), 16);
    }

    fn hex_array(s: &str) -> [u8; 8] {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn bad_inputs_are_errors_not_panics() {
        let k = keys();
        assert!(matches!(attempt(&k, &record(), 16), Err(Error::Invalid(_))));
        assert_eq!(attempt(&k, &record()[..23], 0), Err(Error::BadLength));
        assert_eq!(attempt(&k, &[], 0), Err(Error::BadLength));
        assert!(attempt(&k, &[0; 125], 0).is_ok());
        for len in 126..=141 {
            assert_eq!(attempt(&k, &alloc::vec![0; len], 0), Err(Error::TooLong));
            assert_eq!(
                attempt_prefixes(&k, &alloc::vec![0; len]),
                Err(Error::TooLong)
            );
        }
        assert_eq!(attempt_prefixes(&k, &record()[..23]), Err(Error::BadLength));
    }

    #[test]
    fn gap_outside_the_window_is_dropped_and_memory_is_fixed() {
        let mut g = StreamGaps::new();
        g.on_sequence(0);
        assert_eq!(g.on_sequence(5).len(), 4);
        // 33 above 5: the old gaps age out.
        g.on_sequence(38);
        assert!(g.missing().all(|s| s > 5));
        assert!(g.on_sequence(3).is_empty());
        // A long run of gaps never holds more than the window.
        let mut seq = 38;
        for _ in 0..1000 {
            seq += 31;
            g.on_sequence(seq);
            assert!(g.missing().count() <= 32);
        }
        assert!(core::mem::size_of::<StreamGaps>() <= 16);
        let v: Vec<u32> = g.missing().collect();
        assert!(v.windows(2).all(|w| w[0] < w[1]));
        assert!(v.iter().all(|&s| s < seq && s + 33 > seq));
    }

    fn id(seq: u32, digest: u8) -> MessageId {
        MessageId {
            sender_prefix: [1, 2, 3, 4],
            sender_epoch: 0x1234,
            sequence: seq,
            digest: [digest; 8],
        }
    }

    #[test]
    fn same_four_values_are_a_duplicate() {
        let mut index = MessageIndex::new();
        assert_eq!(index.insert(id(7, 1)), Seen::New);
        assert_eq!(index.insert(id(7, 1)), Seen::Duplicate);
        assert_eq!(index.insert(id(8, 1)), Seen::New);
    }

    #[test]
    fn same_slot_other_digest_is_a_conflict_and_both_stay() {
        let mut index = MessageIndex::new();
        assert_eq!(index.insert(id(7, 1)), Seen::New);
        assert_eq!(index.insert(id(7, 2)), Seen::Conflict);
        assert!(index.contains(&id(7, 1)));
        assert!(index.contains(&id(7, 2)));
        assert_eq!(index.digests([1, 2, 3, 4], 0x1234, 7).len(), 2);
        assert_eq!(index.insert(id(7, 1)), Seen::Duplicate);
        assert_eq!(index.insert(id(7, 2)), Seen::Duplicate);
        assert_eq!(index.insert(id(7, 3)), Seen::Conflict);
    }

    #[test]
    fn other_epoch_or_prefix_is_another_slot() {
        let mut index = MessageIndex::new();
        index.insert(id(7, 1));
        let mut other = id(7, 2);
        other.sender_epoch = 0x1235;
        assert_eq!(index.insert(other), Seen::New);
        let mut other = id(7, 2);
        other.sender_prefix = [9, 9, 9, 9];
        assert_eq!(index.insert(other), Seen::New);
    }

    #[test]
    fn id_from_header_uses_the_record_fields() {
        let hdr = RecordHeader::parse(&record()).unwrap();
        let id = MessageId::from_header(&hdr, hex_array(TAG));
        assert_eq!(id.sender_prefix, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(id.sender_epoch, 0x1234);
        assert_eq!(id.sequence, 7);
    }

    #[test]
    fn gap_reported_then_filled() {
        let mut g = StreamGaps::new();
        assert!(g.on_sequence(0).is_empty());
        assert!(g.on_sequence(1).is_empty());
        assert_eq!(g.on_sequence(3), vec![GapChange::Missing(2)]);
        assert_eq!(g.on_sequence(2), vec![GapChange::Filled(2)]);
        assert_eq!(g.missing().count(), 0);
        assert!(g.on_sequence(2).is_empty());
        assert!(g.on_sequence(3).is_empty());
    }

    #[test]
    fn first_seen_sequence_reports_the_missing_start() {
        let mut g = StreamGaps::new();
        let want: Vec<_> = (0..5).map(GapChange::Missing).collect();
        assert_eq!(g.on_sequence(5), want);
        assert_eq!(g.missing().collect::<Vec<_>>(), vec![0, 1, 2, 3, 4]);
        assert_eq!(g.on_sequence(0), vec![GapChange::Filled(0)]);
    }

    #[test]
    fn jump_of_more_than_32_is_one_unknown_marker() {
        let mut g = StreamGaps::new();
        g.on_sequence(10);
        // 32 above the highest is still chased.
        let changes = g.on_sequence(42);
        assert_eq!(changes.len(), 31);
        assert!(!g.has_unknown_missing());
        // 33 above is not.
        assert_eq!(g.on_sequence(75), vec![GapChange::UnknownMissing]);
        assert!(g.has_unknown_missing());
        assert_eq!(g.highest(), Some(75));
        // The unknown region is not enumerated; an arrival there changes
        // nothing.
        assert!(g.on_sequence(60).is_empty());
    }

    #[test]
    fn first_sequence_window_edges() {
        let mut g = StreamGaps::new();
        assert_eq!(g.on_sequence(31).len(), 31);
        let mut g = StreamGaps::new();
        assert_eq!(g.on_sequence(32), vec![GapChange::UnknownMissing]);
    }

    #[test]
    fn sender_stream_counts_from_zero_and_avoids_epochs() {
        let mut rng = Xorshift(0x1234_5678_9abc_def1);
        let first = SenderStream::new(&mut rng, &[]);
        assert_eq!(first.next_sequence, 0);

        // Avoid the epoch an identical seed would draw, then every epoch a
        // run of draws returns.
        let mut rng = Xorshift(0x1234_5678_9abc_def1);
        let again = SenderStream::new(&mut rng, &[first.epoch]);
        assert_ne!(again.epoch, first.epoch);

        let mut avoid = Vec::new();
        let mut rng = Xorshift(42);
        for _ in 0..200 {
            let s = SenderStream::new(&mut rng, &avoid);
            assert!(!avoid.contains(&s.epoch));
            avoid.push(s.epoch);
        }
    }

    #[test]
    fn sender_stream_next_counts_and_stops_at_max() {
        let mut s = SenderStream {
            epoch: 1,
            next_sequence: 0,
        };
        assert_eq!((s.next(), s.next(), s.next()), (0, 1, 2));
        s.next_sequence = u32::MAX;
        assert_eq!(s.next(), u32::MAX);
        assert_eq!(s.next(), u32::MAX);
    }
}

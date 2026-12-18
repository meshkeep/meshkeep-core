//! Channel view model: one ordered list of items per channel that every UI
//! renders the same way (meshkeep-spec `docs/state-machines.md`, "Display
//! rules"; unknown kinds per `docs/wire-format.md` "Kinds"; conflicts per
//! "Message identity").
//!
//! The view is sans-IO and holds no clock: the caller passes the time a
//! record was first received, in Unix seconds. Identity is the slot
//! `(prefix, epoch, sequence)` plus digest, as [`MessageId`]; a slot holding
//! two digests is a conflict. Own messages enter with
//! [`ChannelView::insert_own`] when queued, and their state follows the
//! [`Outbox`] outputs fed to [`ChannelView::apply`], so Discarded and
//! Retired are shown. An own message shows Queued until it is heard
//! repeated, listed by a depot or reported transmitted by Meshkeep firmware;
//! the outbox's timers never move what is shown on their own.
//!
//! Memory. The view keeps at most [`MAX_SLOTS`] sequences, or the limit given
//! to [`ChannelView::with_limit`]. Past that it drops the oldest by first
//! receipt, never a message still live in the outbox, raises the stream's
//! floor so no false gap appears below it, and shows "earlier messages on the
//! depot", which then stays on. A missing sequence dropped this way is kept as
//! one "messages missing" marker. A limit of 0 disables the view entirely: it
//! keeps no items and allocates nothing.
//!
//! Ordering. Each stream is shown in sequence order from 0, a missing
//! sequence as a gap marker. Across streams an item sorts by its sender
//! timestamp when that is within [`SKEW_SECS`] of when it was first received,
//! otherwise by its receive time. A stream is never reordered by that rule:
//! an item's key is raised to its predecessor's in the same stream, so a late
//! arrival takes the place of its marker and nothing in a stream jumps ahead
//! of an earlier sequence.
//!
//! Gaps. A run of 1 to 32 missing sequences is a [`ViewItem::Gap`]; a longer
//! run is [`ViewItem::UnknownMissing`], since the receiver chases only 32
//! below the highest seen. A gap is `expired` once the caller says so with
//! [`ChannelView::mark_expired`]: the conditions (every pinned depot listed
//! its whole store, and so on) are the caller's to judge.
//!
//! Conflicts. Two digests in one slot give a [`ViewItem::Conflict`] followed
//! by both messages, so a UI can show them side by side. Neither is dropped.
//!
//! Long messages. Coded pieces only mark their slot as present; the message
//! appears once, when the caller passes the decoded text with
//! [`ChannelView::insert_decoded`] after the digest check.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::message::MessageId;
use crate::outbox::{OutboxOutput, OutboxState};
use crate::record::{Content, Opened, RecordHeader};

/// A sender timestamp is trusted when within this many seconds of the time
/// the member first received the message.
pub const SKEW_SECS: u32 = 600;

/// The receiver chases this many sequences below the highest seen; older
/// missing ones are unknown until a depot lists them.
const GAP_WINDOW: u32 = 32;

/// Sequences held per channel.
pub const MAX_SLOTS: usize = 1024;
const _: () = assert!(crate::outbox::MAX_MESSAGES < MAX_SLOTS);

/// A stream: sender prefix and epoch.
pub type StreamKey = ([u8; 4], u16);

/// One line of a channel, in display order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ViewItem {
    Message {
        id: MessageId,
        text: String,
        sender_ts: u32,
        /// When this member first received it, Unix seconds.
        received: u32,
        /// For this member's own messages.
        state: Option<OutboxState>,
    },
    /// Two messages claim one slot. Both messages follow.
    Conflict { a: MessageId, b: MessageId },
    /// Sequences `from` to `to` inclusive have not arrived.
    Gap {
        stream: StreamKey,
        from: u32,
        to: u32,
        expired: bool,
    },
    /// More than 32 sequences are missing; a depot list resolves them.
    UnknownMissing { stream: StreamKey },
    /// A record of a version or kind this code cannot read.
    Unreadable { stream: StreamKey, sequence: u32 },
    /// Older history was not pulled at catch-up.
    EarlierOnDepot,
}

impl ViewItem {
    /// The text a UI shows for items that have a fixed one.
    pub fn label(&self) -> Option<&'static str> {
        match self {
            ViewItem::Unreadable { .. } => Some("a message this version cannot read"),
            ViewItem::EarlierOnDepot => Some("earlier messages on the depot"),
            ViewItem::UnknownMissing { .. } => Some("messages missing"),
            ViewItem::Gap { expired: true, .. } => Some("expired"),
            ViewItem::Gap { .. } => Some("missing"),
            ViewItem::Conflict { .. } => Some("conflict"),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct Entry {
    text: String,
    sender_ts: u32,
    received: u32,
    state: Option<OutboxState>,
}

impl Entry {
    fn key(&self) -> u32 {
        key(self.sender_ts, self.received)
    }
}

fn key(sender_ts: u32, received: u32) -> u32 {
    if sender_ts.abs_diff(received) <= SKEW_SECS {
        sender_ts
    } else {
        received
    }
}

/// One sequence of a stream.
#[derive(Clone, Default, Debug)]
struct Slot {
    /// Decoded messages by digest.
    messages: BTreeMap<[u8; 8], Entry>,
    /// A record this code cannot read: its sender timestamp and receipt.
    unreadable: Option<(u32, u32)>,
    /// Something held that is not shown: a coded piece awaiting decode, or an
    /// invite update.
    present: bool,
    /// When the slot was first filled, for the memory rule.
    seen: u32,
}

#[derive(Clone, Default, Debug)]
struct Stream {
    slots: BTreeMap<u32, Slot>,
    /// Gaps ending at or below this sequence are expired.
    expired_through: Option<u32>,
    /// Sequences below this were dropped to bound memory: not gaps.
    floor: u32,
    /// A gap fell below the floor: shown as one summary marker.
    lost_missing: bool,
}

/// The view of one channel.
#[derive(Clone, Default, Debug)]
pub struct ChannelView {
    streams: BTreeMap<StreamKey, Stream>,
    earlier_on_depot: bool,
    trimmed: bool,
    limit: Option<usize>,
}

impl ChannelView {
    pub fn new() -> Self {
        Self::default()
    }

    /// A view that keeps at most `limit` sequences instead of [`MAX_SLOTS`].
    /// A limit of 0 keeps no view items at all.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }

    /// True when the view is configured to keep no items.
    fn disabled(&self) -> bool {
        self.limit == Some(0)
    }

    /// Adds a record opened from a packet, first received at `received`
    /// (Unix seconds). Text is shown at once; a coded piece only marks its
    /// slot until [`insert_decoded`](Self::insert_decoded); an unknown
    /// version or kind is shown as unreadable; an invite update takes its
    /// slot without showing. A repeat keeps the first receive time.
    pub fn insert_record(&mut self, opened: &Opened, received: u32) {
        if self.disabled() {
            return;
        }
        match opened {
            Opened::Known { hdr, content, tag } => match content {
                Content::Text(text) => {
                    self.add_message(hdr, *tag, text.as_str(), received, None);
                }
                Content::Coded { .. } | Content::InviteUpdate(_) => {
                    if let Some(slot) = self.slot(hdr, received) {
                        slot.present = true;
                    }
                    self.trim();
                }
            },
            Opened::Unreadable { hdr } => {
                if let Some(slot) = self.slot(hdr, received) {
                    slot.unreadable.get_or_insert((hdr.timestamp, received));
                }
                self.trim();
            }
        }
    }

    /// Adds a long message once it is decoded and its digest has checked.
    /// `hdr` is the header of any of its pieces.
    pub fn insert_decoded(
        &mut self,
        hdr: &RecordHeader,
        digest: [u8; 8],
        text: &str,
        received: u32,
    ) {
        if self.disabled() {
            return;
        }
        self.add_message(hdr, digest, text, received, None);
    }

    /// Adds one of this member's own messages when it is queued, so it shows
    /// before it is heard back. `hdr` has the sender's prefix, epoch,
    /// sequence and clock; `digest` is the message digest (the tag).
    pub fn insert_own(&mut self, id: &MessageId, sender_ts: u32, text: &str, received: u32) {
        if self.disabled() {
            return;
        }
        let hdr = RecordHeader {
            version: 1,
            kind: 1,
            attempt: 0,
            sender_prefix: id.sender_prefix,
            sender_epoch: id.sender_epoch,
            sequence: id.sequence,
            timestamp: sender_ts,
        };
        self.add_message(&hdr, id.digest, text, received, Some(OutboxState::Queued));
    }

    /// Takes a state change from the outbox, including Discarded and
    /// Retired, which the outbox reports once and then forgets.
    pub fn apply(&mut self, output: &OutboxOutput) {
        if let OutboxOutput::State { message, state } = output {
            self.set_state(message, Some(*state));
        }
    }

    /// Marks gaps of `stream` that end at or below `through` as expired. The
    /// caller judges the conditions; the mark is kept.
    pub fn mark_expired(&mut self, stream: StreamKey, through: u32) {
        if self.disabled() {
            return;
        }
        let s = self.streams.entry(stream).or_default();
        s.expired_through = Some(s.expired_through.map_or(through, |t| t.max(through)));
    }

    /// Shows or hides the "earlier messages on the depot" line.
    pub fn set_earlier_on_depot(&mut self, earlier: bool) {
        if self.disabled() {
            return;
        }
        self.earlier_on_depot = earlier;
    }

    /// Sets the outbox state shown for one of this member's messages, for
    /// example `Discarded` after the user discards it.
    pub fn set_state(&mut self, id: &MessageId, state: Option<OutboxState>) {
        if let Some(e) = self.entry_mut(id) {
            e.state = state;
        }
    }

    /// The channel in display order.
    pub fn items(&self) -> Vec<ViewItem> {
        if self.disabled() {
            return Vec::new();
        }
        // (key, stream, order within stream, item)
        let mut all: Vec<(u32, StreamKey, usize, ViewItem)> = Vec::new();
        for (&stream, s) in &self.streams {
            let mut local: Vec<(Option<u32>, u32, ViewItem)> = Vec::new();
            let mut prev: Option<u32> = None;
            let mut next = s.floor;
            if s.lost_missing {
                let seen = s.slots.values().next().map_or(0, |x| x.seen);
                local.push((None, seen, ViewItem::UnknownMissing { stream }));
            }
            let highest = s.slots.keys().next_back().copied().unwrap_or(0);
            for (&seq, slot) in &s.slots {
                if seq > next {
                    let to = seq - 1;
                    // The receiver chases only the window below the highest
                    // sequence; older missing ones are unknown.
                    let window = highest.saturating_sub(GAP_WINDOW);
                    if next < window {
                        local.push((prev, slot.seen, ViewItem::UnknownMissing { stream }));
                    }
                    let from = next.max(window);
                    if from <= to {
                        let item = ViewItem::Gap {
                            stream,
                            from,
                            to,
                            expired: s.expired_through.is_some_and(|t| to <= t),
                        };
                        local.push((prev, slot.seen, item));
                    }
                }
                next = next.max(seq.saturating_add(1));
                self.slot_items(stream, seq, slot, &mut prev, &mut local);
            }
            // A gap before any shown item takes the key of what follows.
            let mut following = None;
            for (k, _, _) in local.iter_mut().rev() {
                match k {
                    Some(v) => following = Some(*v),
                    None => *k = following,
                }
            }
            // Nothing visible around a gap: key it by the receipt of the
            // sequence that revealed it.
            for (i, (k, seen, item)) in local.into_iter().enumerate() {
                all.push((k.unwrap_or(seen), stream, i, item));
            }
        }
        // Unique: one entry per stream, `i` unique within it.
        crate::sort::heap_by_key(&mut all, |a| (a.0, a.1, a.2));
        let mut out = Vec::with_capacity(all.len() + 1);
        if self.earlier_on_depot || self.trimmed {
            out.push(ViewItem::EarlierOnDepot);
        }
        out.extend(all.into_iter().map(|(_, _, _, item)| item));
        out
    }

    fn slot_items(
        &self,
        stream: StreamKey,
        seq: u32,
        slot: &Slot,
        prev: &mut Option<u32>,
        out: &mut Vec<(Option<u32>, u32, ViewItem)>,
    ) {
        let mut own: Option<u32> = slot.messages.values().map(Entry::key).min();
        if let Some((ts, rx)) = slot.unreadable {
            let k = key(ts, rx);
            own = Some(own.map_or(k, |o| o.min(k)));
        }
        let Some(own) = own else { return };
        let k = prev.map_or(own, |p| p.max(own));
        *prev = Some(k);

        let digests: Vec<[u8; 8]> = slot.messages.keys().copied().collect();
        let id = |d: [u8; 8]| MessageId {
            sender_prefix: stream.0,
            sender_epoch: stream.1,
            sequence: seq,
            digest: d,
        };
        for &d in digests.iter().skip(1) {
            out.push((
                Some(k),
                slot.seen,
                ViewItem::Conflict {
                    a: id(digests[0]),
                    b: id(d),
                },
            ));
        }
        for &d in &digests {
            let e = &slot.messages[&d];
            out.push((
                Some(k),
                slot.seen,
                ViewItem::Message {
                    id: id(d),
                    text: e.text.clone(),
                    sender_ts: e.sender_ts,
                    received: e.received,
                    state: e.state,
                },
            ));
        }
        if slot.unreadable.is_some() {
            out.push((
                Some(k),
                slot.seen,
                ViewItem::Unreadable {
                    stream,
                    sequence: seq,
                },
            ));
        }
    }

    /// The slot for a header, created if new; `None` for a sequence below
    /// the stream's floor.
    fn slot(&mut self, hdr: &RecordHeader, received: u32) -> Option<&mut Slot> {
        let s = self
            .streams
            .entry((hdr.sender_prefix, hdr.sender_epoch))
            .or_default();
        if hdr.sequence < s.floor {
            return None;
        }
        Some(s.slots.entry(hdr.sequence).or_insert_with(|| Slot {
            seen: received,
            ..Slot::default()
        }))
    }

    fn entry_mut(&mut self, id: &MessageId) -> Option<&mut Entry> {
        if self.disabled() {
            return None;
        }
        self.streams
            .get_mut(&(id.sender_prefix, id.sender_epoch))?
            .slots
            .get_mut(&id.sequence)?
            .messages
            .get_mut(&id.digest)
    }

    fn add_message(
        &mut self,
        hdr: &RecordHeader,
        digest: [u8; 8],
        text: &str,
        received: u32,
        state: Option<OutboxState>,
    ) {
        if let Some(slot) = self.slot(hdr, received) {
            slot.messages.entry(digest).or_insert_with(|| Entry {
                text: String::from(text),
                sender_ts: hdr.timestamp,
                received,
                state,
            });
        }
        self.trim();
    }

    /// Drops the oldest sequences once over the limit, keeping any message
    /// still live in the outbox.
    fn trim(&mut self) {
        if self.disabled() {
            return;
        }
        let limit = self.limit.unwrap_or(MAX_SLOTS);
        let total: usize = self.streams.values().map(|s| s.slots.len()).sum();
        if total <= limit {
            return;
        }
        // Drop from the lowest sequence of a stream, so the floor stays below
        // everything kept. The stream whose lowest slot is oldest goes first.
        let mut over = total - limit;
        while over > 0 {
            let victim = self
                .streams
                .iter()
                .filter_map(|(&k, s)| {
                    let (&seq, slot) = s.slots.iter().next()?;
                    (!slot.live()).then_some((slot.seen, k, seq))
                })
                .min();
            let Some((_, key, seq)) = victim else { break };
            if let Some(s) = self.streams.get_mut(&key) {
                // A missing sequence dropped with its neighbours is kept as
                // one "messages missing" marker, never hidden.
                let span = u64::from(seq) - u64::from(s.floor) + 1;
                if (s.slots.range(s.floor..=seq).count() as u64) < span {
                    s.lost_missing = true;
                }
                s.slots.remove(&seq);
                s.floor = seq.saturating_add(1);
                self.trimmed = true;
            }
            over -= 1;
        }
        self.streams
            .retain(|_, s| !s.slots.is_empty() || s.expired_through.is_some() || s.lost_missing);
    }
}

impl Slot {
    /// Holds a message the outbox is still working on.
    fn live(&self) -> bool {
        self.messages.values().any(|e| {
            matches!(
                e.state,
                Some(
                    OutboxState::Queued
                        | OutboxState::Sent
                        | OutboxState::Waiting
                        | OutboxState::Checking
                        | OutboxState::Held
                )
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{FakeWallClock, WallClock};
    use alloc::vec;

    const A: [u8; 4] = [1, 1, 1, 1];
    const B: [u8; 4] = [2, 2, 2, 2];

    fn hdr(prefix: [u8; 4], seq: u32, ts: u32) -> RecordHeader {
        RecordHeader {
            version: 1,
            kind: 1,
            attempt: 0,
            sender_prefix: prefix,
            sender_epoch: 7,
            sequence: seq,
            timestamp: ts,
        }
    }

    fn text(prefix: [u8; 4], seq: u32, ts: u32, tag: u8, t: &str) -> Opened {
        let mut s = heapless::String::new();
        s.push_str(t).unwrap();
        Opened::Known {
            hdr: hdr(prefix, seq, ts),
            content: Content::Text(s),
            tag: [tag; 8],
        }
    }

    fn texts(v: &ChannelView) -> Vec<String> {
        v.items()
            .into_iter()
            .map(|i| match i {
                ViewItem::Message { text, .. } => text,
                ViewItem::Gap { from, to, .. } => alloc::format!("gap{from}-{to}"),
                other => alloc::format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn stream_in_sequence_order_with_gap_filled_in_place() {
        let clock = FakeWallClock::new(10_000);
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 2, 10_002, 2, "c"), clock.unix_seconds());
        v.insert_record(&text(A, 0, 10_000, 0, "a"), clock.unix_seconds());
        assert_eq!(texts(&v), vec!["a", "gap1-1", "c"]);
        clock.advance(30);
        v.insert_record(&text(A, 1, 10_001, 1, "b"), clock.unix_seconds());
        assert_eq!(texts(&v), vec!["a", "b", "c"]);
    }

    #[test]
    fn missing_start_is_a_gap_and_later_messages_are_not_held_back() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 3, 500, 3, "d"), 500);
        assert_eq!(texts(&v), vec!["gap0-2", "d"]);
    }

    #[test]
    fn duplicate_keeps_first_receipt() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(&text(A, 0, 100, 0, "a"), 150);
        match &v.items()[..] {
            [ViewItem::Message { received, .. }] => assert_eq!(*received, 100),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn across_senders_sender_time_within_ten_minutes() {
        let mut v = ChannelView::new();
        // A sent at 1000 but received late, 500 s after: sender time used.
        v.insert_record(&text(A, 0, 1000, 1, "a"), 1500);
        // B's clock is 5000 s off: receive time (1200) used.
        v.insert_record(&text(B, 0, 6200, 2, "b"), 1200);
        assert_eq!(texts(&v), vec!["a", "b"]);
        // Exactly 600 s still trusts the sender; 601 does not.
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 1000, 1, "a"), 1600);
        v.insert_record(&text(B, 0, 900, 2, "b"), 1501);
        // a keyed 1000 (trusted), b keyed 1501 (received).
        assert_eq!(texts(&v), vec!["a", "b"]);
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 1000, 1, "a"), 1601);
        v.insert_record(&text(B, 0, 900, 2, "b"), 1501);
        // a keyed 1601 (untrusted), b keyed 1501.
        assert_eq!(texts(&v), vec!["b", "a"]);
    }

    #[test]
    fn a_stream_never_reorders_even_with_a_bad_clock() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 5000, 0, "first"), 5000);
        v.insert_record(&text(A, 1, 4000, 1, "second"), 4000);
        v.insert_record(&text(B, 0, 4500, 2, "other"), 4500);
        assert_eq!(texts(&v), vec!["other", "first", "second"]);
    }

    #[test]
    fn long_message_appears_once_after_decode() {
        let mut v = ChannelView::new();
        let digest = [9; 8];
        let piece = |esi| Opened::Known {
            hdr: RecordHeader {
                kind: 2,
                ..hdr(A, 0, 100)
            },
            content: Content::Coded {
                f: 200,
                esi,
                digest,
                symbol: [0; 90],
            },
            tag: [esi; 8],
        };
        v.insert_record(&piece(0), 100);
        v.insert_record(&piece(1), 101);
        assert!(v.items().is_empty());
        v.insert_decoded(&hdr(A, 0, 100), digest, "long text", 102);
        v.insert_decoded(&hdr(A, 0, 100), digest, "long text", 103);
        v.insert_record(&piece(2), 104);
        assert_eq!(texts(&v), vec!["long text"]);
    }

    #[test]
    fn pending_long_message_is_not_a_gap() {
        let mut v = ChannelView::new();
        let piece = Opened::Known {
            hdr: RecordHeader {
                kind: 2,
                ..hdr(A, 1, 100)
            },
            content: Content::Coded {
                f: 200,
                esi: 0,
                digest: [9; 8],
                symbol: [0; 90],
            },
            tag: [0; 8],
        };
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(&piece, 100);
        v.insert_record(&text(A, 2, 100, 2, "c"), 100);
        assert_eq!(texts(&v), vec!["a", "c"]);
    }

    #[test]
    fn conflict_shows_both_messages() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 1, "one"), 100);
        v.insert_record(&text(A, 0, 100, 2, "two"), 101);
        let items = v.items();
        assert_eq!(items.len(), 3);
        let (a, b) = match &items[0] {
            ViewItem::Conflict { a, b } => (*a, *b),
            other => panic!("{other:?}"),
        };
        assert_ne!(a.digest, b.digest);
        assert!(matches!(&items[1], ViewItem::Message { id, .. } if *id == a));
        assert!(matches!(&items[2], ViewItem::Message { id, .. } if *id == b));
    }

    #[test]
    fn unreadable_keeps_its_slot() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(
            &Opened::Unreadable {
                hdr: RecordHeader {
                    version: 2,
                    ..hdr(A, 1, 100)
                },
            },
            100,
        );
        v.insert_record(&text(A, 2, 100, 2, "c"), 100);
        let items = v.items();
        assert_eq!(items.len(), 3);
        assert_eq!(
            items[1],
            ViewItem::Unreadable {
                stream: (A, 7),
                sequence: 1
            }
        );
        assert_eq!(items[1].label(), Some("a message this version cannot read"));
    }

    #[test]
    fn long_run_is_unknown_missing_and_resolves() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(&text(A, 40, 100, 40, "z"), 100);
        assert_eq!(v.items()[1], ViewItem::UnknownMissing { stream: (A, 7) });
        // 32 missing is still a gap.
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(&text(A, 33, 100, 33, "z"), 100);
        assert_eq!(texts(&v)[1], "gap1-32");
    }

    #[test]
    fn expired_gap_is_marked_and_stays() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(&text(A, 3, 100, 3, "d"), 100);
        v.insert_record(&text(A, 6, 100, 6, "g"), 100);
        v.mark_expired((A, 7), 3);
        let gaps: Vec<_> = v
            .items()
            .into_iter()
            .filter_map(|i| match i {
                ViewItem::Gap { from, expired, .. } => Some((from, expired)),
                _ => None,
            })
            .collect();
        assert_eq!(gaps, vec![(1, true), (4, false)]);
        // A late arrival in an expired gap still fills it.
        v.insert_record(&text(A, 1, 100, 1, "b"), 200);
        assert_eq!(texts(&v)[1], "b");
    }

    #[test]
    fn earlier_on_depot_comes_first() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.set_earlier_on_depot(true);
        assert_eq!(v.items()[0], ViewItem::EarlierOnDepot);
        assert_eq!(v.items()[0].label(), Some("earlier messages on the depot"));
        v.set_earlier_on_depot(false);
        assert_eq!(v.items().len(), 1);
    }

    #[test]
    fn own_message_carries_outbox_state() {
        let mut v = ChannelView::new();
        v.insert_record(&text(A, 0, 100, 5, "mine"), 100);
        let id = MessageId {
            sender_prefix: A,
            sender_epoch: 7,
            sequence: 0,
            digest: [5; 8],
        };
        v.set_state(&id, Some(OutboxState::Held));
        assert!(matches!(
            &v.items()[0],
            ViewItem::Message {
                state: Some(OutboxState::Held),
                ..
            }
        ));
        v.set_state(&id, Some(OutboxState::Discarded));
        assert!(matches!(
            &v.items()[0],
            ViewItem::Message {
                state: Some(OutboxState::Discarded),
                ..
            }
        ));
    }

    #[test]
    fn lone_pending_slot_gap_is_keyed_by_its_receipt() {
        let mut v = ChannelView::new();
        v.insert_record(&text(B, 0, 5000, 9, "later"), 5000);
        let piece = Opened::Known {
            hdr: RecordHeader {
                kind: 2,
                ..hdr(A, 3, 100)
            },
            content: Content::Coded {
                f: 200,
                esi: 0,
                digest: [9; 8],
                symbol: [0; 90],
            },
            tag: [0; 8],
        };
        v.insert_record(&piece, 100);
        assert_eq!(texts(&v), vec!["gap0-2", "later"]);
        v.insert_record(&text(B, 1, 50, 8, "x"), 90);
        // The gap (keyed 100) sorts among messages by time, not first.
        assert_eq!(texts(&v)[0], "gap0-2");
        v.insert_record(&text(B, 2, 50, 7, "y"), 50);
        v.insert_record(&text(A, 4, 100, 4, "z"), 100);
        let t = texts(&v);
        assert!(
            t.iter().position(|x| x == "gap0-2").unwrap()
                < t.iter().position(|x| x == "z").unwrap()
        );
    }

    #[test]
    fn memory_is_bounded_and_live_messages_stay() {
        let mut v = ChannelView::with_limit(3);
        let own = MessageId {
            sender_prefix: B,
            sender_epoch: 7,
            sequence: 0,
            digest: [1; 8],
        };
        v.insert_own(&own, 10, "mine", 10);
        for q in 0..6u32 {
            v.insert_record(&text(A, q, 100 + q, q as u8, "m"), 100 + q);
        }
        let items = v.items();
        let msgs = items
            .iter()
            .filter(|i| matches!(i, ViewItem::Message { .. }))
            .count();
        assert_eq!(msgs, 3);
        assert_eq!(items[0], ViewItem::EarlierOnDepot);
        assert!(
            items
                .iter()
                .any(|i| matches!(i, ViewItem::Message { text, .. } if text == "mine"))
        );
        // No false gap for what was dropped.
        assert!(!items.iter().any(|i| matches!(i, ViewItem::Gap { .. })));
        // A late copy of a dropped sequence is ignored.
        v.insert_record(&text(A, 0, 100, 0, "m"), 999);
        assert_eq!(v.items().len(), items.len());
    }

    #[test]
    fn zero_limit_keeps_no_items() {
        let mut v = ChannelView::with_limit(0);
        v.insert_record(&text(A, 0, 100, 0, "a"), 100);
        v.insert_record(&text(A, 2, 100, 2, "c"), 100);
        v.insert_own(
            &MessageId {
                sender_prefix: B,
                sender_epoch: 7,
                sequence: 0,
                digest: [1; 8],
            },
            100,
            "mine",
            100,
        );
        v.insert_decoded(&hdr(A, 0, 100), [9; 8], "long", 100);
        v.mark_expired((A, 7), 3);
        v.set_earlier_on_depot(true);
        v.set_state(
            &MessageId {
                sender_prefix: A,
                sender_epoch: 7,
                sequence: 0,
                digest: [0; 8],
            },
            Some(OutboxState::Sent),
        );
        assert!(v.items().is_empty());
    }

    #[test]
    fn trimming_keeps_late_arrivals_and_gaps_visible() {
        let mut v = ChannelView::with_limit(3);
        for q in [5u32, 2, 3, 4] {
            v.insert_record(&text(A, q, 100, q as u8, "m"), 100 + q);
        }
        // Lowest (2) dropped; the gap below it is summarised, not hidden.
        let items = v.items();
        assert!(items.contains(&ViewItem::UnknownMissing { stream: (A, 7) }));
        assert_eq!(
            items
                .iter()
                .filter(|i| matches!(i, ViewItem::Message { .. }))
                .count(),
            3
        );
        // 3, 4 and 5 are kept, so a late arrival above the floor still lands.
        v.insert_record(&text(B, 0, 100, 9, "o"), 50);
        assert!(
            v.items()
                .contains(&ViewItem::UnknownMissing { stream: (A, 7) })
        );
    }
}

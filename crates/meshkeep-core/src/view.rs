//! Channel view model: one ordered list of items per channel that every UI
//! renders the same way (meshkeep-spec `docs/state-machines.md`, "Display
//! rules"; unknown kinds per `docs/wire-format.md` "Kinds"; conflicts per
//! "Message identity").
//!
//! The view is sans-IO and holds no clock: the caller passes the time a
//! record was first received, in Unix seconds. Message identity and conflict
//! detection come from [`MessageIndex`]; sender state comes from the
//! [`Outbox`].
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

use crate::message::{MessageId, MessageIndex};
use crate::outbox::{Outbox, OutboxState};
use crate::record::{Content, Opened, RecordHeader};

/// A sender timestamp is trusted when within this many seconds of the time
/// the member first received the message.
pub const SKEW_SECS: u32 = 600;

/// The longest run of missing sequences shown as a gap.
const MAX_GAP: u32 = 32;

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
}

#[derive(Clone, Default, Debug)]
struct Stream {
    slots: BTreeMap<u32, Slot>,
    /// Gaps ending at or below this sequence are expired.
    expired_through: Option<u32>,
}

/// The view of one channel.
#[derive(Clone, Default, Debug)]
pub struct ChannelView {
    streams: BTreeMap<StreamKey, Stream>,
    index: MessageIndex,
    earlier_on_depot: bool,
}

impl ChannelView {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a record opened from a packet, first received at `received`
    /// (Unix seconds). Text is shown at once; a coded piece only marks its
    /// slot until [`insert_decoded`](Self::insert_decoded); an unknown
    /// version or kind is shown as unreadable; an invite update takes its
    /// slot without showing. A repeat keeps the first receive time.
    pub fn insert_record(&mut self, opened: &Opened, received: u32) {
        match opened {
            Opened::Known { hdr, content, tag } => match content {
                Content::Text(text) => {
                    self.add_message(hdr, *tag, text.as_str(), received);
                }
                Content::Coded { .. } | Content::InviteUpdate(_) => {
                    self.slot(hdr).present = true;
                }
            },
            Opened::Unreadable { hdr } => {
                let slot = self.slot(hdr);
                slot.unreadable.get_or_insert((hdr.timestamp, received));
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
        self.add_message(hdr, digest, text, received);
    }

    /// Marks gaps of `stream` that end at or below `through` as expired. The
    /// caller judges the conditions; the mark is kept.
    pub fn mark_expired(&mut self, stream: StreamKey, through: u32) {
        let s = self.streams.entry(stream).or_default();
        s.expired_through = Some(s.expired_through.map_or(through, |t| t.max(through)));
    }

    /// Shows or hides the "earlier messages on the depot" line.
    pub fn set_earlier_on_depot(&mut self, earlier: bool) {
        self.earlier_on_depot = earlier;
    }

    /// Sets the outbox state shown for one of this member's messages, for
    /// example `Discarded` after the user discards it.
    pub fn set_state(&mut self, id: &MessageId, state: Option<OutboxState>) {
        if let Some(e) = self.entry_mut(id) {
            e.state = state;
        }
    }

    /// Takes the state of every message the outbox holds.
    pub fn refresh_states(&mut self, outbox: &Outbox) {
        let ids: Vec<MessageId> = self
            .streams
            .iter()
            .flat_map(|(&(p, ep), s)| {
                s.slots.iter().flat_map(move |(&seq, slot)| {
                    slot.messages.keys().map(move |&d| MessageId {
                        sender_prefix: p,
                        sender_epoch: ep,
                        sequence: seq,
                        digest: d,
                    })
                })
            })
            .collect();
        for id in ids {
            if let Some(state) = outbox.state(&id) {
                self.set_state(&id, Some(state));
            }
        }
    }

    /// The channel in display order.
    pub fn items(&self) -> Vec<ViewItem> {
        // (key, stream, order within stream, item)
        let mut all: Vec<(u32, StreamKey, usize, ViewItem)> = Vec::new();
        for (&stream, s) in &self.streams {
            let mut local: Vec<(Option<u32>, ViewItem)> = Vec::new();
            let mut prev: Option<u32> = None;
            let mut next = 0u32;
            for (&seq, slot) in &s.slots {
                if seq > next {
                    let to = seq - 1;
                    let item = if to - next + 1 > MAX_GAP {
                        ViewItem::UnknownMissing { stream }
                    } else {
                        ViewItem::Gap {
                            stream,
                            from: next,
                            to,
                            expired: s.expired_through.is_some_and(|t| to <= t),
                        }
                    };
                    local.push((prev, item));
                }
                next = seq.wrapping_add(1);
                self.slot_items(stream, seq, slot, &mut prev, &mut local);
            }
            // A gap before any shown item takes the key of what follows.
            let mut following = None;
            for (k, _) in local.iter_mut().rev() {
                match k {
                    Some(v) => following = Some(*v),
                    None => *k = following,
                }
            }
            for (i, (k, item)) in local.into_iter().enumerate() {
                all.push((k.unwrap_or(0), stream, i, item));
            }
        }
        all.sort_by_key(|a| (a.0, a.1, a.2));
        let mut out = Vec::with_capacity(all.len() + 1);
        if self.earlier_on_depot {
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
        out: &mut Vec<(Option<u32>, ViewItem)>,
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
        // Held in the index too, so its verdict matches the digests shown.
        debug_assert!(digests.iter().all(|&d| self.index.contains(&id(d))));
        for &d in digests.iter().skip(1) {
            out.push((
                Some(k),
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
                ViewItem::Unreadable {
                    stream,
                    sequence: seq,
                },
            ));
        }
    }

    fn slot(&mut self, hdr: &RecordHeader) -> &mut Slot {
        self.streams
            .entry((hdr.sender_prefix, hdr.sender_epoch))
            .or_default()
            .slots
            .entry(hdr.sequence)
            .or_default()
    }

    fn entry_mut(&mut self, id: &MessageId) -> Option<&mut Entry> {
        self.streams
            .get_mut(&(id.sender_prefix, id.sender_epoch))?
            .slots
            .get_mut(&id.sequence)?
            .messages
            .get_mut(&id.digest)
    }

    fn add_message(&mut self, hdr: &RecordHeader, digest: [u8; 8], text: &str, received: u32) {
        self.index.insert(MessageId::from_header(hdr, digest));
        let slot = self.slot(hdr);
        slot.messages.entry(digest).or_insert_with(|| Entry {
            text: String::from(text),
            sender_ts: hdr.timestamp,
            received,
            state: None,
        });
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
}

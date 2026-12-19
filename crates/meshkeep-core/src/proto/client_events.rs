//! Reassembly of journal `EVENT` pushes on the client side (meshkeep-spec
//! `docs/companion-protocol.md`, "EVENT push (kind 0x01)").
//!
//! Sans-IO and clockless. The cursor has the same meaning as `READ_EVENTS`:
//! the next sequence expected. Feed every `PUSH_CODE_MESHKEEP` frame read
//! from the radio to [`EventReader::on_frame`]; it yields `(sequence, event
//! bytes)` once the last part of the next expected event has arrived, and
//! never skips an event. Events below the cursor are ignored as duplicates
//! of what the app already holds.
//!
//! A part out of order, a missing part or a later sequence leaves
//! [`EventReader::needs_resync`] set; the caller then sends `READ_EVENTS`
//! again from [`EventReader::next_sequence`]. Call [`EventReader::restart`]
//! with every `READ_EVENTS` reply to drop any partial event and clear the
//! resync flag, restarting at the reply's first sequence after a `GAP`.

use alloc::vec::Vec;

use super::client::ReadEventsReply;
use super::{GAP, PUSH_CODE_MESHKEEP, PUSH_EVENT};

#[derive(Debug, Clone)]
struct Partial {
    sequence: u32,
    parts: u8,
    next_part: u8,
    data: Vec<u8>,
}

/// Reassembles journal events from `PUSH_CODE_MESHKEEP` frames.
#[derive(Debug, Clone)]
pub struct EventReader {
    /// Next sequence expected, as in `READ_EVENTS` and `HELLO`. Events below
    /// it are skipped; events above it are never yielded.
    next: u32,
    partial: Option<Partial>,
    /// Set when a part was lost or out of order, or a later sequence
    /// arrived: the caller must send `READ_EVENTS` again from `next`.
    needs_resync: bool,
}

impl EventReader {
    /// `next` is the next sequence expected, matching the `READ_EVENTS`
    /// cursor. Pass 0 to read from the start of the journal.
    pub fn new(next: u32) -> Self {
        Self {
            next,
            partial: None,
            needs_resync: false,
        }
    }

    /// The next sequence expected: one past the last event yielded, or the
    /// start of a replay.
    pub fn next_sequence(&self) -> u32 {
        self.next
    }

    /// A part was lost, out of order or beyond the next expected sequence.
    /// Send `READ_EVENTS` from [`Self::next_sequence`] and call
    /// [`Self::restart`] with its reply; the reader yields nothing until
    /// then.
    pub fn needs_resync(&self) -> bool {
        self.needs_resync
    }

    /// Drops a partial event and clears the resync flag.
    pub fn reset(&mut self, next: u32) {
        self.next = next;
        self.partial = None;
        self.needs_resync = false;
    }

    /// Applies a `READ_EVENTS` reply: drops any partial event and clears the
    /// resync flag. `OK` keeps the cursor (the radio replays from it); `GAP`
    /// restarts at the reply's first sequence.
    pub fn restart(&mut self, status: u8, reply: &ReadEventsReply) {
        if status == GAP {
            self.reset(reply.first_sequence);
        } else {
            self.partial = None;
            self.needs_resync = false;
        }
    }

    fn finish(&mut self, sequence: u32, data: Vec<u8>) -> Option<(u32, Vec<u8>)> {
        self.partial = None;
        self.next = sequence.wrapping_add(1);
        Some((sequence, data))
    }

    /// Takes one frame read from the radio. A frame that completes the next
    /// expected event yields `(sequence, event bytes)`; anything else yields
    /// `None`.
    pub fn on_frame(&mut self, frame: &[u8]) -> Option<(u32, Vec<u8>)> {
        if frame.len() < 8 || frame[0] != PUSH_CODE_MESHKEEP || frame[1] != PUSH_EVENT {
            return None;
        }
        let sequence = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
        let part = frame[6];
        let parts = frame[7];
        let data = &frame[8..];

        if sequence < self.next || self.needs_resync {
            return None;
        }
        if sequence > self.next {
            // A later event arrived: the expected one was lost. Never skip
            // it; ask the caller to replay from the expected sequence.
            self.partial = None;
            self.needs_resync = true;
            return None;
        }
        if parts == 0 || part >= parts {
            self.partial = None;
            self.needs_resync = true;
            return None;
        }
        if part == 0 {
            // Always start the event again: a new READ_EVENTS, a new session
            // or a smaller frame budget can restart part 0 with a different
            // part count.
            self.partial = None;
            if parts == 1 {
                return self.finish(sequence, data.to_vec());
            }
            self.partial = Some(Partial {
                sequence,
                parts,
                next_part: 1,
                data: data.to_vec(),
            });
            return None;
        }
        let Some(p) = self.partial.as_mut() else {
            self.needs_resync = true;
            return None;
        };
        if p.sequence != sequence || p.parts != parts || part > p.next_part {
            self.partial = None;
            self.needs_resync = true;
            return None;
        }
        if part < p.next_part {
            // A repeated part: ignore it and keep the partial event.
            return None;
        }
        p.data.extend_from_slice(data);
        p.next_part += 1;
        if p.next_part < p.parts {
            return None;
        }
        let p = self.partial.take()?;
        self.finish(sequence, p.data)
    }
}

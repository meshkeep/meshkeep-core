//! Reassembly of journal `EVENT` pushes on the client side (meshkeep-spec
//! `docs/companion-protocol.md`, "EVENT push (kind 0x01)").
//!
//! Sans-IO and clockless. Feed every `PUSH_CODE_MESHKEEP` frame read from the
//! radio to [`EventReader::on_frame`]; it yields `(sequence, event bytes)`
//! once the last part of an event has arrived. A part out of order drops the
//! partial event, and [`EventReader::reset`] drops one when a new
//! `READ_EVENTS` starts. Any sequence at or below the cursor the reader was
//! given is skipped.

use alloc::vec::Vec;

use super::{PUSH_CODE_MESHKEEP, PUSH_EVENT};

struct Partial {
    sequence: u32,
    parts: u8,
    next_part: u8,
    data: Vec<u8>,
}

/// Reassembles journal events from `PUSH_CODE_MESHKEEP` frames.
pub struct EventReader {
    /// Highest sequence seen or skipped; sequences at or below it are
    /// skipped. `None` until an event is yielded or a cursor is given.
    cursor: Option<u32>,
    partial: Option<Partial>,
}

impl EventReader {
    /// `cursor` is the last sequence already consumed: any sequence at or
    /// below it is skipped. `None` starts from the first event.
    pub fn new(cursor: Option<u32>) -> Self {
        Self {
            cursor,
            partial: None,
        }
    }

    /// The sequence after the last event consumed, or `None` if none has
    /// been consumed yet.
    pub fn next_sequence(&self) -> Option<u32> {
        self.cursor.map(|c| c.wrapping_add(1))
    }

    /// Drops a partly received event. Call when a new `READ_EVENTS` starts.
    pub fn reset(&mut self) {
        self.partial = None;
    }

    fn skipped(&self, sequence: u32) -> bool {
        self.cursor.is_some_and(|c| sequence <= c)
    }

    /// Takes one frame read from the radio. A frame that completes an event
    /// beyond the cursor yields `(sequence, event bytes)`; anything else
    /// yields `None`.
    pub fn on_frame(&mut self, frame: &[u8]) -> Option<(u32, Vec<u8>)> {
        if frame.len() < 8 || frame[0] != PUSH_CODE_MESHKEEP || frame[1] != PUSH_EVENT {
            return None;
        }
        let sequence = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
        let part = frame[6];
        let parts = frame[7];
        let data = &frame[8..];
        if parts == 0 || part >= parts {
            if self
                .partial
                .as_ref()
                .is_some_and(|p| p.sequence == sequence)
            {
                self.partial = None;
            }
            return None;
        }
        if self.skipped(sequence) {
            return None;
        }
        if let Some(p) = self.partial.as_mut() {
            if p.sequence == sequence {
                if parts != p.parts {
                    self.partial = None;
                    return None;
                }
                if part == p.next_part {
                    p.data.extend_from_slice(data);
                    p.next_part += 1;
                    if p.next_part == p.parts {
                        let p = self.partial.take()?;
                        self.cursor = Some(sequence);
                        return Some((sequence, p.data));
                    }
                    return None;
                }
                if part < p.next_part {
                    // A repeated part: ignore it and keep the partial event.
                    return None;
                }
                // A part ahead of the expected one: drop the partial event.
                self.partial = None;
                return None;
            }
            // A part of another event before the last part: the old one is
            // torn. Drop it and handle this frame from scratch.
            self.partial = None;
        }
        if part != 0 {
            return None;
        }
        if parts == 1 {
            self.cursor = Some(sequence);
            return Some((sequence, data.to_vec()));
        }
        self.partial = Some(Partial {
            sequence,
            parts,
            next_part: 1,
            data: data.to_vec(),
        });
        None
    }
}

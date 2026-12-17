//! The server's own keyed records on their way to the host: one write
//! offered at a time, retried after a failure as the core interface's
//! "Failed writes" says, and a generation per change so a reply waits for
//! exactly the writes it reports.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::depot::{PERSIST_RETRY, PERSIST_RETRY_LATER};
use crate::member::RecordKey;
use crate::time::Millis;

/// Failures in a row that set the storage fault.
const FAULT_AFTER: u8 = 4;

struct Entry {
    key: RecordKey,
    /// Empty deletes the record.
    value: Vec<u8>,
    /// The oldest change this write carries.
    first: u32,
    /// The newest change this write carries.
    last: u32,
    /// Written as it is: later changes queue behind it, never into it.
    pinned: bool,
}

#[derive(Default)]
pub(crate) struct Writer {
    queue: VecDeque<Entry>,
    inflight: Option<Entry>,
    next_gen: u32,
    failures: u8,
    retry_at: Option<Millis>,
    retry_due: bool,
}

impl Writer {
    /// Queues `value` for `key`, replacing a queued value for the same key.
    /// Returns the change's generation.
    pub fn write(&mut self, key: RecordKey, value: Vec<u8>) -> u32 {
        self.push(key, value, false)
    }

    /// Queues `value` for `key` to be written as it is, before any later
    /// change to the key. Returns the change's generation.
    pub fn write_pinned(&mut self, key: RecordKey, value: Vec<u8>) -> u32 {
        self.push(key, value, true)
    }

    fn push(&mut self, key: RecordKey, value: Vec<u8>, pinned: bool) -> u32 {
        self.next_gen += 1;
        let g = self.next_gen;
        match self.queue.iter_mut().rev().find(|e| e.key == key) {
            Some(e) if !pinned && !e.pinned => {
                e.value = value;
                e.last = g;
            }
            _ => self.queue.push_back(Entry {
                key,
                value,
                first: g,
                last: g,
                pinned,
            }),
        }
        g
    }

    /// The newest generation still waiting for `key`, if a write of it is
    /// queued or in flight.
    pub fn pending(&self, key: &RecordKey) -> Option<u32> {
        self.queue
            .iter()
            .chain(self.inflight.iter())
            .filter(|e| e.key == *key)
            .map(|e| e.last)
            .max()
    }

    /// Every change up to generation `g` is durable.
    pub fn settled(&self, g: u32) -> bool {
        self.queue
            .iter()
            .chain(self.inflight.iter())
            .all(|e| e.first > g)
    }

    /// A write is ready to offer.
    pub fn ready(&self) -> bool {
        self.inflight.is_none()
            && !self.queue.is_empty()
            && (self.retry_at.is_none() || self.retry_due)
    }

    pub fn in_flight(&self) -> bool {
        self.inflight.is_some()
    }

    /// The write [`Self::poll`] would offer.
    pub fn peek(&self) -> Option<(RecordKey, &[u8])> {
        if !self.ready() {
            return None;
        }
        self.queue.front().map(|e| (e.key, e.value.as_slice()))
    }

    /// The next write to offer; it stays in flight until [`Self::done`].
    pub fn poll(&mut self) -> Option<(RecordKey, &[u8])> {
        if !self.ready() {
            return None;
        }
        self.retry_due = false;
        self.retry_at = None;
        let e = self.queue.pop_front()?;
        let e = self.inflight.insert(e);
        Some((e.key, &e.value))
    }

    /// The host answered the write in flight.
    pub fn done(&mut self, now: Millis, ok: bool) {
        let Some(e) = self.inflight.take() else {
            return;
        };
        if ok {
            self.failures = 0;
            return;
        }
        // A newer value for the key supersedes the failed one but must now
        // also carry the changes the failed write held.
        match self.queue.iter_mut().find(|q| q.key == e.key) {
            Some(q) if !e.pinned => q.first = q.first.min(e.first),
            _ => self.queue.push_front(e),
        }
        self.failures = self.failures.saturating_add(1);
        let wait = PERSIST_RETRY
            .get(usize::from(self.failures - 1))
            .copied()
            .unwrap_or(PERSIST_RETRY_LATER);
        self.retry_at = Some(now.saturating_add(wait));
        self.retry_due = false;
    }

    pub fn tick(&mut self, now: Millis) {
        if self.retry_at.is_some_and(|t| t <= now) {
            self.retry_due = true;
        }
    }

    pub fn next_deadline(&self) -> Option<Millis> {
        self.retry_at.filter(|_| !self.retry_due)
    }

    /// Four failed writes in a row; cleared by a success.
    pub fn fault(&self) -> bool {
        self.failures >= FAULT_AFTER
    }

    /// Drops every write not yet offered (the host is wiping them all).
    pub fn clear(&mut self) {
        self.queue.clear();
        // A write the host still holds is forgotten: its answer must not
        // bring the pre-wipe record back.
        self.inflight = None;
        self.retry_at = None;
        self.retry_due = false;
    }
}

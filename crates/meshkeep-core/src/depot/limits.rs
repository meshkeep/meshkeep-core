//! Request freshness and reply limits (wire format: Request freshness and
//! Reply limits; state machines: Requests).
//!
//! `Freshness` decides whether a request is answered, answered with a stale
//! status, or dropped. `ReplyLimits` bounds what a requester can make the
//! depot send. All time is the depot's running time in milliseconds, passed
//! in; nothing here reads a clock. Every table is strictly bounded:
//!
//! - the replay cache holds at most `REPLAY_CACHE_TAGS` tags, evicting the
//!   oldest first, and forgets a tag after `REPLAY_CACHE_TTL`;
//! - the hour-boundary history holds at most 25 entries;
//! - the per-path table holds at most `MAX_TRACKED_PATHS` paths. Expired
//!   paths go first, then the least recently active. Evicting a path forgets
//!   its limits, which an attacker with many reply paths could exploit, but
//!   the hourly cap across all paths still holds.
//!
//! Counts use rolling windows of 10 second buckets, one bucket wider than the
//! window, so a packet is never released early: the limit applies for at
//! least the stated time and at most 10 seconds longer.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::time::Millis;
use crate::types::Path;

const HOUR_MS: Millis = 3_600_000;
const TEN_MIN_MS: Millis = 600_000;
const BUCKET_MS: Millis = 10_000;

/// How long a request tag is remembered.
pub const REPLAY_CACHE_TTL: Millis = 2 * HOUR_MS;
/// Most request tags remembered.
pub const REPLAY_CACHE_TAGS: usize = 512;
/// Packets one request may make the depot send.
pub const MAX_PER_REQUEST: u8 = 17;
/// Packets per reply path per 10 minutes.
pub const MAX_PER_PATH: u16 = 32;
/// Packets per hour across all requests.
pub const MAX_PER_HOUR: u16 = 120;
/// Stale statuses per reply path per 10 minutes.
pub const STALE_PER_PATH: usize = 1;
/// Stale statuses per hour across all paths.
pub const STALE_PER_HOUR: u16 = 6;
/// Most reply paths tracked at once.
pub const MAX_TRACKED_PATHS: usize = 64;

/// How a request's age and epoch rate it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fresh {
    /// Answer it.
    Answer,
    /// Send one status with code 1, if the stale allowance permits.
    Stale,
    /// Ignore it.
    Drop,
}

/// The replay cache and the send counter at each of the last 24 hour
/// boundaries.
#[derive(Clone, Debug, Default)]
pub struct Freshness {
    /// (time seen, tag), oldest first.
    tags: VecDeque<(Millis, [u8; 4])>,
    /// (hour index, send counter at its start), ascending. At most one entry
    /// at or before the 24 hour reference, then the hours since.
    bounds: VecDeque<(u64, u32)>,
}

impl Freshness {
    pub fn new() -> Self {
        Self::default()
    }

    /// Call regularly (at least once per hour is enough). Records the send
    /// counter at the first tick of each hour and drops expired tags.
    pub fn on_tick(&mut self, now: Millis, send_counter: u32) {
        self.expire(now);
        let hour = now / HOUR_MS;
        if self.bounds.back().is_none_or(|&(h, _)| hour > h) {
            self.bounds.push_back((hour, send_counter));
        }
        // The first entry is only needed while the second is later than the
        // 24 hour reference.
        while self.bounds.len() >= 2 && self.bounds[1].0 + 23 <= hour {
            self.bounds.pop_front();
        }
    }

    /// Rate a request. `epoch_ok` is whether it names the depot's own store
    /// epoch; `seen_counter` is the send counter it carries. A tag is
    /// remembered unless the request is dropped for its age.
    pub fn classify(
        &mut self,
        now: Millis,
        tag: [u8; 4],
        epoch_ok: bool,
        seen_counter: u32,
    ) -> Fresh {
        self.expire(now);
        if self.tags.iter().any(|&(_, t)| t == tag) {
            return Fresh::Drop;
        }
        let fresh = if epoch_ok {
            self.by_age(now / HOUR_MS, seen_counter)
        } else {
            Fresh::Stale
        };
        if fresh != Fresh::Drop {
            if self.tags.len() >= REPLAY_CACHE_TAGS {
                self.tags.pop_front();
            }
            self.tags.push_back((now, tag));
        }
        fresh
    }

    fn by_age(&self, hour: u64, seen: u32) -> Fresh {
        // Strict reading: a counter issued at or after the start of the
        // previous hour is at most 2 hours old.
        let recent = hour.saturating_sub(1);
        if let Some(&(_, c)) = self.bounds.iter().find(|&&(h, _)| h >= recent)
            && seen >= c
        {
            return Fresh::Answer;
        }
        // Dropped only when provably older than 24 hours: below the counter
        // at the latest boundary 23 or more hours back.
        if let Some(limit) = hour.checked_sub(23)
            && let Some(&(_, c)) = self.bounds.iter().rev().find(|&&(h, _)| h <= limit)
            && seen < c
        {
            return Fresh::Drop;
        }
        Fresh::Stale
    }

    fn expire(&mut self, now: Millis) {
        while let Some(&(t, _)) = self.tags.front() {
            if now.saturating_sub(t) >= REPLAY_CACHE_TTL {
                self.tags.pop_front();
            } else {
                break;
            }
        }
    }
}

/// A rolling count over `N` buckets of `BUCKET_MS`.
#[derive(Clone, Debug)]
struct Rolling<const N: usize> {
    head: u64,
    counts: [u16; N],
}

impl<const N: usize> Rolling<N> {
    fn new(now: Millis) -> Self {
        Self {
            head: now / BUCKET_MS,
            counts: [0; N],
        }
    }

    fn advance(&mut self, now: Millis) {
        let idx = now / BUCKET_MS;
        if idx <= self.head {
            return;
        }
        if idx - self.head >= N as u64 {
            self.counts = [0; N];
        } else {
            for i in self.head + 1..=idx {
                self.counts[(i % N as u64) as usize] = 0;
            }
        }
        self.head = idx;
    }

    fn total(&self) -> u16 {
        self.counts.iter().fold(0u16, |a, &c| a.saturating_add(c))
    }

    fn add(&mut self, n: u16) {
        let slot = (self.head % N as u64) as usize;
        self.counts[slot] = self.counts[slot].saturating_add(n);
    }
}

/// Buckets for a 10 minute window, plus one.
const PATH_BUCKETS: usize = (TEN_MIN_MS / BUCKET_MS) as usize + 1;
/// Buckets for a one hour window, plus one.
const HOUR_BUCKETS: usize = (HOUR_MS / BUCKET_MS) as usize + 1;

#[derive(Clone, Debug)]
struct PathState {
    path: Path,
    sent: Rolling<PATH_BUCKETS>,
    last_status: Option<Millis>,
    last_stale: Option<Millis>,
    last_active: Millis,
}

impl PathState {
    fn new(path: Path, now: Millis) -> Self {
        Self {
            path,
            sent: Rolling::new(now),
            last_status: None,
            last_stale: None,
            last_active: now,
        }
    }

    /// Nothing here still limits the path.
    fn idle(&self, now: Millis) -> bool {
        let recent = |t: Option<Millis>| t.is_some_and(|t| now.saturating_sub(t) < TEN_MIN_MS);
        self.sent.total() == 0 && !recent(self.last_status) && !recent(self.last_stale)
    }
}

/// What to do with a request's reply.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grant {
    /// Send up to this many packets (already counted).
    Send(u8),
    /// Over a limit: send one status with code 2.
    OverLimitStatus,
    /// Over a limit and already told: send nothing.
    Silent,
}

/// Reply caps and the stale allowance.
#[derive(Clone, Debug)]
pub struct ReplyLimits {
    paths: Vec<PathState>,
    hourly: Rolling<HOUR_BUCKETS>,
    stale_hourly: Rolling<HOUR_BUCKETS>,
}

impl Default for ReplyLimits {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplyLimits {
    pub fn new() -> Self {
        Self {
            paths: Vec::new(),
            hourly: Rolling::new(0),
            stale_hourly: Rolling::new(0),
        }
    }

    /// Ask to send `wanted` packets along `reply_path`. The grant is the
    /// smallest of `wanted`, 17, the path's room and the hour's room.
    pub fn grant(&mut self, now: Millis, reply_path: &Path, wanted: u8) -> Grant {
        self.hourly.advance(now);
        let idx = self.path_index(now, reply_path);
        let state = &mut self.paths[idx];
        state.sent.advance(now);
        state.last_active = now;
        if wanted == 0 {
            return Grant::Send(0);
        }
        let path_room = MAX_PER_PATH.saturating_sub(state.sent.total());
        let hour_room = MAX_PER_HOUR.saturating_sub(self.hourly.total());
        let n = u16::from(wanted)
            .min(u16::from(MAX_PER_REQUEST))
            .min(path_room)
            .min(hour_room);
        if n > 0 {
            state.sent.add(n);
            self.hourly.add(n);
            // n is at most MAX_PER_REQUEST.
            return Grant::Send(n as u8);
        }
        let due = state
            .last_status
            .is_none_or(|t| now.saturating_sub(t) >= TEN_MIN_MS);
        if due {
            state.last_status = Some(now);
            Grant::OverLimitStatus
        } else {
            Grant::Silent
        }
    }

    /// Ask to send one code 1 status along `reply_path`. Not counted against
    /// the reply limits.
    pub fn grant_stale(&mut self, now: Millis, reply_path: &Path) -> bool {
        self.stale_hourly.advance(now);
        let idx = self.path_index(now, reply_path);
        let state = &mut self.paths[idx];
        state.last_active = now;
        let path_ok = state
            .last_stale
            .is_none_or(|t| now.saturating_sub(t) >= TEN_MIN_MS);
        if path_ok && self.stale_hourly.total() < STALE_PER_HOUR {
            state.last_stale = Some(now);
            self.stale_hourly.add(1);
            true
        } else {
            false
        }
    }

    /// Index of the state for `path`, adding it (and evicting if full).
    fn path_index(&mut self, now: Millis, path: &Path) -> usize {
        if let Some(i) = self.paths.iter().position(|s| s.path == *path) {
            return i;
        }
        if self.paths.len() >= MAX_TRACKED_PATHS {
            for s in &mut self.paths {
                s.sent.advance(now);
            }
            if let Some(i) = self.paths.iter().position(|s| s.idle(now)) {
                self.paths.swap_remove(i);
            } else if let Some(i) = (0..self.paths.len()).min_by_key(|&i| self.paths[i].last_active)
            {
                self.paths.swap_remove(i);
            }
        }
        self.paths.push(PathState::new(path.clone(), now));
        self.paths.len() - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Millis = 60_000;
    const HOUR: Millis = HOUR_MS;

    fn path(n: u8) -> Path {
        Path::from_wire(0x01, &[n]).unwrap()
    }

    fn tag(n: u32) -> [u8; 4] {
        n.to_le_bytes()
    }

    #[test]
    fn tag_within_two_hours_is_dropped_then_forgotten() {
        let mut f = Freshness::new();
        f.on_tick(0, 100);
        assert_eq!(f.classify(1000, tag(1), true, 100), Fresh::Answer);
        assert_eq!(f.classify(2000, tag(1), true, 100), Fresh::Drop);
        assert_eq!(f.classify(2 * HOUR - 1, tag(1), true, 100), Fresh::Drop);
        f.on_tick(2 * HOUR, 100);
        assert_eq!(
            f.classify(1000 + 2 * HOUR, tag(1), true, 100),
            Fresh::Answer
        );
    }

    #[test]
    fn cache_holds_512_and_evicts_oldest() {
        let mut f = Freshness::new();
        f.on_tick(0, 0);
        for i in 0..512u32 {
            assert_eq!(f.classify(u64::from(i), tag(i), true, 0), Fresh::Answer);
        }
        assert_eq!(f.tags.len(), 512);
        assert_eq!(f.classify(600, tag(1000), true, 0), Fresh::Answer);
        assert_eq!(f.tags.len(), 512);
        // Tag 0 was evicted; tag 1 is still held.
        assert_eq!(f.classify(700, tag(1), true, 0), Fresh::Drop);
        assert_eq!(f.classify(700, tag(0), true, 0), Fresh::Answer);
        assert_eq!(f.tags.len(), 512);
    }

    #[test]
    fn dropped_for_age_is_not_cached() {
        let mut f = Freshness::new();
        for h in 0..30u64 {
            f.on_tick(h * HOUR, (h as u32 + 1) * 100);
        }
        let now = 30 * HOUR + 1;
        assert_eq!(f.classify(now, tag(1), true, 10), Fresh::Drop);
        assert!(f.tags.is_empty());
    }

    /// Send counter 100 per hour, ticks on each hour start.
    fn hourly(hours: u64) -> Freshness {
        let mut f = Freshness::new();
        for h in 0..=hours {
            f.on_tick(h * HOUR, (h as u32 + 1) * 100);
        }
        f
    }

    #[test]
    fn age_bands_by_counter() {
        let mut f = hourly(30);
        let now = 30 * HOUR + 10 * MIN;
        // Counter at hour 30 start is 3100; at hour 29 start 3000.
        assert_eq!(f.classify(now, tag(1), true, 3100), Fresh::Answer);
        assert_eq!(f.classify(now, tag(2), true, 3000), Fresh::Answer);
        assert_eq!(f.classify(now, tag(3), true, 3050), Fresh::Answer);
        // Issued in hour 28: 2 to 3 hours old.
        assert_eq!(f.classify(now, tag(4), true, 2999), Fresh::Stale);
        assert_eq!(f.classify(now, tag(5), true, 2800), Fresh::Stale);
        // Counter at hour 7 start is 800: 23 hours back, still held.
        assert_eq!(f.classify(now, tag(6), true, 800), Fresh::Stale);
        assert_eq!(f.classify(now, tag(7), true, 799), Fresh::Drop);
        assert_eq!(f.classify(now, tag(8), true, 0), Fresh::Drop);
    }

    #[test]
    fn other_epoch_is_stale_whatever_the_counter() {
        let mut f = hourly(30);
        let now = 30 * HOUR;
        assert_eq!(f.classify(now, tag(1), false, 3100), Fresh::Stale);
        assert_eq!(f.classify(now, tag(2), false, 0), Fresh::Stale);
        // Stale requests are remembered.
        assert_eq!(f.classify(now, tag(2), false, 0), Fresh::Drop);
    }

    #[test]
    fn short_history_is_never_dropped() {
        let mut f = Freshness::new();
        f.on_tick(10 * MIN, 500);
        // Below the first recorded counter, age unknown: stale, not dropped.
        assert_eq!(f.classify(20 * MIN, tag(1), true, 400), Fresh::Stale);
        assert_eq!(f.classify(20 * MIN, tag(2), true, 500), Fresh::Answer);
        // No ticks at all: nothing is answered.
        let mut g = Freshness::new();
        assert_eq!(g.classify(0, tag(1), true, 0), Fresh::Stale);
    }

    #[test]
    fn missed_ticks_stay_conservative() {
        let mut f = Freshness::new();
        f.on_tick(0, 100);
        f.on_tick(10 * HOUR, 1000);
        let now = 10 * HOUR + MIN;
        assert_eq!(f.classify(now, tag(1), true, 1000), Fresh::Answer);
        // Hour 9 was never recorded, so 900 is not provably within 2 hours.
        assert_eq!(f.classify(now, tag(2), true, 900), Fresh::Stale);
        // Never provably older than 24 hours without a boundary that far back.
        assert_eq!(f.classify(now, tag(3), true, 50), Fresh::Stale);
    }

    #[test]
    fn bounds_stay_bounded_and_regress_is_ignored() {
        let mut f = Freshness::new();
        for h in 0..200u64 {
            f.on_tick(h * HOUR, h as u32);
            assert!(f.bounds.len() <= 25);
        }
        let len = f.bounds.len();
        f.on_tick(5 * HOUR, 5);
        f.on_tick(199 * HOUR + 1, 199);
        assert_eq!(f.bounds.len(), len);
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let mut f = Freshness::new();
        f.on_tick(u64::MAX, u32::MAX);
        f.on_tick(0, 0);
        let _ = f.classify(u64::MAX, [0; 4], true, u32::MAX);
        let _ = f.classify(0, [1; 4], true, 0);
        let mut l = ReplyLimits::new();
        let p = path(1);
        let _ = l.grant(u64::MAX, &p, 255);
        let _ = l.grant(0, &p, 255);
        let _ = l.grant_stale(u64::MAX, &p);
        let _ = l.grant_stale(0, &p);
    }

    #[test]
    fn request_is_capped_at_17() {
        let mut l = ReplyLimits::new();
        assert_eq!(l.grant(0, &path(1), 20), Grant::Send(17));
        assert_eq!(l.grant(0, &path(2), 5), Grant::Send(5));
        assert_eq!(l.grant(0, &path(3), 0), Grant::Send(0));
    }

    #[test]
    fn path_cap_status_once_then_silent() {
        let mut l = ReplyLimits::new();
        let p = path(1);
        assert_eq!(l.grant(0, &p, 17), Grant::Send(17));
        assert_eq!(l.grant(MIN, &p, 17), Grant::Send(15));
        // The 33rd packet.
        assert_eq!(l.grant(2 * MIN, &p, 1), Grant::OverLimitStatus);
        assert_eq!(l.grant(3 * MIN, &p, 1), Grant::Silent);
        assert_eq!(l.grant(9 * MIN, &p, 17), Grant::Silent);
        // Another path is unaffected.
        assert_eq!(l.grant(9 * MIN, &path(2), 17), Grant::Send(17));
        // The first packets age out after 10 minutes (plus bucket slack).
        assert_eq!(l.grant(10 * MIN + 10_000, &p, 17), Grant::Send(17));
    }

    #[test]
    fn status_repeats_at_most_once_per_10_minutes() {
        let mut l = ReplyLimits::new();
        let p = path(1);
        assert_eq!(l.grant(0, &p, 17), Grant::Send(17));
        assert_eq!(l.grant(9 * MIN, &p, 17), Grant::Send(15));
        assert_eq!(l.grant(9 * MIN + 1, &p, 1), Grant::OverLimitStatus);
        // The first batch ages out; refill the path.
        assert_eq!(l.grant(10 * MIN + 20_000, &p, 17), Grant::Send(17));
        assert_eq!(l.grant(10 * MIN + 20_001, &p, 1), Grant::Silent);
        // Ten minutes after the first status, still over: told again.
        assert_eq!(l.grant(19 * MIN + 2_000, &p, 1), Grant::OverLimitStatus);
    }

    #[test]
    fn hourly_cap_across_paths() {
        let mut l = ReplyLimits::new();
        let mut total = 0u32;
        for n in 0..5u8 {
            let t = u64::from(n) * MIN;
            for _ in 0..2 {
                if let Grant::Send(k) = l.grant(t, &path(n), 17) {
                    total += u32::from(k);
                }
            }
        }
        assert_eq!(total, 120);
        // The 121st packet in the hour, on a fresh path.
        assert_eq!(l.grant(5 * MIN, &path(9), 1), Grant::OverLimitStatus);
        assert_eq!(l.grant(6 * MIN, &path(9), 1), Grant::Silent);
        assert_eq!(l.grant(HOUR - 1, &path(10), 1), Grant::OverLimitStatus);
        // The first minute's packets age out after an hour.
        assert_eq!(l.grant(HOUR + 20_000, &path(11), 17), Grant::Send(17));
    }

    #[test]
    fn stale_allowance() {
        let mut l = ReplyLimits::new();
        let p = path(1);
        assert!(l.grant_stale(0, &p));
        assert!(!l.grant_stale(5 * MIN, &p));
        assert!(l.grant_stale(10 * MIN, &p));
        // Other paths: 6 per hour in total so far 2; four more.
        for n in 2..6 {
            assert!(l.grant_stale(11 * MIN, &path(n)));
        }
        // The seventh in the hour is refused, on any path.
        assert!(!l.grant_stale(12 * MIN, &path(20)));
        assert!(!l.grant_stale(21 * MIN, &p));
        // The first ages out after an hour.
        assert!(l.grant_stale(HOUR + 20_000, &path(21)));
    }

    #[test]
    fn stale_is_not_counted_against_reply_limits() {
        let mut l = ReplyLimits::new();
        let p = path(1);
        for _ in 0..6 {
            let _ = l.grant_stale(0, &p);
        }
        assert_eq!(l.grant(0, &p, 17), Grant::Send(17));
        assert_eq!(l.grant(0, &p, 17), Grant::Send(15));
    }

    #[test]
    fn path_table_is_bounded() {
        let mut l = ReplyLimits::new();
        for n in 0..=255u8 {
            let p = Path::from_wire(0x01, &[n]).unwrap();
            let _ = l.grant(u64::from(n) * 1000, &p, 1);
            assert!(l.paths.len() <= MAX_TRACKED_PATHS);
        }
        assert_eq!(l.paths.len(), MAX_TRACKED_PATHS);
        // Expired paths are evicted first.
        let _ = l.grant(HOUR, &path(250), 1);
        assert!(l.paths.len() <= MAX_TRACKED_PATHS);
    }
}

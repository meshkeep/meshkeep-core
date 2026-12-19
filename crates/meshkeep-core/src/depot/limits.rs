//! Request freshness and reply limits (wire format: Request freshness and
//! Reply limits; state machines: Requests).
//!
//! `Freshness` decides whether a request is answered, answered with a stale
//! status, or dropped. `ReplyLimits` bounds what a requester can make the
//! depot send. Nothing here reads a clock: `Freshness` takes the depot's
//! running time in seconds (the time base requests are stamped in) and
//! `ReplyLimits` takes it in milliseconds. Every table is strictly bounded:
//!
//! - the replay cache holds at most `REPLAY_CACHE_TAGS` tags and never evicts
//!   a live one: a request that would be answered while it is full is
//!   dropped. A tag is forgotten once its time stamp is `REPLAY_CACHE_TTL_S`
//!   old;
//! - the per-path table holds at most `MAX_TRACKED_PATHS` paths. Expired
//!   paths go first, then the least recently active. Evicting a path forgets
//!   its limits, which an attacker with many reply paths could exploit, but
//!   the hourly cap across all paths still holds.
//!
//! - code 2 statuses are one per path per 10 minutes and at most
//!   `OVER_LIMIT_PER_HOUR` an hour across all paths, so many fresh reply paths
//!   cannot draw an unbounded number of them. The spec fixes no hourly figure;
//!   20 is one per station of the largest net.
//!
//! Counts use rolling windows of 10 second buckets, one bucket wider than the
//! window, so a packet is never released early: the limit applies for at
//! least the stated time and at most 10 seconds longer.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::time::Millis;
use crate::types::Path;

const HOUR_MS: Millis = 3_600_000;
const TEN_MIN_MS: Millis = 600_000;
const BUCKET_MS: Millis = 10_000;
const HOUR_S: u32 = 3600;

/// How long a tag stays in the replay cache: until its time stamp is this
/// old. Also the oldest stamp answered.
pub const REPLAY_CACHE_TTL_S: u32 = 2 * HOUR_S;
/// Stamps older than this (other than 0) are dropped without a status.
pub const DROP_AGE_S: u32 = 24 * HOUR_S;
/// Stamps more than this far ahead of the depot's clock are not answered:
/// they show the depot went back ([`Fresh::Behind`]).
pub const AHEAD_S: u32 = 60;
/// Most request tags remembered.
pub const REPLAY_CACHE_TAGS: usize = 512;
/// Packets one request may make the depot send.
pub const MAX_PER_REQUEST: u8 = 17;
/// Packets per reply path per 10 minutes.
pub const MAX_PER_PATH: u16 = 32;
/// Packets per hour across all requests.
pub const MAX_PER_HOUR: u16 = 120;
/// Stale statuses per hour across all paths.
pub const STALE_PER_HOUR: u16 = 6;
/// Code 2 (over limit) statuses per hour across all paths.
pub const OVER_LIMIT_PER_HOUR: u16 = 20;
/// Most reply paths tracked at once.
pub const MAX_TRACKED_PATHS: usize = 64;

/// How a request's epoch and time stamp rate it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fresh {
    /// Answer it, then call [`Freshness::answered`] unless the answer is a
    /// code 3 status.
    Answer,
    /// Send one status with code 1, if the stale allowance permits.
    Stale,
    /// Ignore it.
    Drop,
    /// The stamp is more than [`AHEAD_S`] ahead of the depot's clock in its
    /// own epoch. Honest stamps never are (a depot reports no time past its
    /// durable ceiling and resumes above it), so a request whose MAC
    /// verifies and which is ahead proves the depot went back: restored from
    /// an older snapshot, or wiped and given its old epoch again. Ignore it
    /// and take a new epoch ([`Depot`](super::Depot) rates the change).
    Behind,
}

/// The replay cache and the restart point.
///
/// Requests carry the depot's running time in seconds as the member last
/// learned it. The rules are those of wire format, Request freshness, in
/// order: a cached tag is dropped; another epoch is stale whatever its stamp;
/// a stamp more than 60 s ahead is [`Fresh::Behind`]; a nonzero stamp over 24 hours old
/// is dropped; a stamp at or after the restart point and from `now - 2 h` to
/// `now + 60 s` is answered; anything else (0, 2 to 24 hours old, before the
/// restart point) is stale.
///
/// The cache is RAM only. Every time an earlier start reported is below the
/// restart point, so nothing an earlier start answered is answered again.
#[derive(Clone, Debug)]
pub struct Freshness {
    /// (time stamp, tag) of answered requests only.
    tags: VecDeque<(u32, [u8; 4])>,
    /// This start's restart point R, in seconds of running time.
    restart: u32,
}

impl Freshness {
    /// `restart_point` is the store's restart point for this start.
    pub fn new(restart_point: u32) -> Self {
        Self {
            tags: VecDeque::new(),
            restart: restart_point,
        }
    }

    pub fn restart_point(&self) -> u32 {
        self.restart
    }

    /// Forgets every cached tag. Called when the depot takes a new store
    /// epoch: a request names its epoch and an old-epoch request is never
    /// answered, so the cache holds nothing a new-epoch request could repeat,
    /// and old entries (their stamps may be ahead of a restarted running
    /// time) must not fill it or match a new request. The restart point
    /// stays.
    pub fn reset_epoch(&mut self) {
        self.tags.clear();
    }

    /// Rate a request that has passed its MAC. `now` is the depot's running
    /// time in seconds, never beyond its durable time ceiling; `epoch_ok` is
    /// whether the request names the depot's own store epoch; `stamp` is the
    /// depot time it carries. Nothing is cached here: see [`Self::answered`].
    /// `Answer` is never returned while the cache is full.
    pub fn classify(&mut self, now: u32, tag: [u8; 4], epoch_ok: bool, stamp: u32) -> Fresh {
        self.expire(now);
        if self.tags.iter().any(|&(_, t)| t == tag) {
            return Fresh::Drop;
        }
        if !epoch_ok {
            return Fresh::Stale;
        }
        if stamp > now.saturating_add(AHEAD_S) {
            return Fresh::Behind;
        }
        if stamp != 0 && stamp < now.saturating_sub(DROP_AGE_S) {
            return Fresh::Drop;
        }
        if stamp != 0 && stamp >= self.restart && stamp >= now.saturating_sub(REPLAY_CACHE_TTL_S) {
            if self.tags.len() >= REPLAY_CACHE_TAGS {
                return Fresh::Drop;
            }
            return Fresh::Answer;
        }
        Fresh::Stale
    }

    /// Records the tag of a request rated `Answer` that was answered: with
    /// replays, a list, a code 0 status or a code 2 (over limit) status. A
    /// code 3 status does not count, and neither does silence. Returns false,
    /// and caches nothing, if the cache is full or the tag is already there.
    pub fn answered(&mut self, now: u32, tag: [u8; 4], stamp: u32) -> bool {
        self.expire(now);
        if self.tags.len() >= REPLAY_CACHE_TAGS || self.tags.iter().any(|&(_, t)| t == tag) {
            return false;
        }
        self.tags.push_back((stamp, tag));
        true
    }

    /// Tags held.
    pub fn cached(&self) -> usize {
        self.tags.len()
    }

    /// Forgets every tag whose stamp is more than 2 hours old, the moment it
    /// stops being answerable.
    fn expire(&mut self, now: u32) {
        self.tags
            .retain(|&(stamp, _)| now.saturating_sub(stamp) <= REPLAY_CACHE_TTL_S);
    }
}

/// A rolling count over `counts.len()` buckets of `BUCKET_MS`: an array
/// inline, or a boxed slice for the hour windows.
#[derive(Clone, Debug)]
struct Rolling<C> {
    head: u64,
    counts: C,
}

impl<const N: usize> Rolling<[u16; N]> {
    fn new(now: Millis) -> Self {
        Self {
            head: now / BUCKET_MS,
            counts: [0; N],
        }
    }
}

impl Rolling<Box<[u16]>> {
    /// Zeroed straight on the heap, never on the stack.
    fn boxed(buckets: usize) -> Self {
        Self {
            head: 0,
            counts: alloc::vec![0; buckets].into_boxed_slice(),
        }
    }
}

impl<C: AsRef<[u16]> + AsMut<[u16]>> Rolling<C> {
    fn advance(&mut self, now: Millis) {
        let idx = now / BUCKET_MS;
        if idx <= self.head {
            return;
        }
        let counts = self.counts.as_mut();
        let n = counts.len() as u64;
        if idx - self.head >= n {
            counts.fill(0);
        } else {
            for i in self.head + 1..=idx {
                counts[(i % n) as usize] = 0;
            }
        }
        self.head = idx;
    }

    fn total(&self) -> u16 {
        self.counts
            .as_ref()
            .iter()
            .fold(0u16, |a, &c| a.saturating_add(c))
    }

    fn add(&mut self, n: u16) {
        let counts = self.counts.as_mut();
        let slot = (self.head % counts.len() as u64) as usize;
        counts[slot] = counts[slot].saturating_add(n);
    }
}

/// Buckets for a 10 minute window, plus one.
const PATH_BUCKETS: usize = (TEN_MIN_MS / BUCKET_MS) as usize + 1;
/// Buckets for a one hour window, plus one.
const HOUR_BUCKETS: usize = (HOUR_MS / BUCKET_MS) as usize + 1;

#[derive(Clone, Debug)]
struct PathState {
    path: Path,
    sent: Rolling<[u16; PATH_BUCKETS]>,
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
    /// Over a limit and already told, or the hourly cap on code 2 statuses is
    /// spent: send nothing.
    Silent,
}

/// Reply caps and the stale allowance.
#[derive(Clone, Debug)]
pub struct ReplyLimits {
    paths: Vec<PathState>,
    /// The hour windows are boxed: inline they are about 2 KB, which every
    /// `Depot` move and constructor frame would carry (issue 296).
    hourly: Rolling<Box<[u16]>>,
    stale_hourly: Rolling<Box<[u16]>>,
    over_hourly: Rolling<Box<[u16]>>,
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
            hourly: Rolling::boxed(HOUR_BUCKETS),
            stale_hourly: Rolling::boxed(HOUR_BUCKETS),
            over_hourly: Rolling::boxed(HOUR_BUCKETS),
        }
    }

    /// Ask to send `wanted` packets along `reply_path`. The grant is the
    /// smallest of `wanted`, 17, the path's room and the hour's room.
    pub fn grant(&mut self, now: Millis, reply_path: &Path, wanted: u8) -> Grant {
        self.hourly.advance(now);
        self.over_hourly.advance(now);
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
        if due && self.over_hourly.total() < OVER_LIMIT_PER_HOUR {
            state.last_status = Some(now);
            self.over_hourly.add(1);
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
        if let Some(i) = self.paths.iter().position(|s| same_route(&s.path, path)) {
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

/// Zero-hop paths are one route whatever their hash size.
fn same_route(a: &Path, b: &Path) -> bool {
    (a.hops() == 0 && b.hops() == 0) || a == b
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

    const H: u32 = HOUR_S;
    /// A restart point well into the depot's life.
    const R: u32 = 100 * H;

    /// Classifies and, if answered, caches, as the depot does.
    fn serve(f: &mut Freshness, now: u32, t: [u8; 4], epoch_ok: bool, stamp: u32) -> Fresh {
        let r = f.classify(now, t, epoch_ok, stamp);
        if r == Fresh::Answer {
            assert!(f.answered(now, t, stamp));
        }
        r
    }

    #[test]
    fn epoch_reset_forgets_old_epoch_tags_and_frees_the_cache() {
        let mut f = Freshness::new(R);
        let now = R + 5 * H;
        for n in 0..REPLAY_CACHE_TAGS as u32 {
            assert_eq!(serve(&mut f, now, tag(n), true, now), Fresh::Answer);
        }
        // Full: a new request is dropped; a repeat of a cached tag too.
        assert_eq!(f.classify(now, tag(9000), true, now), Fresh::Drop);
        assert_eq!(f.classify(now, tag(3), true, now), Fresh::Drop);
        f.reset_epoch();
        assert_eq!(f.cached(), 0);
        assert_eq!(f.restart_point(), R);
        // New-epoch requests are judged on new-epoch history only.
        assert_eq!(serve(&mut f, now, tag(9000), true, now), Fresh::Answer);
        assert_eq!(serve(&mut f, now, tag(3), true, now), Fresh::Answer);
        assert_eq!(f.classify(now, tag(3), true, now), Fresh::Drop);
        // The restart point still holds.
        assert_eq!(f.classify(now, tag(5), true, R - 1), Fresh::Stale);
    }

    #[test]
    fn rules_in_order() {
        let mut f = Freshness::new(R);
        let now = R + 30 * H;
        // Answered: own epoch, at or after R, now - 2 h ..= now + 60 s.
        assert_eq!(f.classify(now, tag(1), true, now), Fresh::Answer);
        assert_eq!(f.classify(now, tag(1), true, now + 60), Fresh::Answer);
        assert_eq!(f.classify(now, tag(1), true, now - 2 * H), Fresh::Answer);
        // More than 60 s ahead: not answered, and proof the depot went back.
        assert_eq!(f.classify(now, tag(1), true, now + 61), Fresh::Behind);
        assert_eq!(f.classify(now, tag(1), true, u32::MAX), Fresh::Behind);
        // 2 to 24 hours old: stale.
        assert_eq!(f.classify(now, tag(1), true, now - 2 * H - 1), Fresh::Stale);
        assert_eq!(f.classify(now, tag(1), true, now - 24 * H), Fresh::Stale);
        // Over 24 hours old: dropped; 0 is stale however old.
        assert_eq!(f.classify(now, tag(1), true, now - 24 * H - 1), Fresh::Drop);
        assert_eq!(f.classify(now, tag(1), true, 0), Fresh::Stale);
        // Another epoch: stale whatever the stamp, even far ahead or old.
        for stamp in [0, now, now + 61, u32::MAX, 1] {
            assert_eq!(f.classify(now, tag(1), false, stamp), Fresh::Stale);
        }
        // Classifying caches nothing.
        assert_eq!(f.cached(), 0);
    }

    #[test]
    fn restart_point_is_answerable_and_before_it_is_not() {
        let mut f = Freshness::new(R);
        assert_eq!(f.classify(R, tag(1), true, R), Fresh::Answer);
        assert_eq!(f.classify(R + 60, tag(2), true, R), Fresh::Answer);
        assert_eq!(f.classify(R, tag(3), true, R - 1), Fresh::Stale);
        assert_eq!(f.classify(R + 30, tag(4), true, R - 120), Fresh::Stale);
        // A depot early in its life still never answers 0.
        let mut g = Freshness::new(120);
        assert_eq!(g.classify(200, tag(5), true, 0), Fresh::Stale);
        assert_eq!(g.classify(200, tag(6), true, 150), Fresh::Answer);
    }

    #[test]
    fn tag_is_cached_while_its_stamp_is_answerable() {
        let mut f = Freshness::new(R);
        let t0 = R + 10;
        assert_eq!(serve(&mut f, t0, tag(1), true, t0), Fresh::Answer);
        assert_eq!(serve(&mut f, t0 + 1, tag(1), true, t0), Fresh::Drop);
        // At exactly 2 hours the stamp is still answerable and still cached.
        assert_eq!(serve(&mut f, t0 + 2 * H, tag(1), true, t0), Fresh::Drop);
        // Then it is forgotten and the stamp is stale.
        assert_eq!(
            serve(&mut f, t0 + 2 * H + 1, tag(1), true, t0),
            Fresh::Stale
        );
        assert_eq!(f.cached(), 0);
        // A stamp ahead of the clock is cached until it is 2 hours old.
        assert_eq!(serve(&mut f, t0, tag(2), true, t0 + 60), Fresh::Answer);
        assert_eq!(
            serve(&mut f, t0 + 2 * H + 60, tag(2), true, t0 + 60),
            Fresh::Drop
        );
        assert_eq!(
            serve(&mut f, t0 + 2 * H + 61, tag(2), true, t0 + 60),
            Fresh::Stale
        );
    }

    #[test]
    fn full_cache_fails_closed_and_frees_by_stamp_age() {
        let mut f = Freshness::new(R);
        for i in 0..512u32 {
            assert_eq!(serve(&mut f, R + i, tag(i), true, R + i), Fresh::Answer);
        }
        assert_eq!(f.cached(), 512);
        // The 513th is dropped and evicts nothing; a live tag stays live.
        assert_eq!(
            serve(&mut f, R + 600, tag(1000), true, R + 600),
            Fresh::Drop
        );
        assert_eq!(serve(&mut f, R + 700, tag(0), true, R), Fresh::Drop);
        assert!(!f.answered(R + 700, tag(1001), R + 700));
        assert_eq!(f.cached(), 512);
        // Once tag 0's stamp is over 2 hours old its slot is free.
        let later = R + 2 * H + 1;
        assert_eq!(serve(&mut f, later, tag(1000), true, later), Fresh::Answer);
    }

    #[test]
    fn only_answered_requests_are_cached() {
        // A code 3 answer, or silence, leaves the tag out: the caller does not
        // call `answered`, and a resend is judged again.
        let mut f = Freshness::new(R);
        let now = R + H;
        assert_eq!(f.classify(now, tag(1), true, now), Fresh::Answer);
        assert_eq!(f.classify(now + 5, tag(1), true, now), Fresh::Answer);
        assert!(f.answered(now + 5, tag(1), now));
        assert!(!f.answered(now + 6, tag(1), now));
        assert_eq!(f.classify(now + 6, tag(1), true, now), Fresh::Drop);
    }

    #[test]
    fn attack_static_clock_cannot_keep_a_recording_fresh() {
        // Attack: the depot sends nothing for 30 hours and an outsider
        // replays a request recorded at the start. Its stamp ages with the
        // depot's running time, whatever the depot transmits.
        let mut f = Freshness::new(R);
        let t0 = R + 60;
        assert_eq!(serve(&mut f, t0, tag(7), true, t0), Fresh::Answer);
        for h in 1..=30u32 {
            let now = t0 + h * H + 1;
            let r = serve(&mut f, now, tag(7), true, t0);
            // Cached for 2 hours, then stale, then dropped after a day.
            let want = match h {
                0..2 => Fresh::Drop,
                2..24 => Fresh::Stale,
                _ => Fresh::Drop,
            };
            assert_eq!(r, want, "hour {h}");
        }
        assert_eq!(f.cached(), 0);
    }

    #[test]
    fn attack_stale_flood_cannot_flush_the_cache() {
        // Attack: replay 600 old and old-epoch recordings, then replay a
        // request answered a moment ago.
        let mut f = Freshness::new(R);
        let now = R + 30 * H;
        assert_eq!(serve(&mut f, now, tag(9999), true, now), Fresh::Answer);
        for i in 0..600u32 {
            let epoch_ok = i % 2 == 0;
            let r = serve(&mut f, now + i, tag(i), epoch_ok, now - 5 * H);
            assert_eq!(r, Fresh::Stale);
        }
        // Ahead and day-old recordings are dropped and cached neither.
        for i in 0..600u32 {
            assert_eq!(
                serve(&mut f, now + 600, tag(i), true, now + 4000),
                Fresh::Behind
            );
            assert_eq!(serve(&mut f, now + 600, tag(i), true, 7), Fresh::Drop);
        }
        assert_eq!(f.cached(), 1);
        assert_eq!(serve(&mut f, now + 1000, tag(9999), true, now), Fresh::Drop);
    }

    #[test]
    fn attack_ahead_stamp_is_behind_and_never_cached() {
        // A stamp ahead of the clock is not cached, so each replay
        // is judged afresh. It could ripen only if a valid MAC ever carried a
        // time the depot had not reported; `clock` tests show none does.
        let mut f = Freshness::new(R);
        let now = R + H;
        for k in 0..10u32 {
            assert_eq!(
                serve(&mut f, now + k, tag(1), true, now + 3600),
                Fresh::Behind
            );
        }
        assert_eq!(f.cached(), 0);
    }

    #[test]
    fn attack_restart_never_answers_what_an_earlier_start_answered() {
        // Before the restart the depot answered stamps up to its ceiling C.
        // The cache is lost; the next start resumes at R2 = C + 2 min.
        let c = R + 30 * 60;
        let mut f = Freshness::new(R);
        let answered: Vec<u32> = (0..30).map(|k| R + k * 60).chain([c]).collect();
        for (i, &s) in answered.iter().enumerate() {
            assert_eq!(serve(&mut f, s, tag(i as u32), true, s), Fresh::Answer);
        }
        let r2 = c + 120;
        let mut g = Freshness::new(r2);
        for now in (r2..r2 + 30 * H).step_by(600) {
            for (i, &s) in answered.iter().enumerate() {
                assert_ne!(g.classify(now, tag(i as u32), true, s), Fresh::Answer);
            }
        }
    }

    #[test]
    fn zero_hop_encodings_are_one_route() {
        let mut l = ReplyLimits::new();
        let a = Path::from_wire(0x00, &[]).unwrap();
        let b = Path::from_wire(0x40, &[]).unwrap();
        let c = Path::from_wire(0x80, &[]).unwrap();
        assert_eq!(l.grant(0, &a, 17), Grant::Send(17));
        assert_eq!(l.grant(0, &b, 17), Grant::Send(15));
        assert_eq!(l.grant(0, &c, 17), Grant::OverLimitStatus);
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let mut f = Freshness::new(u32::MAX);
        let _ = f.classify(u32::MAX, [0; 4], true, u32::MAX);
        let _ = f.classify(0, [1; 4], true, 0);
        let _ = f.answered(u32::MAX, [2; 4], 0);
        let mut g = Freshness::new(0);
        let _ = g.classify(0, [0; 4], true, u32::MAX);
        let _ = g.classify(u32::MAX, [0; 4], true, 1);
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
    fn over_limit_statuses_are_capped_per_hour_across_paths() {
        let mut l = ReplyLimits::new();
        // Spend the hour's reply room across 8 paths.
        for n in 0..8u8 {
            assert_eq!(l.grant(0, &path(n), 15), Grant::Send(15));
        }
        let mut told = 0;
        for n in 10..60u8 {
            if l.grant(MIN, &path(n), 1) == Grant::OverLimitStatus {
                told += 1;
            }
        }
        assert_eq!(told, OVER_LIMIT_PER_HOUR);
        // A path not yet told stays silent while the cap holds.
        assert_eq!(l.grant(30 * MIN, &path(70), 1), Grant::Silent);
        // The statuses age out after an hour, and the reply room with them.
        assert_eq!(l.grant(HOUR + 20_000, &path(71), 1), Grant::Send(1));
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

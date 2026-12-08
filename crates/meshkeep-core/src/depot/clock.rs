//! The depot's running time, held under its durable time ceiling (wire
//! format, Request freshness; depot store, Writing).
//!
//! Running time counts seconds while the depot is powered and is shared by
//! its channels. Members stamp requests with it, and it ages packets. The
//! store keeps a durable ceiling ahead of it; this clock never reports, and
//! never runs, past that ceiling. When it reaches the ceiling it holds until
//! the caller has raised the ceiling in the store, and time spent held is
//! not counted. A start resumes at the restart point R, the highest ceiling
//! the store found plus `START_SKIP_S`, and reports nothing until the
//! start's raise is durable.
//!
//! Sans-IO: the caller passes local monotonic milliseconds and does the
//! raise:
//!
//! ```ignore
//! if clock.needs_raise(local) {
//!     if let Ok(c) = store.raise_time_ceiling() {
//!         clock.on_raised(local, c);
//!     }
//! }
//! let now = clock.now_ms(local); // None until the start's raise is durable
//! ```

use crate::time::Millis;

/// Seconds of running time each ceiling raise reserves (**Proposed**).
pub const TIME_RESERVE_S: u32 = 30 * 60;
/// Seconds added to the highest ceiling found at a start.
pub const START_SKIP_S: u32 = 2 * 60;

/// Running time under a durable ceiling. See the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepotClock {
    restart: u32,
    /// The newest durable ceiling, in seconds.
    ceiling: u32,
    /// Running time at `base_local`, in milliseconds.
    base_ms: Millis,
    base_local: Millis,
}

impl DepotClock {
    /// A clock for a start: `restart_point` and `ceiling` come from the
    /// store (`Store::restart_point`, `Store::time_ceiling`). Running time is
    /// R at `local`; it is not usable until a ceiling at or above R is
    /// durable.
    pub fn new(restart_point: u32, ceiling: u32, local: Millis) -> Self {
        Self {
            restart: restart_point,
            ceiling,
            base_ms: Millis::from(restart_point) * 1000,
            base_local: local,
        }
    }

    pub fn restart_point(&self) -> u32 {
        self.restart
    }

    /// The durable ceiling the clock is held under.
    pub fn ceiling(&self) -> u32 {
        self.ceiling
    }

    /// True once this start's raise is durable.
    pub fn started(&self) -> bool {
        self.ceiling >= self.restart
    }

    /// Running time in milliseconds, or `None` before the start's raise.
    /// Never beyond the ceiling: at the ceiling the clock holds.
    pub fn now_ms(&mut self, local: Millis) -> Option<Millis> {
        if !self.started() {
            return None;
        }
        let cap = Millis::from(self.ceiling) * 1000;
        let run = self
            .base_ms
            .saturating_add(local.saturating_sub(self.base_local));
        if run >= cap {
            // Hold: time from here until a raise is not counted.
            self.base_ms = cap;
            self.base_local = local.max(self.base_local);
            return Some(cap);
        }
        Some(run)
    }

    /// Running time in whole seconds, as reported on air and compared with
    /// request stamps; `None` before the start's raise.
    pub fn now_s(&mut self, local: Millis) -> Option<u32> {
        self.now_ms(local)
            .map(|ms| u32::try_from(ms / 1000).unwrap_or(u32::MAX))
    }

    /// The ceiling must be raised: the start's raise is not done, or the
    /// clock has reached the ceiling.
    pub fn needs_raise(&mut self, local: Millis) -> bool {
        match self.now_ms(local) {
            None => true,
            Some(ms) => ms >= Millis::from(self.ceiling) * 1000,
        }
    }

    /// A raise to `ceiling` is durable. A held clock carries on from where
    /// it held; a ceiling lower than the current one is ignored.
    pub fn on_raised(&mut self, local: Millis, ceiling: u32) {
        if self.started() {
            // Settle the held time before moving the cap.
            let _ = self.now_ms(local);
        } else {
            self.base_ms = Millis::from(self.restart) * 1000;
            self.base_local = local;
        }
        self.ceiling = self.ceiling.max(ceiling);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::depot::limits::{Fresh, Freshness};
    use crate::depot::store::{MemStore, Store};
    use crate::types::StoreEpoch;

    const S: Millis = 1000;

    fn raise(clock: &mut DepotClock, store: &mut MemStore, local: Millis) {
        if clock.needs_raise(local) {
            let c = store.raise_time_ceiling().unwrap();
            clock.on_raised(local, c);
        }
    }

    #[test]
    fn nothing_is_reported_before_the_start_raise() {
        let mut c = DepotClock::new(1000, 880, 5 * S);
        assert!(!c.started());
        assert_eq!(c.now_ms(6 * S), None);
        assert!(c.needs_raise(6 * S));
        c.on_raised(10 * S, 1000 + TIME_RESERVE_S);
        // Resumes at R from the moment the raise was durable.
        assert_eq!(c.now_s(10 * S), Some(1000));
        assert_eq!(c.now_s(15 * S), Some(1005));
        assert!(!c.needs_raise(15 * S));
    }

    #[test]
    fn clock_holds_at_the_ceiling_until_raised() {
        let mut c = DepotClock::new(100, 100, 0);
        c.on_raised(0, 200);
        assert_eq!(c.now_s(50 * S), Some(150));
        // Past the ceiling in local time: held at it.
        assert_eq!(c.now_s(500 * S), Some(200));
        assert_eq!(c.now_s(900 * S), Some(200));
        assert!(c.needs_raise(900 * S));
        // A raise lets it carry on from 200, not jump.
        c.on_raised(1000 * S, 300);
        assert_eq!(c.now_s(1000 * S), Some(200));
        assert_eq!(c.now_s(1010 * S), Some(210));
        // A lower ceiling is ignored.
        c.on_raised(1010 * S, 150);
        assert_eq!(c.ceiling(), 300);
    }

    #[test]
    fn local_clock_going_back_does_not_move_running_time_back() {
        let mut c = DepotClock::new(10, 10, 100 * S);
        c.on_raised(100 * S, 1000);
        assert_eq!(c.now_s(150 * S), Some(60));
        assert_eq!(c.now_s(120 * S), Some(30));
        // Held at a cap, then local goes back: still at the cap.
        assert_eq!(c.now_s(10_000 * S), Some(1000));
        assert_eq!(c.now_s(0), Some(1000));
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let mut c = DepotClock::new(u32::MAX, u32::MAX, Millis::MAX);
        let _ = c.now_ms(0);
        let _ = c.now_ms(Millis::MAX);
        c.on_raised(Millis::MAX, u32::MAX);
        let _ = c.now_s(Millis::MAX);
        let _ = c.needs_raise(0);
    }

    /// One depot start: store restart, clock, freshness.
    fn start(store: &mut MemStore, local: Millis) -> (DepotClock, Freshness) {
        let mut clock = DepotClock::new(store.restart_point(), store.time_ceiling(), local);
        raise(&mut clock, store, local);
        let fresh = Freshness::new(store.restart_point());
        (clock, fresh)
    }

    #[test]
    fn attack_no_reported_time_is_ever_ahead_after_a_restart() {
        // B1: the depot reports times, then restarts (with and without
        // power off). Every time reported before is below the new restart
        // point, so a member stamp taken from any of them is never ahead of
        // the depot's clock in that epoch, and never answered after.
        let mut store = MemStore::new(20, 4096).unwrap();
        store.add_channel(0, StoreEpoch(1)).unwrap();
        let mut reported: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
        let mut local = 0;
        for round in 0..6u64 {
            let (mut clock, mut fresh) = start(&mut store, local);
            let r = clock.restart_point();
            for &t in &reported {
                assert!(t < r, "round {round}: {t} not below R {r}");
            }
            // Run for up to 3 hours, raising as the ceiling is reached, and
            // reporting a time every 5 minutes.
            for _ in 0..(round * 12) {
                local += 300 * S;
                raise(&mut clock, &mut store, local);
                let now = clock.now_s(local).unwrap();
                assert!(now <= store.time_ceiling());
                reported.push(now);
            }
            // Replays of every earlier stamp at this start: never answered.
            let now = clock.now_s(local).unwrap();
            for (i, &t) in reported.iter().enumerate() {
                if t < r {
                    let got = fresh.classify(now, (i as u32).to_le_bytes(), true, t);
                    assert_ne!(got, Fresh::Answer);
                }
            }
            // Power off for 10 hours: running time does not count it.
            local += 10 * 3600 * S;
            store.restart();
        }
    }

    #[test]
    fn attack_stuck_depot_holds_its_clock() {
        // A depot that cannot raise reports no time past its ceiling.
        let mut store = MemStore::new(20, 4096).unwrap();
        store.add_channel(0, StoreEpoch(1)).unwrap();
        let (mut clock, _) = start(&mut store, 0);
        let ceiling = store.time_ceiling();
        store.set_fail_writes(true);
        for k in 1..100u64 {
            let local = k * 600 * S;
            if clock.needs_raise(local)
                && let Ok(c) = store.raise_time_ceiling()
            {
                clock.on_raised(local, c);
            }
            assert!(clock.now_s(local).unwrap() <= ceiling);
        }
        // After a restart, R is above everything it reported.
        store.set_fail_writes(false);
        store.restart();
        assert!(store.restart_point() > ceiling);
    }
}

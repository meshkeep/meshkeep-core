//! Clocks for the host. Everything takes the clock as a parameter; only
//! [`MonotonicClock`] reads real time, and nothing else in the crate does.
//!
//! The depot machine counts local monotonic milliseconds. Its running time (what
//! it reports and compares with request stamps) is kept under the store's
//! durable time ceiling and resumes from the store's restart point, so the host
//! persists nothing of its own: the ceiling raise is the depot machine's write.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use meshkeep_companion::{Clock, FakeClock};
use meshkeep_core::Millis;

/// A [`Clock`] that also tells the local monotonic time, in milliseconds from
/// its own start.
pub trait HostClock: Clock {
    fn now_ms(&self) -> Millis;
    /// The same clock as a [`FakeClock`], when it is one, so fake radios can tick on it.
    fn fake_clock(&self) -> Option<FakeClock> {
        None
    }
}

/// Host time: monotonic milliseconds and the wall clock, both injected.
pub trait Time {
    fn mono_ms(&self) -> Millis;
    fn unix(&self) -> u32;
}

/// The real clock: monotonic time since it was created, the wall clock, and sleeps on the
/// tokio timer.
#[derive(Clone, Copy)]
pub struct MonotonicClock {
    start: Instant,
}

impl MonotonicClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    async fn sleep_ms(&self, ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await
    }
}

impl HostClock for MonotonicClock {
    fn now_ms(&self) -> Millis {
        Millis::try_from(self.start.elapsed().as_millis()).unwrap_or(Millis::MAX)
    }
}

impl Time for MonotonicClock {
    fn mono_ms(&self) -> Millis {
        HostClock::now_ms(self)
    }

    fn unix(&self) -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32)
    }
}

impl HostClock for FakeClock {
    fn now_ms(&self) -> Millis {
        FakeClock::now_ms(self)
    }
    fn fake_clock(&self) -> Option<FakeClock> {
        Some(self.clone())
    }
}

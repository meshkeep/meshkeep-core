//! Time sources. All time is supplied by the caller.

use core::cell::Cell;

#[cfg(feature = "alloc")]
use rand_core::RngCore;

/// Monotonic milliseconds, always supplied by the caller.
pub type Millis = u64;

/// The time passed to every stateful call of a facade: monotonic
/// milliseconds since this boot and the wall clock when known.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Now {
    pub mono: Millis,
    /// Unix seconds; `None` when unknown.
    pub unix: Option<u32>,
}

impl Now {
    pub fn new(mono: Millis, unix: Option<u32>) -> Self {
        Self { mono, unix }
    }

    /// The wall clock as the state machines take it: 0 when unknown.
    pub fn wall(&self) -> u32 {
        self.unix.unwrap_or(0)
    }
}

/// `base` plus a uniformly random 0 to 25% of it.
#[cfg(feature = "alloc")]
pub(crate) fn jitter(rng: &mut impl RngCore, base: Millis) -> Millis {
    base.saturating_add(jitter_only(rng, base))
}

/// A uniformly random 0 to 25% of `base`. Draws nothing when that is 0.
#[cfg(feature = "alloc")]
pub(crate) fn jitter_only(rng: &mut impl RngCore, base: Millis) -> Millis {
    let quarter = base / 4;
    if quarter == 0 {
        0
    } else {
        rng.next_u64() % (quarter + 1)
    }
}

/// Source of wall-clock time.
pub trait WallClock {
    fn unix_seconds(&self) -> u32;
}

/// A settable clock for tests.
pub struct FakeWallClock(pub Cell<u32>);

impl FakeWallClock {
    pub fn new(unix_seconds: u32) -> Self {
        Self(Cell::new(unix_seconds))
    }

    pub fn set(&self, unix_seconds: u32) {
        self.0.set(unix_seconds);
    }

    pub fn advance(&self, seconds: u32) {
        self.0.set(self.0.get().wrapping_add(seconds));
    }
}

impl WallClock for FakeWallClock {
    fn unix_seconds(&self) -> u32 {
        self.0.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_sets_and_advances() {
        let c = FakeWallClock::new(100);
        assert_eq!(c.unix_seconds(), 100);
        c.advance(5);
        assert_eq!(c.unix_seconds(), 105);
        c.set(7);
        assert_eq!(c.unix_seconds(), 7);
    }
}

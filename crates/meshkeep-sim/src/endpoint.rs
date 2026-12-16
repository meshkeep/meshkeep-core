//! A bare radio for scenarios and tests: records what it hears and sends
//! what it is told to.

use meshkeep_core::Millis;

use crate::engine::{Rx, SimNode, Tx};
use crate::rng::SimRng;

/// A packet an [`Endpoint`] heard.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Heard {
    pub at: Millis,
    pub raw: Vec<u8>,
}

/// Records every packet it hears. It never transmits by itself; a scenario
/// queues sends with `Sim::with_node`.
#[derive(Default)]
pub struct Endpoint {
    pub heard: Vec<Heard>,
}

impl Endpoint {
    pub fn new() -> Self {
        Self::default()
    }

    /// A packet to send with the default priority.
    pub fn send(&self, raw: Vec<u8>) -> Vec<Tx> {
        vec![Tx::new(raw, 0)]
    }
}

impl SimNode for Endpoint {
    fn on_receive(&mut self, now: Millis, rx: &Rx<'_>, _rng: &mut SimRng) -> Vec<Tx> {
        self.heard.push(Heard {
            at: now,
            raw: rx.raw.to_vec(),
        });
        Vec::new()
    }

    fn on_timer(&mut self, _now: Millis, _rng: &mut SimRng) -> Vec<Tx> {
        Vec::new()
    }

    fn next_deadline(&self) -> Option<Millis> {
        None
    }
}

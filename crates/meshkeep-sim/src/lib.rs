//! Meshkeep simulator: a deterministic discrete-event simulation of a
//! MeshCore network carrying Meshkeep.
//!
//! - [`engine`]: simulated time, the radio channel and each node's transmit
//!   queue. Nodes implement [`SimNode`].
//! - [`radio`]: modulation settings, airtime and link settings.
//! - [`repeater`]: the stock repeater model.
//! - [`nodes`]: the real Meshkeep member and depot machines as nodes.
//! - [`companion`]: the far side of a companion transport, for host tools.
//! - [`endpoint`]: a bare radio for scenarios.
//! - [`rng`]: seeded random streams.
//!
//! Everything runs on simulated milliseconds with seeded randomness, so a run
//! is a pure function of its seed and scenario.

pub mod companion;
pub mod endpoint;
pub mod engine;
pub mod nodes;
pub mod radio;
pub mod repeater;
pub mod rng;

pub use companion::{OFFLINE_QUEUE, RAW_SEND_BATCH, SentRaw, SimCompanion};
pub use endpoint::Endpoint;
pub use engine::{
    EventLimit, NodeId, NodeOpts, NodeStats, Rx, RxFail, Sim, SimConfig, SimNode, TraceEvent, Tx,
};
pub use nodes::{CompanionLimits, DepotNode, MemberNode};
pub use radio::{LinkCfg, RadioParams};
pub use repeater::{
    LoopDetect, RegionCfg, RepeaterConfig, RepeaterStats, SeenTable, StockRepeater,
};
pub use rng::SimRng;

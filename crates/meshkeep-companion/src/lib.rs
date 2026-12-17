//! Client for the MeshCore companion radio protocol over USB serial or TCP.
//!
//! Every command and push code is taken from upstream
//! `examples/companion_radio/MyMesh.cpp` at meshcore-dev commit `a2921870`;
//! line numbers in comments refer to that file at that commit unless noted.
//! Framing and the framing helpers are adapted from meshkeep-proxy
//! (`src/protocol.rs`, `src/radio.rs`), MIT-relicensed by its owner.
//!
//! The crate reads no real clock: command deadlines use an injected `Clock`.

mod client;
mod error;
mod fake;
mod frame;
mod transport;

pub mod codes;

pub use client::{ChannelInfo, Clock, Companion, DeviceInfo, Event, NoClock, SelfInfo, Tuning};
pub use error::{Error, Result};
pub use fake::{FakeClock, FakeRadio, SendStall};
pub use frame::{FRAME_FROM_RADIO, FRAME_TO_RADIO, MAX_FRAME_SIZE, MAX_RAW_PACKET, encode_frame};
pub use transport::{RESYNC_PAD, SERIAL_BAUD, StreamTransport, Transport, serial, tcp};

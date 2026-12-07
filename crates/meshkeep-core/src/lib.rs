//! Meshkeep core: protocol library, `no_std`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod error;
pub mod keys;
pub mod time;
pub mod types;

pub use error::Error;
pub use keys::{ChannelSecret, DepotChannelKeys, LinkKeys, MemberKeys, channel_hash};
pub use time::{FakeWallClock, Millis, WallClock};
pub use types::{DepotId, PacketHash, Path, Prefix, StoreEpoch};

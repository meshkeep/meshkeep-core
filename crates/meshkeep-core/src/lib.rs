//! Meshkeep core: protocol library, `no_std`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod error;
#[cfg(feature = "alloc")]
pub mod invite;
pub mod keys;
pub mod time;
pub mod types;

pub use error::Error;
#[cfg(feature = "alloc")]
pub use invite::{Invite, InviteUpdate, generate_region, validate_region};
pub use keys::{ChannelSecret, DepotChannelKeys, LinkKeys, MemberKeys, channel_hash};
pub use time::{FakeWallClock, Millis, WallClock};
pub use types::{DepotId, PacketHash, Path, Prefix, StoreEpoch};

//! Meshkeep core: protocol library, `no_std`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
pub mod api;
pub mod channel;
#[cfg(feature = "alloc")]
pub mod depot;
pub mod error;
pub mod fec;
pub mod identity;
#[cfg(feature = "alloc")]
pub mod invite;
pub mod keys;
pub mod link;
#[cfg(feature = "alloc")]
pub mod member;
#[cfg(feature = "alloc")]
pub mod message;
#[cfg(feature = "alloc")]
pub mod observe;
#[cfg(feature = "alloc")]
pub mod outbox;
#[cfg(feature = "alloc")]
pub mod paths;
#[cfg(feature = "alloc")]
pub mod proto;
pub mod radio;
pub mod raw;
pub mod record;
#[cfg(feature = "seal")]
pub mod seal;
pub mod sort;
#[cfg(feature = "alloc")]
pub mod sync;
pub mod time;
pub mod types;
#[cfg(feature = "alloc")]
pub mod view;

/// The build of this crate: `git describe --tags --always` at build time, else the crate version.
/// A field-test build is a `fieldtest-core-vN` tag, so this reads `fieldtest-core-v1` on the tag.
pub const CORE_VERSION: &str = env!("MESHKEEP_CORE_VERSION");

/// The 12-digit commit this crate was built from, or `unknown` outside its own git checkout.
/// Cargo does not fetch tags for a git dependency, so [`CORE_VERSION`] can be a bare SHA there:
/// compare builds on this.
pub const CORE_COMMIT: &str = env!("MESHKEEP_CORE_COMMIT");

pub use error::Error;
pub use identity::{
    canonicalize, content_hash, is_canonical, packet_hash, region_key, transport_code,
};
#[cfg(feature = "alloc")]
pub use invite::{Invite, InviteUpdate, generate_region, validate_region};
pub use keys::{ChannelSecret, DepotChannelKeys, LinkKeys, MemberKeys, channel_hash};
#[cfg(feature = "alloc")]
pub use member::{
    Member, MemberConfig, MemberEvent, MemberLimits, MemberOutput, MemberTerms, MemberTx,
    ReceiveSource, RecordKey, RxMeta,
};
#[cfg(feature = "alloc")]
pub use message::{
    GapChange, MessageId, MessageIndex, Seen, SenderStream, StreamGaps, attempt, attempt_prefixes,
};
#[cfg(feature = "alloc")]
pub use observe::DepotObservation;
#[cfg(feature = "alloc")]
pub use outbox::OutboxMessage;
#[cfg(feature = "alloc")]
pub use paths::PathBook;
pub use raw::{MAX_APP_RX_LOG, MAX_APP_TX, PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, Route};
pub use record::{Content, Opened, RecordHeader};
#[cfg(feature = "seal")]
pub use seal::{SEAL_ITERATIONS, SealError, open, open_with_key, seal, seal_with_key};
pub use time::{FakeWallClock, Millis, Now, WallClock};
pub use types::{DepotId, PacketHash, Path, Prefix, StoreEpoch};

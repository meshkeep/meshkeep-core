//! What a member has heard from one pinned depot: the facts behind the
//! organiser dashboard's health view. RAM only, never persisted. Each value is
//! something the member observed; nothing is inferred from silence.

use crate::time::Millis;
use crate::types::StoreEpoch;

/// Seconds per unit of the announce `oldest_age` field.
const AGE_UNIT_S: u32 = 600;

/// What the member has heard from one pinned depot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DepotObservation {
    /// When the last valid announce arrived, Unix seconds by the host's
    /// clock; `None` if none arrived or the clock was unknown then.
    pub last_announce_unix: Option<u32>,
    /// The same moment on the monotonic clock; `None` before any announce.
    pub last_announce_mono_ms: Option<Millis>,
    /// Store epoch the last valid announce carried.
    pub epoch: Option<StoreEpoch>,
    /// Age of the oldest packet the depot held as of the last announce, in
    /// seconds, in 10 minute steps of the depot's own running time (time it
    /// was powered off is not counted). Not current: it is as old as the
    /// announce.
    pub oldest_held_s: Option<u32>,
    /// The last announce arrived with no hops.
    pub heard_zero_hop: bool,
    /// A path to the depot is confirmed by a reply. It has no age of its
    /// own: `last_reply_*` is how old the confirmation can be.
    pub path_known: bool,
    /// When the last valid status or list reply arrived, Unix seconds.
    pub last_reply_unix: Option<u32>,
    /// The same moment on the monotonic clock.
    pub last_reply_mono_ms: Option<Millis>,
}

/// The sync machine's record of one depot, set only after a packet is opened
/// with the channel keys.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Observed {
    announce: Option<Heard>,
    reply: Option<(Millis, Option<u32>)>,
}

#[derive(Clone, Copy, Debug)]
struct Heard {
    mono: Millis,
    unix: Option<u32>,
    epoch: StoreEpoch,
    oldest_age: u16,
    zero_hop: bool,
}

impl Observed {
    pub(crate) fn announce(
        &mut self,
        mono: Millis,
        unix: Option<u32>,
        epoch: StoreEpoch,
        oldest_age: u16,
        zero_hop: bool,
    ) {
        self.announce = Some(Heard {
            mono,
            unix,
            epoch,
            oldest_age,
            zero_hop,
        });
    }

    pub(crate) fn reply(&mut self, mono: Millis, unix: Option<u32>) {
        self.reply = Some((mono, unix));
    }

    pub(crate) fn view(&self, path_known: bool) -> DepotObservation {
        let a = self.announce;
        DepotObservation {
            last_announce_unix: a.and_then(|h| h.unix),
            last_announce_mono_ms: a.map(|h| h.mono),
            epoch: a.map(|h| h.epoch),
            oldest_held_s: a.map(|h| u32::from(h.oldest_age) * AGE_UNIT_S),
            heard_zero_hop: a.is_some_and(|h| h.zero_hop),
            path_known,
            last_reply_unix: self.reply.and_then(|r| r.1),
            last_reply_mono_ms: self.reply.map(|r| r.0),
        }
    }
}

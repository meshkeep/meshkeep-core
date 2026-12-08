//! Depot announcer (state machines, "Announcer"): decides when a depot
//! announces, where, and with which prefixes. Sans-IO: the caller supplies the
//! clock and sends the returned plans.
//!
//! Packets obtained by depot sync must never reach [`Announcer::on_stored`]:
//! only a packet heard as `GRP_DATA` and made durable is queued as new. There
//! is deliberately no other entry point that queues a prefix.
//!
//! Encoding the announcement and its send counter belong to the depot machine,
//! not here.
//!
//! Every `now` is the depot's running time in milliseconds from
//! [`crate::depot::clock::DepotClock`], so never beyond its durable time
//! ceiling. Each plan carries it in whole seconds as the announcement's depot
//! time.

use alloc::vec::Vec;

use crate::time::Millis;
use crate::types::{DepotId, Path, Prefix};

/// Prefixes in one announcement.
pub const MAX_PREFIXES: usize = 16;
/// Queued prefixes kept. When full, the oldest already-announced prefix (waiting only
/// for its second announcement) is evicted first. A never-announced prefix is dropped
/// only if every entry is unannounced, which needs this many arrivals between two
/// polls; it is then counted, see [`Announcer::dropped_unannounced`].
pub const MAX_QUEUED: usize = 256;
/// Remembered arrival and reply areas; the one expiring soonest is dropped beyond this.
pub const MAX_DYNAMIC_AREAS: usize = 32;
/// Provisioned area paths kept.
pub const MAX_PROVISIONED_AREAS: usize = 16;
/// Lower-ID peers remembered.
pub const MAX_PEERS: usize = 8;

/// Announcer timers. Defaults are the spec's shared timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnounceTimers {
    /// `HOLD`: wait after a new arrival before announcing.
    pub hold: Millis,
    /// `ANN_GAP`: minimum gap between two announcements carrying one prefix.
    pub ann_gap: Millis,
    /// `IDLE_ANN`: idle announcement interval.
    pub idle_ann: Millis,
    /// `AREA_TTL`: how long an arrival or reply path counts as an area.
    pub area_ttl: Millis,
    /// How recent a lower-ID depot's zero-hop announcement must be to suppress ours.
    pub peer_window: Millis,
}

impl Default for AnnounceTimers {
    fn default() -> Self {
        Self {
            hold: 20_000,
            ann_gap: 60_000,
            idle_ann: 30 * 60_000,
            area_ttl: 6 * 3_600_000,
            peer_window: 10 * 60_000,
        }
    }
}

/// One announcement to send: along `via`, listing `prefixes` in arrival order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncePlan {
    /// The depot's running time in seconds when the plan was made: the
    /// announcement's depot time field.
    pub depot_time: u32,
    /// Empty (no hops) means zero-hop.
    pub via: Path,
    pub prefixes: heapless::Vec<Prefix, MAX_PREFIXES>,
}

#[derive(Clone, Debug)]
struct Queued {
    prefix: Prefix,
    seq: u64,
    /// The area the packet arrived along (arrival path reversed); none if zero-hop.
    area: Option<Path>,
    /// 0: first announcement, due at the shared hold deadline. 1: second, due at `due`.
    round: u8,
    due: Millis,
}

#[derive(Clone, Debug)]
struct Area {
    path: Path,
    /// None for a provisioned area, which never expires.
    expires: Option<Millis>,
}

#[derive(Clone, Debug)]
struct Peer {
    id: DepotId,
    at: Millis,
    listed: heapless::Vec<Prefix, MAX_PREFIXES>,
}

/// The announcer for one channel.
#[derive(Clone, Debug)]
pub struct Announcer {
    own_id: DepotId,
    timers: AnnounceTimers,
    areas: Vec<Area>,
    queue: Vec<Queued>,
    peers: Vec<Peer>,
    hold_deadline: Option<Millis>,
    idle_at: Option<Millis>,
    seq: u64,
    dropped: u64,
}

fn id_value(id: DepotId) -> u32 {
    u32::from_le_bytes(id.0)
}

fn covers(longer: &Path, shorter: &Path) -> bool {
    longer.hash_size() == shorter.hash_size() && longer.bytes().starts_with(shorter.bytes())
}

/// Merges paths sharing a chain: duplicates collapse, and a path that is a
/// leading part of another is covered by it.
fn merge(paths: Vec<Path>) -> Vec<Path> {
    let mut out: Vec<Path> = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        let covered = paths
            .iter()
            .enumerate()
            .any(|(j, q)| i != j && covers(q, p) && (q.hops() > p.hops() || (q == p && j < i)));
        if !covered {
            out.push(p.clone());
        }
    }
    out
}

impl Announcer {
    /// `area_paths` are the provisioned area paths; they never expire.
    pub fn new(own_id: DepotId, area_paths: Vec<Path>, timers: AnnounceTimers) -> Self {
        let areas = area_paths
            .into_iter()
            .filter(|p| p.hops() > 0)
            .take(MAX_PROVISIONED_AREAS)
            .map(|path| Area {
                path,
                expires: None,
            })
            .collect();
        Self {
            own_id,
            timers,
            areas,
            queue: Vec::new(),
            peers: Vec::new(),
            hold_deadline: None,
            idle_at: None,
            seq: 0,
            dropped: 0,
        }
    }

    /// A packet was heard as `GRP_DATA` and is durable: queue its prefix and
    /// remember its arrival path reversed as an area. Never call this for a
    /// packet obtained by depot sync.
    pub fn on_stored(&mut self, now: Millis, prefix: Prefix, arrival_path: &Path) {
        self.arm_idle(now);
        if self.queue.iter().any(|q| q.prefix == prefix) {
            return;
        }
        let area = if arrival_path.hops() > 0 {
            let a = arrival_path.reversed();
            self.remember_area(now, a.clone());
            Some(a)
        } else {
            None
        };
        if self.queue.len() >= MAX_QUEUED {
            let victim = self.queue.iter().position(|q| q.round == 1).unwrap_or(0);
            if self.queue[victim].round == 0 {
                self.dropped = self.dropped.saturating_add(1);
            }
            self.queue.remove(victim);
            // Drain as fast as possible.
            self.hold_deadline = Some(now);
        }
        self.seq = self.seq.wrapping_add(1);
        self.queue.push(Queued {
            prefix,
            seq: self.seq,
            area,
            round: 0,
            due: 0,
        });
        if self.hold_deadline.is_none() {
            self.hold_deadline = Some(now.saturating_add(self.timers.hold));
        }
    }

    /// Never-announced prefixes lost to queue overflow; zero unless the caller
    /// stopped polling while over [`MAX_QUEUED`] packets arrived.
    pub fn dropped_unannounced(&self) -> u64 {
        self.dropped
    }

    /// A reply went along `path` (the path the reply took): remember it as an area.
    pub fn on_reply_path(&mut self, now: Millis, path: &Path) {
        self.arm_idle(now);
        if path.hops() > 0 {
            self.remember_area(now, path.clone());
        }
    }

    /// A depot of the same channel announced. Only zero-hop announcements from
    /// a lower ID count, for suppression.
    pub fn on_peer_announce(
        &mut self,
        now: Millis,
        peer: DepotId,
        zero_hop: bool,
        prefixes: &[Prefix],
    ) {
        self.arm_idle(now);
        if !zero_hop || id_value(peer) >= id_value(self.own_id) {
            return;
        }
        let mut listed = heapless::Vec::new();
        for p in prefixes.iter().take(MAX_PREFIXES) {
            let _ = listed.push(*p);
        }
        let entry = Peer {
            id: peer,
            at: now,
            listed,
        };
        if let Some(e) = self.peers.iter_mut().find(|e| e.id == peer) {
            *e = entry;
            return;
        }
        if self.peers.len() >= MAX_PEERS
            && let Some(i) = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.at)
                .map(|(i, _)| i)
        {
            self.peers.remove(i);
        }
        self.peers.push(entry);
    }

    /// Announcements due at `now`. `newest(n)` returns up to `n` newest held
    /// prefixes in arrival order, for idle announcements. Call once at start
    /// so the idle timer is armed, then at [`Self::next_deadline`].
    pub fn poll(
        &mut self,
        now: Millis,
        newest: impl Fn(usize) -> Vec<Prefix>,
    ) -> Vec<AnnouncePlan> {
        self.arm_idle(now);
        self.areas.retain(|a| a.expires.is_none_or(|e| e > now));
        self.peers
            .retain(|p| now.saturating_sub(p.at) <= self.timers.peer_window);

        let hold_ripe = self.hold_deadline.is_some_and(|d| d <= now);
        let mut ripe: Vec<usize> = self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, q)| {
                if q.round == 0 {
                    hold_ripe
                } else {
                    q.due <= now
                }
            })
            .map(|(i, _)| i)
            .collect();
        if !ripe.is_empty() {
            ripe.sort_by_key(|&i| self.queue[i].seq);
            ripe.truncate(MAX_PREFIXES);
            let mut taken = Vec::new();
            let mut keep = Vec::new();
            for (i, q) in core::mem::take(&mut self.queue).into_iter().enumerate() {
                if ripe.contains(&i) {
                    taken.push(q);
                } else {
                    keep.push(q);
                }
            }
            self.queue = keep;
            taken.sort_by_key(|q| q.seq);
            let mut prefixes = heapless::Vec::new();
            let mut areas = Vec::new();
            for q in &taken {
                let _ = prefixes.push(q.prefix);
                if let Some(a) = &q.area {
                    areas.push(a.clone());
                }
            }
            for mut q in taken {
                if q.round == 0 {
                    q.round = 1;
                    q.due = now.saturating_add(self.timers.ann_gap);
                    self.queue.push(q);
                }
            }
            self.hold_deadline = if self.queue.iter().any(|q| q.round == 0) {
                Some(now)
            } else {
                None
            };
            self.idle_at = Some(now.saturating_add(self.timers.idle_ann));
            let mut plans = Vec::new();
            if !self.suppressed(now, &prefixes) {
                plans.push(self.plan(now, None, &prefixes));
            }
            for a in merge(areas) {
                plans.push(self.plan(now, Some(a), &prefixes));
            }
            return plans;
        }

        if self.queue.is_empty() && self.idle_at.is_some_and(|d| d <= now) {
            self.idle_at = Some(now.saturating_add(self.timers.idle_ann));
            let mut prefixes = heapless::Vec::new();
            for p in newest(MAX_PREFIXES).into_iter().take(MAX_PREFIXES) {
                let _ = prefixes.push(p);
            }
            if self.suppressed(now, &prefixes) {
                return Vec::new();
            }
            // Provisioned paths only (spec); remembered areas serve HOLD announcements.
            let areas: Vec<Path> = self
                .areas
                .iter()
                .filter(|a| a.expires.is_none())
                .map(|a| a.path.clone())
                .collect();
            let mut plans = Vec::new();
            plans.push(self.plan(now, None, &prefixes));
            for a in merge(areas) {
                plans.push(self.plan(now, Some(a), &prefixes));
            }
            return plans;
        }
        Vec::new()
    }

    /// The next time `poll` has work, if known. At or before `now` means poll again.
    pub fn next_deadline(&self) -> Option<Millis> {
        let mut d: Option<Millis> = None;
        let mut take = |t: Millis| d = Some(d.map_or(t, |x| x.min(t)));
        if let Some(h) = self.hold_deadline {
            take(h);
        }
        for q in self.queue.iter().filter(|q| q.round == 1) {
            take(q.due);
        }
        if self.queue.is_empty()
            && let Some(i) = self.idle_at
        {
            take(i);
        }
        d
    }

    fn arm_idle(&mut self, now: Millis) {
        if self.idle_at.is_none() {
            self.idle_at = Some(now.saturating_add(self.timers.idle_ann));
        }
    }

    fn remember_area(&mut self, now: Millis, path: Path) {
        let expires = now.saturating_add(self.timers.area_ttl);
        if let Some(a) = self.areas.iter_mut().find(|a| a.path == path) {
            if let Some(e) = a.expires.as_mut() {
                *e = expires;
            }
            return;
        }
        let dynamic = self.areas.iter().filter(|a| a.expires.is_some()).count();
        if dynamic >= MAX_DYNAMIC_AREAS
            && let Some(i) = self
                .areas
                .iter()
                .enumerate()
                .filter(|(_, a)| a.expires.is_some())
                .min_by_key(|(_, a)| a.expires)
                .map(|(i, _)| i)
        {
            self.areas.remove(i);
        }
        self.areas.push(Area {
            path,
            expires: Some(expires),
        });
    }

    /// A lower-ID depot announced zero-hop within the window, and it listed
    /// every prefix we would announce. A peer lists at most 16 prefixes, so
    /// "prefixes the other did not list" can only be judged on the prefixes
    /// this announcement would carry, not on everything held.
    fn suppressed(&self, now: Millis, prefixes: &[Prefix]) -> bool {
        let fresh = |p: &&Peer| now.saturating_sub(p.at) <= self.timers.peer_window;
        self.peers.iter().any(|p| fresh(&p))
            && prefixes.iter().all(|x| {
                self.peers
                    .iter()
                    .filter(fresh)
                    .any(|p| p.listed.contains(x))
            })
    }

    fn plan(
        &self,
        now: Millis,
        via: Option<Path>,
        prefixes: &heapless::Vec<Prefix, MAX_PREFIXES>,
    ) -> AnnouncePlan {
        let via = via.unwrap_or_else(|| Path::empty(1));
        AnnouncePlan {
            depot_time: u32::try_from(now / 1000).unwrap_or(u32::MAX),
            via,
            prefixes: prefixes.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const OWN: DepotId = DepotId([5, 0, 0, 0]);
    const LOW: DepotId = DepotId([1, 0, 0, 0]);
    const HIGH: DepotId = DepotId([9, 0, 0, 0]);

    fn p(n: u8) -> Prefix {
        Prefix([n, 0, 0, 0])
    }

    fn path(hops: &[u8]) -> Path {
        Path::from_wire(hops.len() as u8, hops).unwrap()
    }

    fn none(_: usize) -> Vec<Prefix> {
        Vec::new()
    }

    fn ann(areas: Vec<Path>) -> Announcer {
        Announcer::new(OWN, areas, AnnounceTimers::default())
    }

    fn vias(plans: &[AnnouncePlan]) -> Vec<Vec<u8>> {
        plans.iter().map(|x| x.via.bytes().to_vec()).collect()
    }

    #[test]
    fn announced_twice_never_three_times() {
        let mut a = ann(vec![]);
        a.on_stored(0, p(1), &path(&[1, 2]));
        assert!(a.poll(19_999, none).is_empty());
        assert_eq!(a.next_deadline(), Some(20_000));
        let first = a.poll(20_000, none);
        assert_eq!(vias(&first), vec![vec![], vec![2, 1]]);
        assert_eq!(first[0].prefixes.as_slice(), &[p(1)]);
        assert_eq!(a.next_deadline(), Some(80_000));
        assert!(a.poll(79_999, none).is_empty());
        let second = a.poll(80_000, none);
        assert_eq!(vias(&second), vec![vec![], vec![2, 1]]);
        assert!(
            a.poll(10_000_000, |_| vec![])
                .iter()
                .all(|x| x.prefixes.is_empty())
        );
        assert!(a.queue.is_empty());
    }

    #[test]
    fn every_plan_carries_the_depot_time_in_seconds() {
        let mut a = ann(vec![]);
        a.on_stored(7_200_000, p(1), &path(&[1, 2]));
        let plans = a.poll(7_220_999, none);
        assert_eq!(plans.len(), 2);
        assert!(plans.iter().all(|x| x.depot_time == 7_220));
        // An idle announcement too.
        let idle = a.poll(7_220_999 + 31 * 60_000, |_| vec![p(1)]);
        assert!(!idle.is_empty());
        assert!(idle.iter().all(|x| x.depot_time == 7_220 + 31 * 60));
    }

    #[test]
    fn shared_chain_merged_and_order_kept() {
        let mut a = ann(vec![]);
        a.on_stored(0, p(1), &path(&[1, 2, 3]));
        a.on_stored(5_000, p(2), &path(&[2, 3]));
        a.on_stored(6_000, p(3), &path(&[1, 2, 3]));
        // Reversed: [3,2,1], [3,2], [3,2,1]: the shorter is covered.
        let plans = a.poll(20_000, none);
        assert_eq!(vias(&plans), vec![vec![], vec![3, 2, 1]]);
        assert_eq!(plans[1].prefixes.as_slice(), &[p(1), p(2), p(3)]);
    }

    #[test]
    fn at_most_sixteen_per_announcement() {
        let mut a = ann(vec![]);
        for i in 0..20 {
            a.on_stored(0, p(i), &Path::empty(1));
        }
        let first = a.poll(20_000, none);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].prefixes.len(), 16);
        assert!(a.next_deadline().unwrap() <= 20_000);
        let rest = a.poll(20_000, none);
        assert_eq!(rest[0].prefixes.as_slice(), &[p(16), p(17), p(18), p(19)]);
    }

    #[test]
    fn idle_announces_zero_hop_and_provisioned_areas() {
        let mut a = ann(vec![path(&[7]), path(&[8, 9])]);
        assert!(a.poll(0, none).is_empty());
        assert_eq!(a.next_deadline(), Some(1_800_000));
        assert!(a.poll(1_799_999, none).is_empty());
        let plans = a.poll(1_800_000, |n| (1..=n as u8).map(p).collect());
        assert_eq!(vias(&plans), vec![vec![], vec![7], vec![8, 9]]);
        assert_eq!(plans[0].prefixes.len(), 16);
        assert_eq!(a.next_deadline(), Some(3_600_000));
    }

    #[test]
    fn lower_peer_suppresses_idle_and_zero_hop() {
        let mut a = ann(vec![path(&[7])]);
        a.poll(0, none);
        a.on_peer_announce(1_700_000, LOW, true, &[p(1)]);
        // Idle suppressed, rearmed.
        assert!(a.poll(1_800_000, |_| vec![p(1)]).is_empty());
        // A new prefix the peer did not list: zero-hop goes out.
        a.on_peer_announce(1_900_000, LOW, true, &[p(1)]);
        a.on_stored(1_900_000, p(2), &path(&[4]));
        let plans = a.poll(1_920_000, none);
        assert_eq!(vias(&plans), vec![vec![], vec![4]]);
        a.poll(1_980_000, none);
        // A listed prefix only: zero-hop skipped, area still sent.
        a.on_peer_announce(2_000_000, LOW, true, &[p(3)]);
        a.on_stored(2_000_000, p(3), &path(&[4]));
        let plans = a.poll(2_020_000, none);
        assert_eq!(vias(&plans), vec![vec![4]]);
    }

    #[test]
    fn peer_that_does_not_suppress() {
        let mut a = ann(vec![]);
        a.poll(0, none);
        a.on_peer_announce(0, HIGH, true, &[]);
        a.on_peer_announce(0, OWN, true, &[]);
        a.on_peer_announce(0, LOW, false, &[]);
        assert_eq!(a.poll(1_800_000, none).len(), 1);
        // Heard zero-hop but older than 10 minutes.
        a.on_peer_announce(1_800_000, LOW, true, &[]);
        assert!(a.poll(3_600_000, none).len() == 1);
    }

    #[test]
    fn id_compared_as_little_endian() {
        // 0x00000100 vs 0x01000000 as LE: [0,1,0,0] is 256, [0,0,0,1] is 2^24.
        let mut a = Announcer::new(DepotId([0, 0, 0, 1]), vec![], AnnounceTimers::default());
        a.poll(0, none);
        a.on_peer_announce(1_700_000, DepotId([0, 1, 0, 0]), true, &[]);
        assert!(a.poll(1_800_000, none).is_empty());
        let mut b = Announcer::new(DepotId([0, 1, 0, 0]), vec![], AnnounceTimers::default());
        b.poll(0, none);
        b.on_peer_announce(1_700_000, DepotId([0, 0, 0, 1]), true, &[]);
        assert_eq!(b.poll(1_800_000, none).len(), 1);
    }

    #[test]
    fn idle_uses_provisioned_paths_only() {
        let mut a = ann(vec![path(&[7])]);
        a.on_stored(0, p(1), &path(&[1, 2]));
        a.on_reply_path(0, &path(&[4, 5]));
        a.poll(20_000, none);
        a.poll(80_000, none);
        let plans = a.poll(80_000 + 1_800_000, none);
        assert_eq!(vias(&plans), vec![vec![], vec![7]]);
    }

    #[test]
    fn arrival_and_reply_areas_expire_provisioned_do_not() {
        let mut a = ann(vec![path(&[7])]);
        a.on_stored(0, p(1), &path(&[1, 2]));
        a.on_reply_path(0, &path(&[4, 5]));
        let paths = |a: &Announcer| -> Vec<Vec<u8>> {
            a.areas.iter().map(|x| x.path.bytes().to_vec()).collect()
        };
        assert_eq!(paths(&a), vec![vec![7], vec![2, 1], vec![4, 5]]);
        let ttl = AnnounceTimers::default().area_ttl;
        a.poll(ttl - 1, none);
        assert_eq!(paths(&a), vec![vec![7], vec![2, 1], vec![4, 5]]);
        a.poll(ttl, none);
        assert_eq!(paths(&a), vec![vec![7]]);
        a.poll(ttl * 10, none);
        assert_eq!(paths(&a), vec![vec![7]]);
    }

    #[test]
    fn bounded_memory() {
        let mut a = Announcer::new(DepotId([0, 0, 1, 0]), vec![], AnnounceTimers::default());
        for i in 0..2000u32 {
            let n = i as u8;
            a.on_stored(0, Prefix([n, (i >> 8) as u8, 1, 0]), &path(&[n, 1]));
            a.on_reply_path(0, &path(&[n, 2]));
            a.on_peer_announce(0, DepotId([n, (i >> 8) as u8, 0, 0]), true, &[]);
        }
        assert!(a.queue.len() <= MAX_QUEUED);
        assert!(a.areas.len() <= MAX_DYNAMIC_AREAS);
        assert_eq!(a.peers.len(), MAX_PEERS);
    }

    #[test]
    fn overflow_evicts_announced_before_unannounced() {
        let mut a = ann(vec![]);
        for i in 0..10u8 {
            a.on_stored(0, Prefix([i, 0, 9, 0]), &Path::empty(1));
        }
        // Two polls: 10 prefixes are now waiting for their second announcement.
        a.poll(20_000, none);
        for i in 0..MAX_QUEUED {
            a.on_stored(
                30_000,
                Prefix([i as u8, (i >> 8) as u8, 8, 0]),
                &Path::empty(1),
            );
        }
        assert_eq!(a.dropped_unannounced(), 0);
        let mut seen = 0;
        let mut t = 30_000;
        while seen < MAX_QUEUED && t < 1_000_000 {
            t = a.next_deadline().unwrap().max(t);
            for plan in a.poll(t, none) {
                seen += plan.prefixes.iter().filter(|x| x.0[2] == 8).count();
            }
        }
        // Every new packet was announced at least once (zero-hop plans, both rounds).
        assert!(seen >= MAX_QUEUED);
        assert_eq!(a.dropped_unannounced(), 0);
    }

    #[test]
    fn overflow_of_unannounced_is_counted() {
        let mut a = ann(vec![]);
        for i in 0..MAX_QUEUED + 3 {
            a.on_stored(0, Prefix([i as u8, (i >> 8) as u8, 7, 0]), &Path::empty(1));
        }
        assert_eq!(a.dropped_unannounced(), 3);
        assert_eq!(a.queue.len(), MAX_QUEUED);
        assert_eq!(a.next_deadline(), Some(0));
    }
}

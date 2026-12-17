//! Depot announcer (state machines, "Announcer"): decides when a depot
//! announces, where, and with which prefixes. Sans-IO: the caller supplies the
//! clock and sends the returned plans.
//!
//! Packets obtained by depot sync must never reach [`Announcer::on_stored`]:
//! only a packet heard as `GRP_DATA` and made durable is queued as new. There
//! is deliberately no other entry point that queues a prefix.
//!
//! Every depot announces on its own timers. There is no suppression by
//! another depot's announcements: a depot cannot authenticate a peer.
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
use crate::types::{Path, Prefix};

/// Prefixes in one announcement.
pub const MAX_PREFIXES: usize = 16;
/// Queued prefixes kept. When full, the oldest already-announced prefix (waiting only
/// for its second announcement) is evicted first. A never-announced prefix is dropped
/// only if every entry is unannounced, which needs this many arrivals between two
/// polls; it is then counted, see [`Announcer::dropped_unannounced`].
pub const MAX_QUEUED: usize = 256;
/// Provisioned area paths kept.
pub const MAX_PROVISIONED_AREAS: usize = 16;

/// Announcer timers. Defaults are the spec's shared timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnounceTimers {
    /// `HOLD`: wait after a new arrival before announcing.
    pub hold: Millis,
    /// `ANN_GAP`: minimum gap between two announcements carrying one prefix.
    pub ann_gap: Millis,
    /// `IDLE_ANN`: idle announcement interval.
    pub idle_ann: Millis,
}

impl Default for AnnounceTimers {
    fn default() -> Self {
        Self {
            hold: 20_000,
            ann_gap: 60_000,
            idle_ann: 30 * 60_000,
        }
    }
}

/// Why an announcement is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnounceKind {
    /// The idle timer.
    Idle,
    /// New prefixes after a hold.
    NewPrefixes,
}

/// One announcement to send: along `via`, listing `prefixes` in arrival order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncePlan {
    /// The depot's running time in seconds when the plan was made: the
    /// announcement's depot time field.
    pub depot_time: u32,
    pub kind: AnnounceKind,
    /// Empty (no hops) means zero-hop.
    pub via: Path,
    pub prefixes: heapless::Vec<Prefix, MAX_PREFIXES>,
}

#[derive(Clone, Debug)]
struct Queued {
    prefix: Prefix,
    /// The packet's arrival index in the store.
    index: u32,
    seq: u64,
    /// The area the packet arrived along (arrival path reversed); none if zero-hop.
    area: Option<Path>,
    /// 0: first announcement, due at the shared hold deadline. 1: second, due at `due`.
    round: u8,
    due: Millis,
}

/// The announcer for one channel.
#[derive(Clone, Debug)]
pub struct Announcer {
    timers: AnnounceTimers,
    /// Provisioned area paths; idle announcements go along these.
    areas: Vec<Path>,
    queue: Vec<Queued>,
    hold_deadline: Option<Millis>,
    idle_at: Option<Millis>,
    seq: u64,
    dropped: u64,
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
    /// `area_paths` are the provisioned area paths.
    pub fn new(area_paths: Vec<Path>, timers: AnnounceTimers) -> Self {
        let areas = area_paths
            .into_iter()
            .filter(|p| p.hops() > 0)
            .take(MAX_PROVISIONED_AREAS)
            .collect();
        Self {
            timers,
            areas,
            queue: Vec::new(),
            hold_deadline: None,
            idle_at: None,
            seq: 0,
            dropped: 0,
        }
    }

    /// Replaces the provisioned area paths. Queued prefixes and timers stay.
    pub fn set_areas(&mut self, area_paths: Vec<Path>) {
        self.areas = area_paths
            .into_iter()
            .filter(|p| p.hops() > 0)
            .take(MAX_PROVISIONED_AREAS)
            .collect();
    }

    /// A packet was heard as `GRP_DATA` and is durable: queue its prefix, with
    /// its arrival index and its arrival path reversed for the HOLD
    /// announcements. Never call this for a packet obtained by depot sync.
    pub fn on_stored(&mut self, now: Millis, prefix: Prefix, index: u32, arrival_path: &Path) {
        self.arm_idle(now);
        if self.queue.iter().any(|q| q.prefix == prefix) {
            return;
        }
        let area = if arrival_path.hops() > 0 {
            Some(arrival_path.reversed())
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
            index,
            seq: self.seq,
            area,
            round: 0,
            due: 0,
        });
        if self.hold_deadline.is_none() {
            self.hold_deadline = Some(now.saturating_add(self.timers.hold));
        }
    }

    /// The store no longer holds packets with an arrival index below
    /// `oldest` (eviction drops a channel's oldest first): stop announcing
    /// them.
    pub fn forget_before(&mut self, oldest: u32) {
        self.queue.retain(|q| q.index >= oldest);
        if !self.queue.iter().any(|q| q.round == 0) {
            self.hold_deadline = None;
        }
    }

    /// Never-announced prefixes lost to queue overflow; zero unless the caller
    /// stopped polling while over [`MAX_QUEUED`] packets arrived.
    pub fn dropped_unannounced(&self) -> u64 {
        self.dropped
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
            crate::sort::insertion_by_key(&mut ripe, |&i| self.queue[i].seq);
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
            crate::sort::insertion_by_key(&mut taken, |q| q.seq);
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
            plans.push(self.plan(now, AnnounceKind::NewPrefixes, None, &prefixes));
            for a in merge(areas) {
                plans.push(self.plan(now, AnnounceKind::NewPrefixes, Some(a), &prefixes));
            }
            return plans;
        }

        if self.queue.is_empty() && self.idle_at.is_some_and(|d| d <= now) {
            self.idle_at = Some(now.saturating_add(self.timers.idle_ann));
            let mut prefixes = heapless::Vec::new();
            for p in newest(MAX_PREFIXES).into_iter().take(MAX_PREFIXES) {
                let _ = prefixes.push(p);
            }
            let mut plans = Vec::new();
            plans.push(self.plan(now, AnnounceKind::Idle, None, &prefixes));
            for a in merge(self.areas.clone()) {
                plans.push(self.plan(now, AnnounceKind::Idle, Some(a), &prefixes));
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

    fn plan(
        &self,
        now: Millis,
        kind: AnnounceKind,
        via: Option<Path>,
        prefixes: &heapless::Vec<Prefix, MAX_PREFIXES>,
    ) -> AnnouncePlan {
        let via = via.unwrap_or_else(|| Path::empty(1));
        AnnouncePlan {
            depot_time: u32::try_from(now / 1000).unwrap_or(u32::MAX),
            kind,
            via,
            prefixes: prefixes.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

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
        Announcer::new(areas, AnnounceTimers::default())
    }

    fn vias(plans: &[AnnouncePlan]) -> Vec<Vec<u8>> {
        plans.iter().map(|x| x.via.bytes().to_vec()).collect()
    }

    #[test]
    fn announced_twice_never_three_times() {
        let mut a = ann(vec![]);
        a.on_stored(0, p(1), 1, &path(&[1, 2]));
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
        a.on_stored(7_200_000, p(1), 1, &path(&[1, 2]));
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
        a.on_stored(0, p(1), 1, &path(&[1, 2, 3]));
        a.on_stored(5_000, p(2), 1, &path(&[2, 3]));
        a.on_stored(6_000, p(3), 1, &path(&[1, 2, 3]));
        // Reversed: [3,2,1], [3,2], [3,2,1]: the shorter is covered.
        let plans = a.poll(20_000, none);
        assert_eq!(vias(&plans), vec![vec![], vec![3, 2, 1]]);
        assert_eq!(plans[1].prefixes.as_slice(), &[p(1), p(2), p(3)]);
    }

    #[test]
    fn at_most_sixteen_per_announcement() {
        let mut a = ann(vec![]);
        for i in 0..20 {
            a.on_stored(0, p(i), 1, &Path::empty(1));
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
    fn idle_uses_provisioned_paths_only() {
        let mut a = ann(vec![path(&[7])]);
        a.on_stored(0, p(1), 1, &path(&[1, 2]));
        a.poll(20_000, none);
        a.poll(80_000, none);
        let plans = a.poll(80_000 + 1_800_000, none);
        assert_eq!(vias(&plans), vec![vec![], vec![7]]);
    }

    #[test]
    fn hold_goes_along_arrival_path_and_idle_does_not() {
        let mut a = ann(vec![path(&[7])]);
        a.on_stored(0, p(1), 1, &path(&[1, 2]));
        let first = a.poll(20_000, none);
        assert_eq!(vias(&first), vec![vec![], vec![2, 1]]);
        let second = a.poll(80_000, none);
        assert_eq!(vias(&second), vec![vec![], vec![2, 1]]);
        // Idle uses the provisioned path only.
        let idle = a.poll(80_000 + 1_800_000, |_| vec![p(1)]);
        assert_eq!(vias(&idle), vec![vec![], vec![7]]);
    }

    #[test]
    fn forgotten_prefixes_are_not_announced() {
        let mut a = ann(vec![]);
        a.on_stored(0, p(1), 1, &path(&[1, 2]));
        a.on_stored(0, p(2), 2, &path(&[3]));
        a.on_stored(0, p(3), 3, &Path::empty(1));
        a.forget_before(3);
        let plans = a.poll(20_000, none);
        // Only the zero-hop plan: the forgotten prefixes' paths go too.
        assert_eq!(vias(&plans), vec![vec![]]);
        assert_eq!(plans[0].prefixes.as_slice(), &[p(3)]);
        // Waiting for its second announcement, then forgotten: nothing due
        // but the idle timer.
        a.forget_before(4);
        assert!(a.queue.is_empty());
        assert_eq!(a.next_deadline(), Some(20_000 + 1_800_000));
    }

    #[test]
    fn forgetting_every_unannounced_prefix_clears_the_hold() {
        let mut a = ann(vec![]);
        a.on_stored(0, p(1), 1, &Path::empty(1));
        a.forget_before(2);
        assert_eq!(a.next_deadline(), Some(1_800_000));
        assert!(a.poll(20_000, none).is_empty());
    }

    #[test]
    fn bounded_memory() {
        let mut a = Announcer::new(vec![], AnnounceTimers::default());
        for i in 0..2000u32 {
            let n = i as u8;
            a.on_stored(0, Prefix([n, (i >> 8) as u8, 1, 0]), 1, &path(&[n, 1]));
        }
        assert!(a.queue.len() <= MAX_QUEUED);
    }

    #[test]
    fn overflow_evicts_announced_before_unannounced() {
        let mut a = ann(vec![]);
        for i in 0..10u8 {
            a.on_stored(0, Prefix([i, 0, 9, 0]), 1, &Path::empty(1));
        }
        // Two polls: 10 prefixes are now waiting for their second announcement.
        a.poll(20_000, none);
        for i in 0..MAX_QUEUED {
            a.on_stored(
                30_000,
                Prefix([i as u8, (i >> 8) as u8, 8, 0]),
                1,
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
            a.on_stored(
                0,
                Prefix([i as u8, (i >> 8) as u8, 7, 0]),
                1,
                &Path::empty(1),
            );
        }
        assert_eq!(a.dropped_unannounced(), 3);
        assert_eq!(a.queue.len(), MAX_QUEUED);
        assert_eq!(a.next_deadline(), Some(0));
    }
}

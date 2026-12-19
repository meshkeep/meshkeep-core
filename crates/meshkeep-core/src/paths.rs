//! Path book: learn, rank and drop paths to each depot.
//!
//! A path learned from an announcement is a candidate until a reply comes back along it.
//! Three unanswered requests drop a path (`PATH_STALE`).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::time::Millis;
use crate::types::{DepotId, Path};

/// Unanswered requests after which a path is dropped (`PATH_STALE`).
pub const PATH_STALE: u8 = 3;
/// Most depots tracked; the least recently touched is evicted beyond this.
pub const MAX_DEPOTS: usize = 64;
/// Most paths kept per depot; the worst ranked is evicted beyond this.
pub const MAX_PATHS_PER_DEPOT: usize = 8;

#[derive(Clone, Debug)]
struct Entry {
    path: Path,
    confirmed: bool,
    unanswered: u8,
    stamp: Millis,
    seq: u64,
}

#[derive(Clone, Debug)]
struct Depot {
    id: DepotId,
    entries: Vec<Entry>,
    /// The last path was dropped as stale and nothing has been learned since.
    exhausted: bool,
    /// That path: member sync goes on asking along it, slowly, so it does
    /// not depend on hearing an announcement to try again. Boxed: most
    /// depots never need it and a Path is large.
    last: Option<Box<Path>>,
    touched: u64,
}

/// Known paths to each depot.
#[derive(Clone, Debug, Default)]
pub struct PathBook {
    depots: Vec<Depot>,
    counter: u64,
    /// Most paths kept per depot; 0 means [`MAX_PATHS_PER_DEPOT`].
    per_depot: usize,
}

/// The path to the depot for a member that heard the announcement, or `None` if the
/// remaining path is not the tail of the via path (a malformed or mangled packet).
/// The empty path always has hash size 1 (path_len 0x00), whatever size it was sent with.
fn canonical(path: &Path) -> Path {
    if path.hops() == 0 {
        Path::from_wire(0, &[]).unwrap_or_else(|_| path.clone())
    } else {
        path.clone()
    }
}

fn path_to_depot(via: &Path, remaining: &Path) -> Option<Path> {
    let rem = remaining.bytes();
    let all = via.bytes();
    if !rem.is_empty() && remaining.hash_size() != via.hash_size() {
        return None;
    }
    let travelled_len = all.len().checked_sub(rem.len())?;
    if all.get(travelled_len..)? != rem {
        return None;
    }
    let travelled = all.get(..travelled_len)?;
    let hops = u8::try_from(travelled_len / via.hash_size() as usize).ok()?;
    let len_byte = ((via.hash_size() - 1) << 6) | hops;
    Path::from_wire(len_byte, travelled)
        .ok()
        .map(|p| canonical(&p.reversed()))
}

impl PathBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// A path book keeping at most `per_depot` paths to each depot (1 to
    /// [`MAX_PATHS_PER_DEPOT`]), worst ranked evicted first.
    pub fn with_per_depot(per_depot: usize) -> Self {
        Self {
            per_depot: per_depot.clamp(1, MAX_PATHS_PER_DEPOT),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn test_counts(&self) -> (usize, usize) {
        (
            self.depots.len(),
            self.depots.iter().map(|d| d.entries.len()).sum(),
        )
    }

    fn tick(&mut self) -> u64 {
        self.counter = self.counter.wrapping_add(1);
        self.counter
    }

    fn depot_mut(&mut self, id: DepotId) -> &mut Depot {
        let touched = self.tick();
        if let Some(i) = self.depots.iter().position(|d| d.id == id) {
            let d = &mut self.depots[i];
            d.touched = touched;
            return d;
        }
        if self.depots.len() >= MAX_DEPOTS {
            let oldest = self
                .depots
                .iter()
                .enumerate()
                .min_by_key(|(_, d)| d.touched)
                .map(|(i, _)| i);
            if let Some(i) = oldest {
                self.depots.swap_remove(i);
            }
        }
        let limit = if self.per_depot == 0 {
            MAX_PATHS_PER_DEPOT
        } else {
            self.per_depot
        };
        self.depots.push(Depot {
            id,
            entries: Vec::with_capacity(limit),
            exhausted: false,
            last: None,
            touched,
        });
        let last = self.depots.len() - 1;
        &mut self.depots[last]
    }

    fn insert(&mut self, now: Millis, depot: DepotId, path: Path, confirmed: bool) {
        let seq = self.tick();
        let limit = if self.per_depot == 0 {
            MAX_PATHS_PER_DEPOT
        } else {
            self.per_depot
        };
        let d = self.depot_mut(depot);
        d.exhausted = false;
        d.last = None;
        if let Some(e) = d.entries.iter_mut().find(|e| e.path == path) {
            e.stamp = now;
            e.seq = seq;
            if confirmed {
                e.confirmed = true;
                e.unanswered = 0;
            }
            return;
        }
        if d.entries.len() >= limit {
            let worst = d
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| (e.confirmed, e.stamp, e.seq))
                .map(|(i, _)| i);
            match worst {
                Some(i) if d.entries[i].confirmed && !confirmed => return,
                Some(i) => {
                    d.entries.swap_remove(i);
                }
                None => {}
            }
        }
        d.entries.push(Entry {
            path,
            confirmed,
            unanswered: 0,
            stamp: now,
            seq,
        });
    }

    /// `via` from the announcement body; `remaining` is the path still in the raw packet as heard.
    ///
    /// The path to the depot is the part of `via` already travelled, reversed. A `remaining`
    /// that is not the tail of `via` is ignored. A zero-hop announcement gives the empty path.
    pub fn learn_from_announce(
        &mut self,
        now: Millis,
        depot: DepotId,
        via: &Path,
        remaining: &Path,
    ) {
        if let Some(path) = path_to_depot(via, remaining) {
            self.insert(now, depot, path, false);
        }
    }

    /// A reply came back along `path`.
    pub fn confirmed(&mut self, now: Millis, depot: DepotId, path: &Path) {
        self.insert(now, depot, canonical(path), true);
    }

    /// A request along `path` went unanswered. The third drops the path.
    pub fn unanswered(&mut self, depot: DepotId, path: &Path) {
        let path = &canonical(path);
        let Some(d) = self.depots.iter_mut().find(|d| d.id == depot) else {
            return;
        };
        let Some(i) = d.entries.iter().position(|e| &e.path == path) else {
            return;
        };
        let e = &mut d.entries[i];
        e.unanswered = e.unanswered.saturating_add(1);
        if e.unanswered >= PATH_STALE {
            let e = d.entries.remove(i);
            if d.entries.is_empty() {
                d.exhausted = true;
                d.last = Some(Box::new(e.path));
            }
        }
    }

    /// Confirmed paths first, then the newest.
    pub fn best(&self, depot: DepotId) -> Option<Path> {
        self.depots
            .iter()
            .find(|d| d.id == depot)?
            .entries
            .iter()
            .max_by_key(|e| (e.confirmed, e.stamp, e.seq))
            .map(|e| e.path.clone())
    }

    /// A path to the depot has been confirmed by a reply.
    pub fn has_confirmed(&self, depot: DepotId) -> bool {
        self.depots
            .iter()
            .find(|d| d.id == depot)
            .is_some_and(|d| d.entries.iter().any(|e| e.confirmed))
    }

    /// The best path, or else the last one dropped as stale while nothing
    /// has been learned since. For member sync only: the outbox treats a
    /// depot with every path stale as out of reach.
    pub fn best_or_last(&self, depot: DepotId) -> Option<Path> {
        self.best(depot).or_else(|| {
            self.depots
                .iter()
                .find(|d| d.id == depot)
                .and_then(|d| d.last.as_deref().cloned())
        })
    }

    /// Every known path to the depot has been dropped as stale and none learned since.
    pub fn all_stale(&self, depot: DepotId) -> bool {
        self.depots
            .iter()
            .find(|d| d.id == depot)
            .is_some_and(|d| d.entries.is_empty() && d.exhausted)
    }

    pub fn has_any(&self, depot: DepotId) -> bool {
        self.depots
            .iter()
            .any(|d| d.id == depot && !d.entries.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: DepotId = DepotId([1, 2, 3, 4]);
    const E: DepotId = DepotId([9, 9, 9, 9]);

    fn p(hash_size: u8, bytes: &[u8]) -> Path {
        let hops = (bytes.len() / hash_size as usize) as u8;
        Path::from_wire(((hash_size - 1) << 6) | hops, bytes).unwrap()
    }

    #[test]
    fn final_hop_reverses_whole_via() {
        let mut b = PathBook::new();
        b.learn_from_announce(10, D, &p(1, &[0xa, 0xb, 0xc]), &p(1, &[]));
        assert_eq!(b.best(D), Some(p(1, &[0xc, 0xb, 0xa])));
    }

    #[test]
    fn intermediate_hop_reverses_travelled_part() {
        let mut b = PathBook::new();
        b.learn_from_announce(10, D, &p(1, &[0xa, 0xb, 0xc]), &p(1, &[0xc]));
        assert_eq!(b.best(D), Some(p(1, &[0xb, 0xa])));
    }

    #[test]
    fn multi_byte_hops_keep_hop_bytes() {
        let mut b = PathBook::new();
        b.learn_from_announce(
            10,
            D,
            &p(2, &[0xa1, 0xa2, 0xb1, 0xb2, 0xc1, 0xc2]),
            &p(2, &[0xc1, 0xc2]),
        );
        assert_eq!(b.best(D), Some(p(2, &[0xb1, 0xb2, 0xa1, 0xa2])));
    }

    #[test]
    fn zero_hop_gives_empty_path() {
        let mut b = PathBook::new();
        assert!(!b.has_any(D));
        b.learn_from_announce(10, D, &p(1, &[]), &p(1, &[]));
        assert!(b.has_any(D));
        assert_eq!(b.best(D), Some(p(1, &[])));
    }

    #[test]
    fn in_earshot_is_one_zero_hop_entry_for_any_hash_size() {
        for hs in 1u8..=3 {
            let mut b = PathBook::new();
            let zero = Path::from_wire(0, &[]).unwrap();
            b.learn_from_announce(1, D, &p(hs, &[]), &p(hs, &[]));
            b.learn_from_announce(2, D, &p(1, &[]), &p(1, &[]));
            b.learn_from_announce(3, D, &p(3, &[]), &p(3, &[]));
            assert_eq!(b.best(D), Some(zero.clone()));
            assert_eq!(b.best(D).unwrap().path_len_byte(), 0x00);
            assert_eq!(b.depots[0].entries.len(), 1);
            for _ in 0..3 {
                b.unanswered(D, &p(hs, &[]));
            }
            assert!(!b.has_any(D));
            assert!(b.all_stale(D));
        }
    }

    #[test]
    fn candidate_never_evicts_confirmed() {
        let mut b = PathBook::new();
        for i in 0..MAX_PATHS_PER_DEPOT as u8 {
            b.confirmed(i as Millis, D, &p(1, &[i]));
        }
        b.learn_from_announce(99, D, &p(1, &[200]), &p(1, &[]));
        assert_eq!(b.depots[0].entries.len(), MAX_PATHS_PER_DEPOT);
        assert!(b.depots[0].entries.iter().all(|e| e.confirmed));
    }

    #[test]
    fn mangled_remaining_is_ignored() {
        let mut b = PathBook::new();
        let via = p(1, &[0xa, 0xb, 0xc]);
        b.learn_from_announce(10, D, &via, &p(1, &[0xb]));
        b.learn_from_announce(10, D, &via, &p(2, &[0xb, 0xc]));
        b.learn_from_announce(10, D, &via, &p(1, &[1, 2, 3, 4]));
        b.learn_from_announce(10, D, &p(1, &[]), &p(1, &[0xa]));
        assert!(!b.has_any(D));
    }

    #[test]
    fn three_unanswered_drop_a_path() {
        let mut b = PathBook::new();
        let path = p(1, &[0xc, 0xb]);
        b.learn_from_announce(10, D, &p(1, &[0xb, 0xc]), &p(1, &[]));
        assert_eq!(b.best(D), Some(path.clone()));
        b.unanswered(D, &path);
        b.unanswered(D, &path);
        assert!(b.has_any(D));
        assert!(!b.all_stale(D));
        b.unanswered(D, &path);
        assert!(!b.has_any(D));
        assert_eq!(b.best(D), None);
        assert!(b.all_stale(D));
        b.learn_from_announce(20, D, &p(1, &[0xb, 0xc]), &p(1, &[]));
        assert!(!b.all_stale(D));
        assert!(b.has_any(D));
    }

    #[test]
    fn confirmation_resets_the_count() {
        let mut b = PathBook::new();
        let path = p(1, &[7]);
        b.learn_from_announce(10, D, &p(1, &[7]), &p(1, &[]));
        b.unanswered(D, &path);
        b.unanswered(D, &path);
        b.confirmed(20, D, &path);
        b.unanswered(D, &path);
        b.unanswered(D, &path);
        assert!(b.has_any(D));
        b.unanswered(D, &path);
        assert!(!b.has_any(D));
    }

    #[test]
    fn confirmed_outranks_newer_candidate() {
        let mut b = PathBook::new();
        let old = p(1, &[1]);
        b.learn_from_announce(10, D, &p(1, &[1]), &p(1, &[]));
        b.confirmed(11, D, &old);
        b.learn_from_announce(500, D, &p(1, &[2]), &p(1, &[]));
        assert_eq!(b.best(D), Some(old));
    }

    #[test]
    fn newest_candidate_wins_among_candidates() {
        let mut b = PathBook::new();
        b.learn_from_announce(10, D, &p(1, &[1]), &p(1, &[]));
        b.learn_from_announce(20, D, &p(1, &[2]), &p(1, &[]));
        assert_eq!(b.best(D), Some(p(1, &[2])));
        b.learn_from_announce(30, D, &p(1, &[1]), &p(1, &[]));
        assert_eq!(b.best(D), Some(p(1, &[1])));
    }

    #[test]
    fn one_way_path_dropped_after_three_requests() {
        let mut b = PathBook::new();
        let path = p(1, &[5]);
        b.learn_from_announce(10, D, &p(1, &[5]), &p(1, &[]));
        for _ in 0..3 {
            assert_eq!(b.best(D), Some(path.clone()));
            b.unanswered(D, &path);
        }
        assert_eq!(b.best(D), None);
        assert!(b.all_stale(D));
    }

    #[test]
    fn unknown_depot_and_path_are_harmless() {
        let mut b = PathBook::new();
        b.unanswered(E, &p(1, &[1]));
        assert!(!b.all_stale(E));
        assert_eq!(b.best(E), None);
        b.learn_from_announce(1, D, &p(1, &[1]), &p(1, &[]));
        b.unanswered(D, &p(1, &[2]));
        assert!(b.has_any(D));
    }

    #[test]
    fn bounds_hold() {
        let mut b = PathBook::new();
        for i in 0..20u8 {
            b.learn_from_announce(i as Millis, D, &p(1, &[i]), &p(1, &[]));
        }
        assert_eq!(b.depots[0].entries.len(), MAX_PATHS_PER_DEPOT);
        assert_eq!(b.best(D), Some(p(1, &[19])));
        for i in 0..100u8 {
            b.learn_from_announce(1, DepotId([i, 0, 0, 0]), &p(1, &[]), &p(1, &[]));
        }
        assert_eq!(b.depots.len(), MAX_DEPOTS);
    }
}

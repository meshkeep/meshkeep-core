//! Only verified site inventories enter this reference. Validate each page
//! before making any report or cursor change visible.
use crate::{
    Site,
    depot::{Page, Snapshot},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reader {
    site: Option<Site>,
    period: u64,
    cursor: u64,
    through: u64,
    expired_through: u64,
    expired_unread: Vec<(u64, u64)>,
    positions: BTreeMap<u64, String>,
    history: BTreeMap<String, String>,
    pub replacement: bool,
    pub conflict: bool,
}

impl Reader {
    pub fn cursor(&self) -> u64 {
        self.cursor
    }
    pub fn history(&self) -> &BTreeMap<String, String> {
        &self.history
    }

    /// Inclusive range still to check in the active snapshot.
    pub fn pending(&self) -> Option<(u64, u64)> {
        (self.cursor < self.through).then(|| (self.cursor + 1, self.through))
    }

    /// Positions missed before expiry in the current site, generation and
    /// period. Already saved text stays available after depot expiry.
    pub fn expired_unread(&self) -> &[(u64, u64)] {
        &self.expired_unread
    }

    pub fn read(
        &mut self,
        pinned: &Site,
        period: u64,
        snapshot: &Snapshot,
        open: impl Fn(&[u8]) -> Option<(String, String)>,
    ) -> bool {
        self.apply(pinned, period, snapshot, None, open)
    }

    /// Call inside a Store update after verifying the page and its fetched
    /// objects. A failed fetch can be retried at the same cursor.
    pub fn read_page(
        &mut self,
        pinned: &Site,
        period: u64,
        page: &Page,
        open: impl Fn(&[u8]) -> Option<(String, String)>,
    ) -> bool {
        self.apply(pinned, period, &page.inventory, Some(page.after), open)
    }

    fn apply(
        &mut self,
        pinned: &Site,
        period: u64,
        snapshot: &Snapshot,
        after: Option<u64>,
        open: impl Fn(&[u8]) -> Option<(String, String)>,
    ) -> bool {
        if *pinned != snapshot.site
            || period != snapshot.period
            || snapshot.expired_through > snapshot.through
        {
            return false;
        }
        let same = self.site.as_ref() == Some(pinned) && self.period == period;
        let prior = if same { self.cursor } else { 0 };
        if same
            && (snapshot.through < self.through || snapshot.expired_through < self.expired_through)
        {
            return false;
        }
        if let Some(start) = after
            && (start != prior
                || (same && self.pending().is_some() && snapshot.through != self.through))
        {
            return false;
        }
        let mut checked = after.unwrap_or(0).max(snapshot.expired_through);
        let mut staged = BTreeMap::new();
        for record in &snapshot.records {
            if checked.checked_add(1) != Some(record.position) || record.position > snapshot.through
            {
                return false;
            }
            let Some((id, text)) = open(&record.bytes) else {
                return false;
            };
            if id != record.report
                || self.history.get(&id).is_some_and(|s| s != &text)
                || (same
                    && self
                        .positions
                        .get(&record.position)
                        .is_some_and(|old| old != &id))
                || (same
                    && record.position > prior
                    && self.positions.values().any(|old| old == &id))
                || staged.insert(id, (record.position, text)).is_some()
            {
                self.conflict = true;
                return false;
            }
            checked = record.position;
        }
        if checked < snapshot.through && (after.is_none() || checked == prior) {
            return false;
        }
        if !same {
            self.replacement |= self.site.as_ref().is_some_and(|old| old != pinned);
            self.site = Some(pinned.clone());
            self.period = period;
            self.expired_unread.clear();
            self.positions.clear();
        }
        if snapshot.expired_through > prior {
            self.expired_unread
                .push((prior + 1, snapshot.expired_through));
        }
        for (id, (position, text)) in staged {
            self.positions.insert(position, id.clone());
            self.history.insert(id, text);
        }
        self.expired_through = snapshot.expired_through;
        self.through = snapshot.through;
        self.cursor = checked;
        true
    }
}

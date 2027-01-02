//! Only verified site inventories enter this reference. Validate each page
//! before making any report or cursor change visible.
use crate::{
    Site,
    depot::{Page, Snapshot},
    membership::{Scope, signed::Checkpoint},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

enum Input {
    Whole,
    Next(u64),
    Later(u64),
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reader {
    site: Option<Site>,
    period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<[u8; 32]>,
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
    /// A separate local history for one authenticated membership branch.
    pub fn for_checkpoint(pin: Checkpoint) -> Self {
        Self {
            period: pin.version,
            policy: Some(pin.digest),
            ..Self::default()
        }
    }

    pub fn cursor(&self) -> u64 {
        self.cursor
    }
    pub fn history(&self) -> &BTreeMap<String, String> {
        &self.history
    }

    /// Verified reports in the active site's order, including later
    /// items. Render with missing() and expired_unread() for this scope.
    pub fn records(&self) -> impl Iterator<Item = (u64, &str, &str)> {
        self.positions
            .iter()
            .map(|(&position, id)| (position, id.as_str(), self.history[id].as_str()))
    }

    /// Establish or refresh a completed boundary from the reader's own verified site
    /// answer. No overheard object can do this. A new scope needs a new
    /// discovery operation or a complete checked page from the new site.
    pub fn begin(&mut self, pinned: &Site, scope: impl Into<Scope>, through: u64) -> bool {
        let Scope { period, policy } = scope.into();
        if self.policy != policy || (self.policy.is_some() && self.period != period) {
            return false;
        }
        if let Some(current) = &self.site
            && (current != pinned
                || self.period != period
                || self.pending().is_some()
                || through < self.through)
        {
            return false;
        }
        self.site = Some(pinned.clone());
        self.period = period;
        self.through = through;
        true
    }

    /// Envelope of unresolved progress. Call missing() for exact gaps.
    pub fn pending(&self) -> Option<(u64, u64)> {
        (self.cursor < self.through).then(|| (self.cursor + 1, self.through))
    }

    /// Inclusive positions still missing, without expanding a large
    /// advertised inventory into one entry per position.
    pub fn missing(&self) -> Vec<(u64, u64)> {
        self.gaps_until(self.through)
    }

    fn gaps_until(&self, end: u64) -> Vec<(u64, u64)> {
        let mut gaps = vec![];
        let mut previous = self.cursor;
        if previous >= end {
            return gaps;
        }
        for (&known, _) in self.positions.range((previous + 1)..=end) {
            if known > previous + 1 {
                gaps.push((previous + 1, known - 1));
            }
            previous = known;
        }
        if previous < end {
            gaps.push((previous + 1, end));
        }
        gaps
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
        self.apply(pinned, period, snapshot, Input::Whole, open)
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
        self.apply(
            pinned,
            period,
            &page.inventory,
            Input::Next(page.after),
            open,
        )
    }

    /// Accept a later, independently verified page inside the current
    /// inventory. It cannot select a new boundary or declare expiry. The
    /// caller must have authenticated its position and object digest.
    pub fn read_later(
        &mut self,
        pinned: &Site,
        period: u64,
        page: &Page,
        open: impl Fn(&[u8]) -> Option<(String, String)>,
    ) -> bool {
        let s = &page.inventory;
        if self.site.as_ref() != Some(pinned)
            || self.period != period
            || page.after <= self.cursor
            || page.after >= self.through
            || self.through != s.through
            || self.expired_through != s.expired_through
            || s.records.is_empty()
        {
            return false;
        }
        self.apply(pinned, period, s, Input::Later(page.after), open)
    }

    fn apply(
        &mut self,
        pinned: &Site,
        period: u64,
        snapshot: &Snapshot,
        input: Input,
        open: impl Fn(&[u8]) -> Option<(String, String)>,
    ) -> bool {
        if self.policy != snapshot.policy
            || (self.policy.is_some() && self.period != period)
            || *pinned != snapshot.site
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
        if let Input::Next(start) = input
            && (start != prior
                || (same && self.pending().is_some() && snapshot.through != self.through))
        {
            return false;
        }
        let mut checked = match input {
            Input::Whole => 0,
            Input::Next(start) | Input::Later(start) => start,
        }
        .max(snapshot.expired_through);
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
                    && self
                        .positions
                        .iter()
                        .any(|(&pos, old)| pos != record.position && old == &id))
                || staged.insert(id, (record.position, text)).is_some()
            {
                self.conflict = true;
                return false;
            }
            checked = record.position;
        }
        if checked < snapshot.through && (matches!(input, Input::Whole) || checked == prior) {
            return false;
        }
        if !same {
            self.replacement |= self.site.as_ref().is_some_and(|old| old != pinned);
            self.site = Some(pinned.clone());
            self.period = period;
            self.cursor = 0;
            self.expired_unread.clear();
            self.positions.clear();
        }
        self.expired_unread
            .extend(self.gaps_until(snapshot.expired_through));
        for (id, (position, text)) in staged {
            self.positions.insert(position, id.clone());
            self.history.insert(id, text);
        }
        self.expired_through = snapshot.expired_through;
        self.through = snapshot.through;
        if !matches!(input, Input::Later(_)) {
            self.cursor = checked;
            while self.cursor < self.through && self.positions.contains_key(&(self.cursor + 1)) {
                self.cursor += 1;
            }
        }
        true
    }
}

impl Reader {
    /// For the local member's display only. Includes private report text.
    /// Distinguishes gaps and explicit expiry without iterating over every
    /// missing position in a potentially sparse inventory.
    pub fn timeline_text(&self) -> String {
        use std::fmt::Write;
        let Some(site) = &self.site else {
            return "No verified inventory yet.".into();
        };
        let mut text = format!(
            "{:?} generation {} · period {}\nChecked through position {} of {}.",
            site.name, site.generation, self.period, self.cursor, self.through
        );
        if self.replacement {
            text.push_str("\nSite changed. Earlier saved history is separate.");
        }
        if self.conflict {
            text.push_str("\nConflicting reports observed. Review the stored history.");
        }
        let mut entries = BTreeMap::new();
        for (position, id, body) in self.records() {
            entries.insert(position, format!("#{position}  {body:?}  ({id:?})"));
        }
        for (ranges, description) in [
            (&self.missing()[..], "Missing"),
            (self.expired_unread(), "Expired before retrieval"),
        ] {
            for &(start, end) in ranges {
                let range = if start == end {
                    format!("#{start}")
                } else {
                    format!("#{start}–{end}")
                };
                entries.insert(start, format!("{range}  [{description}]"));
            }
        }
        if self.through == 0 {
            text.push_str("\nThis inventory is empty.");
        }
        for entry in entries.values() {
            write!(text, "\n{entry}").unwrap();
        }
        text
    }
}

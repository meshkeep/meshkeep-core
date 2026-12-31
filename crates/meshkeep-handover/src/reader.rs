//! The observer supplies an independent member opening operation. Existing
//! history is never erased by a later empty, stale or conflicting inventory.
use crate::{Site, depot::Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reader {
    site: Option<Site>,
    period: u64,
    cursor: u64,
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

    /// The caller pins the current site and supplies a complete verified snapshot.
    pub fn read(
        &mut self,
        pinned: &Site,
        period: u64,
        snapshot: &Snapshot,
        open: impl Fn(&[u8]) -> Option<(String, String)>,
    ) -> bool {
        if *pinned != snapshot.site || snapshot.period != period {
            return false;
        }
        if self.site.as_ref() != Some(pinned) || self.period != period {
            self.replacement |= self.site.as_ref().is_some_and(|old| old != pinned);
            self.cursor = 0;
            self.site = Some(pinned.clone());
            self.period = period;
        }
        if snapshot.through < self.cursor {
            return false;
        }
        let mut previous = 0;
        for record in &snapshot.records {
            if record.position <= previous || record.position > snapshot.through {
                return false;
            }
            previous = record.position;
            let Some((id, text)) = open(&record.bytes) else {
                return false;
            };
            if id != record.report || self.history.get(&id).is_some_and(|s| s != &text) {
                self.conflict = true;
                return false;
            }
            self.history.insert(id, text);
        }
        self.cursor = snapshot.through;
        true
    }
}

//! The depot has no plaintext or member keys. It sees only the routing
//! bindings and the complete opaque bytes admitted by the test profile.
use crate::{
    ATTEMPTS, Offer, Refusal, Site, TERM, WINDOW,
    membership::{Membership, Scope},
    receipt::Receipt,
    reference,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
struct Reservation {
    position: u64,
    period: u64,
    bytes: Vec<u8>,
    deadline: u64,
    end: u64,
    replies: BTreeMap<String, (u64, u64)>,
}

#[derive(Serialize, Deserialize)]
pub struct Depot {
    site: Site,
    membership: Membership,
    slots: usize,
    protected: BTreeMap<String, Reservation>,
    cache: Vec<Vec<u8>>,
    positions: BTreeMap<u64, u64>,
    expired: BTreeMap<u64, u64>,
    high_water: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub site: Site,
    pub period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<[u8; 32]>,
    pub through: u64,
    #[serde(default, skip_serializing_if = "zero")]
    pub expired_through: u64,
    pub records: Vec<Record>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub position: u64,
    pub report: String,
    pub bytes: Vec<u8>,
}

fn zero(n: &u64) -> bool {
    *n == 0
}

/// Verified host metadata plus successfully fetched objects. The snapshot
/// boundary remains fixed for a sequence of pages, even as new work arrives.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Page {
    pub after: u64,
    pub inventory: Snapshot,
}

impl Depot {
    pub fn new(site: Site, membership: Membership, slots: usize) -> Self {
        Self {
            site,
            membership,
            slots,
            protected: BTreeMap::new(),
            cache: Vec::new(),
            positions: BTreeMap::new(),
            expired: BTreeMap::new(),
            high_water: 0,
        }
    }
    pub fn count(&self) -> usize {
        self.protected.len()
    }
    pub fn cache_count(&self) -> usize {
        self.cache.len()
    }
    pub fn generation(&self) -> &Site {
        &self.site
    }
    pub fn membership(&self) -> &Membership {
        &self.membership
    }
    pub fn membership_mut(&mut self) -> &mut Membership {
        &mut self.membership
    }

    /// Unknown elapsed time must never release a reservation.
    pub fn compact(&mut self, now: Option<u64>) -> Result<(), Refusal> {
        let now = now
            .filter(|t| *t >= self.high_water)
            .ok_or(Refusal::Unavailable)?;
        self.high_water = now;
        // One fixed term and nondecreasing admission time make expiry a
        // prefix within each period. Never infer expiry from a missing fetch.
        self.protected.retain(|_, slot| {
            if slot.end > now {
                return true;
            }
            let prefix = self.expired.entry(slot.period).or_default();
            *prefix = (*prefix).max(slot.position);
            false
        });
        Ok(())
    }

    /// Best-effort traffic cannot displace a reserved object.
    pub fn cache(&mut self, bytes: Vec<u8>) {
        if self.protected.len() == self.slots {
            return;
        }
        if self.cache.len() + self.protected.len() >= self.slots {
            self.cache.remove(0);
        }
        self.cache.push(bytes);
    }

    /// Verified caller and a shared simulation timeline are test inputs.
    /// On an I/O error there is no outbound receipt, even if the site committed.
    pub fn admit(
        &mut self,
        author: &str,
        offer: &Offer,
        now: Option<u64>,
    ) -> Result<Receipt, Refusal> {
        let b = &offer.binding;
        if self.site.name != b.site
            || self.site.generation != b.generation
            || b.policy != self.membership.policy_digest()
            || !self.membership.allows(author, b.period)
            || b.service != "protected"
            || offer.bytes.is_empty()
            || reference(&offer.bytes) != b.object
            || offer.deadline.saturating_sub(offer.started) > WINDOW
        {
            return Err(Refusal::Invalid);
        }
        let now = now.ok_or(Refusal::Unavailable)?;
        if now < offer.started || now >= offer.deadline {
            return Err(Refusal::Expired);
        }
        self.compact(Some(now))?;
        if let Some(r) = self.protected.get(&b.report) {
            if r.bytes != offer.bytes || r.period != b.period || r.deadline != offer.deadline {
                return Err(Refusal::Conflict);
            }
        } else {
            if self.protected.len() >= self.slots {
                return Err(Refusal::Full);
            }
            let end = now.checked_add(TERM).ok_or(Refusal::Unavailable)?;
            let counter = self.positions.entry(b.period).or_default();
            let position = counter.checked_add(1).ok_or(Refusal::Unavailable)?;
            if self.cache.len() + self.protected.len() >= self.slots {
                self.cache.remove(0);
            }
            *counter = position;
            self.protected.insert(
                b.report.clone(),
                Reservation {
                    position,
                    period: b.period,
                    bytes: offer.bytes.clone(),
                    deadline: offer.deadline,
                    end,
                    replies: BTreeMap::new(),
                },
            );
        }
        let record = self.protected.get_mut(&b.report).expect("admitted record");
        let remaining = if let Some(&(started, term)) = record.replies.get(&b.request) {
            if started != offer.started {
                return Err(Refusal::Conflict);
            }
            term
        } else {
            if record.replies.len() >= ATTEMPTS {
                return Err(Refusal::Invalid);
            }
            let term = record.end - now;
            record
                .replies
                .insert(b.request.clone(), (offer.started, term));
            term
        };
        Ok(Receipt {
            binding: b.clone(),
            remaining,
        })
    }

    /// Complete inventory for one authorised period in this small model.
    pub fn snapshot(&self, member: &str, scope: impl Into<Scope>) -> Result<Snapshot, Refusal> {
        Ok(self.page(member, scope, 0, None, usize::MAX)?.inventory)
    }

    /// Supply the boundary returned by the first page on subsequent calls.
    /// Authorization is checked again for every page.
    pub fn page(
        &self,
        member: &str,
        scope: impl Into<Scope>,
        after: u64,
        boundary: Option<u64>,
        limit: usize,
    ) -> Result<Page, Refusal> {
        let Scope { period, policy } = scope.into();
        if policy != self.membership.policy_digest()
            || !self.membership.allows(member, period)
            || limit == 0
        {
            return Err(Refusal::Invalid);
        }
        let last = self.positions.get(&period).copied().unwrap_or_default();
        let through = boundary.unwrap_or(last);
        if after > through || through > last {
            return Err(Refusal::Invalid);
        }
        let expired_through = self
            .expired
            .get(&period)
            .copied()
            .unwrap_or_default()
            .min(through);
        let mut entries: Vec<_> = self
            .protected
            .iter()
            .filter(|(_, r)| r.period == period && r.position > after && r.position <= through)
            .collect();
        entries.sort_by_key(|(_, r)| r.position);
        let records = entries
            .into_iter()
            .take(limit)
            .map(|(id, r)| Record {
                position: r.position,
                report: id.clone(),
                bytes: r.bytes.clone(),
            })
            .collect();
        Ok(Page {
            after,
            inventory: Snapshot {
                site: self.site.clone(),
                period,
                policy,
                through,
                expired_through,
                records,
            },
        })
    }
}

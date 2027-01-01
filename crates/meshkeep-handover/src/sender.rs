use crate::{
    ATTEMPTS, MAX_TEXT, Offer, Refusal, Site, WINDOW,
    membership::Membership,
    receipt::{Assessment, Binding, Decision, Observation, Receipt, Request},
    reference,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum View {
    Saved,
    Unconfirmed,
    Held,
    Refused(Refusal),
    Protected(u64),
    Historical,
    Review,
    Cancelled,
}

#[derive(Serialize, Deserialize)]
struct Attempt {
    request: Request,
    evidence: Option<Evidence>,
}

#[derive(Serialize, Deserialize)]
struct Evidence {
    receipt: Receipt,
    first_seen: Option<u64>,
    assessment: Assessment,
}

#[derive(Serialize, Deserialize)]
pub struct Task {
    original: String,
    sealed: Vec<u8>,
    report: String,
    site: Site,
    period: u64,
    created: u64,
    deadline: u64,
    attempts: Vec<Attempt>,
    refusal: Option<Refusal>,
    cancelled: bool,
    settled: Option<u64>,
    observed_through: u64,
}

#[derive(Serialize, Deserialize)]
pub struct Sender {
    author: String,
    stream: u64,
    pub membership: Membership,
    tasks: BTreeMap<String, Task>,
}

impl Sender {
    /// Provision a fresh, unique stream on author store replacement.
    pub fn new(author: String, stream: u64, membership: Membership) -> Self {
        Self {
            author,
            stream,
            membership,
            tasks: BTreeMap::new(),
        }
    }

    /// The caller supplies a stable local command key and the output of a
    /// trusted sealing operation. A repeated command recovers its first ID.
    pub fn submit(
        &mut self,
        key: &str,
        original: &str,
        sealed: &[u8],
        site: Site,
        now: u64,
    ) -> Result<String, Refusal> {
        if let Some(task) = self.tasks.get(key) {
            return if task.original == original && task.site == site && task.sealed == sealed {
                Ok(task.report.clone())
            } else {
                Err(Refusal::Conflict)
            };
        }
        let period = self.membership.version();
        if original.is_empty()
            || original.len() > MAX_TEXT
            || sealed.is_empty()
            || !self.membership.allows(&self.author, period)
        {
            return Err(Refusal::Invalid);
        }
        let deadline = now.checked_add(WINDOW).ok_or(Refusal::Invalid)?;
        // Single author stream. Never recycle entries, including settled ones.
        let report = format!("{}-{}", self.stream, self.tasks.len() + 1);
        self.tasks.insert(
            key.to_owned(),
            Task {
                original: original.to_owned(),
                sealed: sealed.to_vec(),
                report: report.clone(),
                period,
                site,
                created: now,
                deadline,
                attempts: Vec::new(),
                refusal: None,
                cancelled: false,
                settled: None,
                observed_through: now,
            },
        );
        Ok(report)
    }

    pub fn task(&self, key: &str) -> Option<&Task> {
        self.tasks.get(key)
    }

    pub fn cancel(&mut self, key: &str) {
        if let Some(task) = self.tasks.get_mut(key) {
            task.cancelled = true;
        }
    }

    pub fn view(&self, key: &str, site: &Site, now: Option<u64>) -> Option<View> {
        let task = self.task(key)?;
        if task.cancelled {
            return Some(View::Cancelled);
        }
        if task.site != *site || !self.membership.allows(&self.author, task.period) {
            return Some(View::Review);
        }
        let now = match now {
            Some(n) if n >= task.observed_through => n,
            _ => return Some(View::Review),
        };
        Some(if let Some(end) = task.settled {
            if end > now {
                View::Protected(end)
            } else {
                View::Historical
            }
        } else if let Some(reason) = task.refusal {
            View::Refused(reason)
        } else if now >= task.deadline || task.attempts.len() >= ATTEMPTS {
            View::Held
        } else if task.attempts.is_empty() {
            View::Saved
        } else {
            View::Unconfirmed
        })
    }

    /// Only dispatch the result returned by a successful Store::update.
    pub fn reserve(&mut self, key: &str, site: &Site, now: Option<u64>) -> Option<Offer> {
        if !matches!(self.view(key, site, now)?, View::Saved | View::Unconfirmed) {
            return None;
        }
        let started = now?;
        let task = self.tasks.get_mut(key)?;
        let binding = Binding {
            site: site.name.clone(),
            generation: site.generation,
            service: "protected".into(),
            period: task.period,
            report: task.report.clone(),
            object: reference(&task.sealed),
            request: format!("{}-{}", task.report, task.attempts.len() + 1),
        };
        task.observed_through = started;
        task.attempts.push(Attempt {
            request: Request {
                binding: binding.clone(),
                started,
                required_until: task.deadline,
                uncertainty: 120,
            },
            evidence: None,
        });
        Some(Offer {
            binding,
            bytes: task.sealed.clone(),
            started,
            deadline: task.deadline,
        })
    }

    /// Accept only a matched response from the verified current site.
    pub fn observe(
        &mut self,
        key: &str,
        site: &Site,
        now: Option<u64>,
        verified: bool,
        receipt: Receipt,
    ) -> Assessment {
        let unmatched = Assessment(Decision::Unmatched, None);
        let Some(task) = self.tasks.get_mut(key) else {
            return unmatched;
        };
        if task.site != *site
            || !self.membership.allows(&self.author, task.period)
            || receipt.remaining > crate::TERM
            || !verified
        {
            return unmatched;
        }
        let Some(attempt) = task
            .attempts
            .iter_mut()
            .find(|a| a.request.binding == receipt.binding)
        else {
            return unmatched;
        };
        if attempt
            .evidence
            .as_ref()
            .is_some_and(|r| r.receipt != receipt)
        {
            return unmatched;
        }
        let now = now.filter(|t| *t >= task.observed_through);
        let assessment = attempt.request.assess(
            &receipt,
            Observation {
                now,
                verified,
                persisted: true,
                cancelled: task.cancelled,
            },
        );
        attempt.evidence.get_or_insert(Evidence {
            receipt,
            first_seen: now,
            assessment,
        });
        if let Some(t) = now {
            task.observed_through = t;
        }
        if let Assessment(Decision::Satisfied, Some(end)) = assessment {
            task.settled = Some(task.settled.unwrap_or(end).max(end));
        }
        assessment
    }

    pub fn refuse(&mut self, key: &str, verified: &Binding, reason: Refusal) {
        if let Some(task) = self.tasks.get_mut(key)
            && task
                .attempts
                .last()
                .is_some_and(|a| a.request.binding == *verified)
        {
            task.refusal = Some(reason);
        }
    }
}

impl Task {
    pub fn original(&self) -> &str {
        &self.original
    }
    pub fn spent(&self) -> usize {
        self.attempts.len()
    }
    pub fn evidence_count(&self) -> usize {
        self.attempts
            .iter()
            .filter(|a| a.evidence.is_some())
            .count()
    }
}

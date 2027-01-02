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

/// Experimental upper bound for automatic work, separate from the
/// protection objective and the lifetime of signed evidence.
pub const SEARCH: u64 = 33 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Via {
    ScopedFlood,
    Directed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    AttemptsSpent,
    SearchEnded,
    ClockUncertain,
}

#[derive(Serialize, Deserialize)]
struct Attempt {
    via: Via,
    retry_at: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_sequence: Option<u64>,
    original: String,
    sealed: Vec<u8>,
    report: String,
    site: Site,
    period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<[u8; 32]>,
    created: u64,
    deadline: u64,
    attempts: Vec<Attempt>,
    refusal: Option<Refusal>,
    cancelled: bool,
    settled: Option<u64>,
    observed_through: u64,
    clock_uncertain: bool,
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
        if sealed.is_empty() {
            return Err(Refusal::Invalid);
        }
        self.insert(key, original, sealed, site, now)
    }

    // Only the witnessed outbox may create a draft without sealed bytes.
    fn insert(
        &mut self,
        key: &str,
        original: &str,
        sealed: &[u8],
        site: Site,
        now: u64,
    ) -> Result<String, Refusal> {
        let period = self.membership.version();
        if original.is_empty()
            || original.len() > MAX_TEXT
            || !self.membership.allows(&self.author, period)
        {
            return Err(Refusal::Invalid);
        }
        let deadline = now.checked_add(WINDOW).ok_or(Refusal::Invalid)?;
        // Single author stream. Never recycle entries, including settled ones.
        let sequence = (self.tasks.len() as u64)
            .checked_add(1)
            .ok_or(Refusal::Full)?;
        let report = format!("{}-{sequence}", self.stream);
        self.tasks.insert(
            key.to_owned(),
            Task {
                pending_sequence: sealed.is_empty().then_some(sequence),
                original: original.to_owned(),
                sealed: sealed.to_vec(),
                report: report.clone(),
                period,
                policy: self.membership.policy_digest(),
                site,
                created: now,
                deadline,
                attempts: Vec::new(),
                refusal: None,
                cancelled: false,
                settled: None,
                observed_through: now,
                clock_uncertain: false,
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
        if task.site != *site
            || task.policy != self.membership.policy_digest()
            || !self.membership.allows(&self.author, task.period)
        {
            return Some(View::Review);
        }
        let now = match now {
            Some(n) if !task.clock_uncertain && n >= task.observed_through => n,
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
        } else if task.stop(now).is_some() {
            View::Held
        } else if task.attempts.is_empty() {
            View::Saved
        } else {
            View::Unconfirmed
        })
    }

    /// Record local time even while no route is available. A missing or
    /// regressed clock requires review across subsequent restarts. A read-only
    /// view does not change durable state.
    pub fn tick(&mut self, key: &str, now: Option<u64>) {
        if let Some(task) = self.tasks.get_mut(key) {
            task.record_time(now);
        }
    }

    /// Directed, unpaced control used by the abstract failure cases.
    pub fn reserve(&mut self, key: &str, site: &Site, now: Option<u64>) -> Option<Offer> {
        self.reserve_via(key, site, now, Via::Directed, 0)
    }

    /// Save the chosen route kind and minimum delay to the next attempt
    /// together with the spend. Dispatch only after a successful Store::update.
    /// A committed attempt consumes one maximum-frame allowance even if
    /// the host crashes before it knows whether the radio sent anything.
    pub fn reserve_via(
        &mut self,
        key: &str,
        site: &Site,
        now: Option<u64>,
        via: Via,
        wait: u64,
    ) -> Option<Offer> {
        self.reserve_using(key, site, now, via, wait, |task| {
            format!("{}-{}", task.report, task.attempts.len() + 1)
        })
    }

    fn reserve_using(
        &mut self,
        key: &str,
        site: &Site,
        now: Option<u64>,
        via: Via,
        wait: u64,
        request: impl FnOnce(&Task) -> String,
    ) -> Option<Offer> {
        self.tick(key, now);
        if !matches!(self.view(key, site, now)?, View::Saved | View::Unconfirmed) {
            return None;
        }
        let started = now?;
        let task = self.tasks.get_mut(key)?;
        if task.sealed.is_empty()
            || task.pending_sequence.is_some()
            || (via == Via::ScopedFlood && !task.attempts.is_empty())
            || task.retry_at().is_some_and(|next| started < next)
        {
            return None;
        }
        let retry_at = started.checked_add(wait)?.min(task.created + SEARCH);
        let binding = Binding {
            site: site.name.clone(),
            generation: site.generation,
            service: "protected".into(),
            period: task.period,
            policy: task.policy,
            report: task.report.clone(),
            object: reference(&task.sealed),
            request: request(task),
        };
        task.attempts.push(Attempt {
            via,
            retry_at,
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
            || task.policy != self.membership.policy_digest()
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
        let now = now.filter(|t| !task.clock_uncertain && *t >= task.observed_through);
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
        task.record_time(now);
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
    fn record_time(&mut self, now: Option<u64>) {
        match now {
            Some(t) if t >= self.observed_through => self.observed_through = t,
            _ => self.clock_uncertain = true,
        }
    }

    /// Reason the automatic search must stop. The sender view gives
    /// cancellation, verified proof, policy and refusal precedence.
    pub fn stop(&self, now: u64) -> Option<Stop> {
        if self.clock_uncertain || now < self.observed_through {
            Some(Stop::ClockUncertain)
        } else if self.spent() >= ATTEMPTS {
            Some(Stop::AttemptsSpent)
        } else if now >= self.created + SEARCH {
            Some(Stop::SearchEnded)
        } else {
            None
        }
    }

    /// Earliest time allowed by the last reservation. Eligibility still
    /// requires an authorised route, remaining budget and a live search.
    pub fn retry_at(&self) -> Option<u64> {
        self.attempts.last().map(|a| a.retry_at)
    }

    pub fn initial_route(&self) -> Option<Via> {
        self.attempts.first().map(|a| a.via)
    }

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

mod display;

pub mod outbox;

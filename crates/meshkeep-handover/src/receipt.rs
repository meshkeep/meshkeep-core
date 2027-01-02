//! Evaluate one piece of evidence. This has no access to the depot.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub service: String,
    pub site: String,
    pub generation: u64,
    pub period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<[u8; 32]>,
    pub report: String,
    pub object: String,
    pub request: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    #[serde(flatten)]
    pub binding: Binding,
    pub started: u64,
    pub required_until: u64,
    pub uncertainty: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    #[serde(flatten)]
    pub binding: Binding,
    pub remaining: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Cancelled,
    Unmatched,
    Pending,
    Unknown,
    Expired,
    Late,
    Insufficient,
    Satisfied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment(pub Decision, pub Option<u64>);

#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub now: Option<u64>,
    pub verified: bool,
    pub persisted: bool,
    pub cancelled: bool,
}

impl Request {
    pub fn assess(&self, receipt: &Receipt, seen: Observation) -> Assessment {
        use Decision::*;
        if seen.cancelled {
            return Assessment(Cancelled, None);
        }
        if !seen.verified || self.binding.service != "protected" || receipt.binding != self.binding
        {
            return Assessment(Unmatched, None);
        }
        if !seen.persisted {
            return Assessment(Pending, None);
        }
        let Some(now) = seen.now.filter(|t| *t >= self.started) else {
            return Assessment(Unknown, None);
        };
        // Age starts at the request, even if this is the first reply we hear.
        let Some(end) = self
            .started
            .checked_add(receipt.remaining)
            .and_then(|t| t.checked_sub(self.uncertainty))
        else {
            return Assessment(Unknown, None);
        };
        let decision = match () {
            _ if now >= end => Expired,
            _ if now >= self.required_until => Late,
            _ if end < self.required_until => Insufficient,
            _ => Satisfied,
        };
        Assessment(decision, Some(end))
    }
}

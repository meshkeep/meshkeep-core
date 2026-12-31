//! Previously verified provisioning statements for one conversation.
//! Conflicting siblings freeze new activity, including automatic dispatch.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Period {
    pub version: u64,
    pub admin: String,
    pub successor: String,
    pub members: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    history: Vec<Period>,
    conflict: Option<Period>,
}

impl Membership {
    pub fn new(initial: Period) -> Self {
        Self {
            history: vec![initial],
            conflict: None,
        }
    }

    fn current(&self) -> &Period {
        self.history
            .last()
            .expect("membership has an initial period")
    }

    pub fn version(&self) -> u64 {
        self.current().version
    }

    pub fn frozen(&self) -> bool {
        self.conflict.is_some()
    }

    pub fn allows(&self, member: &str, version: u64) -> bool {
        !self.frozen() && self.version() == version && self.current().members.contains(member)
    }

    /// Identity of the verified issuer is supplied by the harness. This
    /// profile allows a nominated successor to take over by becoming admin.
    pub fn apply(&mut self, issuer: &str, next: Period) -> bool {
        let Some(parent) = self
            .history
            .iter()
            .find(|p| p.version.checked_add(1) == Some(next.version))
        else {
            return false;
        };
        if self.frozen()
            || next.admin == next.successor
            || !(issuer == parent.admin || (issuer == parent.successor && next.admin == issuer))
            || (next.admin != parent.admin && next.admin != parent.successor)
        {
            return false;
        }
        if let Some(existing) = self.history.iter().find(|p| p.version == next.version) {
            if existing == &next {
                return true;
            }
            self.conflict = Some(next);
            return false;
        }
        self.history.push(next);
        true
    }
}

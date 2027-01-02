//! Offline authority experiment. Pin the initial conversation and policy
//! independently. No signing secrets or period content keys on the depot.
use super::{Membership, Period};
use crate::reference;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const ROOT: &[u8] = b"meshkeep/host/root/1\0";
const CHANGE: &[u8] = b"meshkeep/host/change/1\0";
const TRAILER: usize = 32 + 64;
const MAX_MEMBERS: usize = 64;

pub type Id = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub version: u64,
    pub admin: Id,
    pub successor: Id,
    /// Opaque IDs. The host access check uses reference(id) as its label.
    pub members: BTreeSet<Id>,
}

fn authority(id: &Id) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(id)
        .ok()
        .filter(|key| !key.is_weak())
}

impl Policy {
    fn period(&self) -> Option<Period> {
        authority(&self.admin)?;
        authority(&self.successor)?;
        if self.admin == self.successor || self.members.len() > MAX_MEMBERS {
            return None;
        }
        Some(Period {
            version: self.version,
            admin: reference(&self.admin),
            successor: reference(&self.successor),
            members: self.members.iter().map(|id| reference(id)).collect(),
        })
    }

    fn encode(&self, domain: &[u8], parent: Id) -> Vec<u8> {
        let mut bytes = domain.to_vec();
        bytes.extend(parent);
        bytes.extend(self.version.to_be_bytes());
        bytes.extend(self.admin);
        bytes.extend(self.successor);
        for member in &self.members {
            bytes.extend(member);
        }
        bytes
    }

    /// Bytes for an offline issuer to sign. Append the issuer's public
    /// key and the 64-byte signature to produce the file for import.
    pub fn proposal(&self, parent: Id) -> Vec<u8> {
        self.encode(CHANGE, parent)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Log {
    conversation: Id,
    initial: Policy,
    accepted: Vec<Vec<u8>>,
    fork: Option<Vec<u8>>,
}

impl Log {
    fn at(&self, version: u64) -> Option<Id> {
        let depth = usize::try_from(version.checked_sub(self.initial.version)?).ok()?;
        if depth == 0 {
            let root = self.initial.encode(ROOT, self.conversation);
            return Some(Sha256::digest(root).into());
        }
        // Two authorised issuers signing the same decision give the same tip.
        let file = self.accepted.get(depth - 1)?;
        Some(Sha256::digest(file.split_last_chunk::<TRAILER>()?.0).into())
    }

    fn verify(&self, file: &[u8]) -> Option<(String, Period)> {
        let (proposal, trailer) = file.split_last_chunk::<TRAILER>()?;
        let (parent, rest) = proposal.strip_prefix(CHANGE)?.split_first_chunk::<32>()?;
        let (version, rest) = rest.split_first_chunk::<8>()?;
        let (admin, rest) = rest.split_first_chunk::<32>()?;
        let (successor, members) = rest.split_first_chunk::<32>()?;
        let version = u64::from_be_bytes(*version);
        let (members, extra) = members.as_chunks::<32>();
        if members.len() > MAX_MEMBERS
            || !extra.is_empty()
            || self.at(version.checked_sub(1)?)? != *parent
        {
            return None;
        }
        let (key, signature) = trailer.split_first_chunk::<32>()?;
        let issuer = authority(key)?;
        issuer
            .verify_strict(proposal, &Signature::from_slice(signature).ok()?)
            .ok()?;
        let policy = Policy {
            version,
            admin: *admin,
            successor: *successor,
            members: members.iter().copied().collect(),
        };
        // Exact re-encoding also rejects duplicates and unsorted member IDs.
        if proposal != policy.proposal(*parent) {
            return None;
        }
        Some((reference(issuer.as_bytes()), policy.period()?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Import {
    Advanced,
    Duplicate,
    Rejected,
    Frozen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u64,
    pub digest: Id,
}

impl Membership {
    /// A local trust decision, never inferred from the incoming file.
    pub fn enrol(conversation: Id, initial: Policy) -> Option<Self> {
        let mut membership = Self::new(initial.period()?);
        membership.proofs = Some(Log {
            conversation,
            initial,
            accepted: Vec::new(),
            fork: None,
        });
        Some(membership)
    }

    pub fn checkpoint(&self) -> Option<Checkpoint> {
        if self.frozen() {
            return None;
        }
        let version = self.version();
        Some(Checkpoint {
            version,
            digest: self.proofs.as_ref()?.at(version)?,
        })
    }

    /// Rebuild the entire signed history and require an independently
    /// remembered minimum. A checkpoint from the same backup cannot detect
    /// rollback. A conflict always needs external review.
    pub fn extends(&self, minimum: Checkpoint) -> bool {
        let Some(log) = &self.proofs else {
            return false;
        };
        if self.frozen() || log.at(minimum.version) != Some(minimum.digest) {
            return false;
        }
        let Some(mut rebuilt) = Self::enrol(log.conversation, log.initial.clone()) else {
            return false;
        };
        for file in &log.accepted {
            if rebuilt.import(file) != Import::Advanced {
                return false;
            }
        }
        &rebuilt == self
    }

    /// Both signed children of the same parent, for offline review.
    pub fn conflict_files(&self) -> Option<(&[u8], &[u8])> {
        let log = self.proofs.as_ref()?;
        let version = self.conflict.as_ref()?.version;
        let index = version.checked_sub(log.initial.version)?.checked_sub(1)?;
        Some((
            log.accepted.get(usize::try_from(index).ok()?)?,
            log.fork.as_ref()?,
        ))
    }

    /// Commit the result, including a freeze, with the enclosing station.
    pub fn import(&mut self, file: &[u8]) -> Import {
        if self.frozen() {
            return Import::Frozen;
        }
        let Some((issuer, period)) = self.proofs.as_ref().and_then(|log| log.verify(file)) else {
            return Import::Rejected;
        };
        let before = self.version();
        let valid = self.advance(&issuer, period);
        let unchanged = self.version() == before;
        let log = self.proofs.as_mut().expect("verified signed profile");
        if self.conflict.is_some() {
            log.fork = Some(file.to_vec());
            Import::Frozen
        } else if !valid {
            Import::Rejected
        } else if unchanged {
            Import::Duplicate
        } else {
            log.accepted.push(file.to_vec());
            Import::Advanced
        }
    }
}

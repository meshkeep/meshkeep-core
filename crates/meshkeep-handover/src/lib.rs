//! Offline handover model. No radio, signing keys or runtime clock.
//!
//! Each run represents one conversation and one author. Authentication, sealing
//! and opening are injected facts. All times are simulated seconds.
pub mod depot;
pub mod membership;
pub mod reader;
pub mod receipt;
pub mod sender;
pub mod store;

use receipt::Binding;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const WINDOW: u64 = 12 * 3600;
pub const TERM: u64 = 24 * 3600;
pub const ATTEMPTS: usize = 7;
pub const MAX_TEXT: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub name: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub binding: Binding,
    pub bytes: Vec<u8>,
    pub started: u64,
    pub deadline: u64,
}

/// Full object reference in the host model.
pub fn reference(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    Full,
    Unavailable,
    Conflict,
    Invalid,
    Expired,
}

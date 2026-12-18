//! Bench test 1: region tagging on channel data (spec `docs/open-questions.md`, Bench tests,
//! item 1; spec issue #62).
//!
//! Needs a stock repeater A that holds the event region and a repeater B that holds no region at
//! all. On this bench A is the stock repeater and B is the depot build, which has repeat on and no
//! regions. The companion sends and listens (see [`super::rig`]). The harness never changes a
//! repeater's settings, so the owner sets the region on A before the run, from its CLI:
//!
//! ```text
//! region put #mk-bench-region
//! region save
//! ```
//!
//! Parts, each with its own verdict line in `notes.txt`:
//!
//! 1. An unscoped flood `GRP_DATA` is relayed by both A and B (control).
//! 2. A flood scoped to [`REGION`] is relayed by A, with its transport codes untouched, and not by
//!    B. Pass criteria of the issue.
//! 3. A flood scoped to [`OTHER`], a region neither repeater holds, is relayed by neither. A
//!    repeater drops a scoped flood whose code matches none of its regions (firmware facts,
//!    Regions); this shows A matches on the code and does not pass every scoped flood.
//!
//! Each packet is a fresh record sealed on a bench channel no depot holds, so the depot build
//! relays it as a plain repeater and a re-run is not dropped by the duplicate tables.

use meshkeep_core::identity::{region_key, transport_code};
use meshkeep_core::{PT_GRP_DATA, Path, RawPacket, Route, channel};

use super::rig::{self, Parts, Rig, WAIT_MS, relay_by};
use super::{Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "b1";

/// The event region the owner puts on repeater A.
pub const REGION: &str = "#mk-bench-region";
/// A region no bench repeater holds.
pub const OTHER: &str = "#mk-bench-other";
const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x62, 0x65, 0x6e, 0x63, 0x68, 0x2d, 0x31, 0x40, 0x7c, 0xe9, 0x13, 0xa5, 0x28,
];
/// One-byte path hashes: every repeater generation relays them.
const HS: usize = 1;

pub struct B1 {
    run: u32,
    unscoped: RawPacket,
    scoped: RawPacket,
    other: RawPacket,
}

fn packet(run: u32, seq: u32, label: &str, region: Option<&str>) -> RawPacket {
    let keys = rig::keys_for(CHANNEL_SECRET);
    let record = rig::text_record(&keys, *b"MKB1", run, seq, label, 0);
    let payload = channel::seal(&keys, &record).expect("bench record fits");
    let route = match region {
        None => Route::Flood,
        Some(name) => Route::ScopedFlood {
            codes: [
                transport_code(
                    &region_key(name).expect("region name"),
                    PT_GRP_DATA,
                    &payload,
                ),
                0,
            ],
        },
    };
    RawPacket {
        route,
        payload_type: PT_GRP_DATA,
        path: Path::empty(HS as u8),
        payload,
    }
}

impl B1 {
    /// `run` distinguishes this run's packets from earlier runs'.
    pub fn new(run: u32) -> Self {
        B1 {
            run,
            unscoped: packet(run, 0, "bench 1 unscoped", None),
            scoped: packet(run, 1, "bench 1 scoped", Some(REGION)),
            other: packet(run, 2, "bench 1 other region", Some(OTHER)),
        }
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, super::BenchError> {
        let mut rig = Rig::open(nodes, self.run, HS).await?;
        nodes.note(format!(
            "A must hold region {REGION} and B none (set by the owner, not by this run)"
        ));
        let mut parts = Parts::default();
        let both = |heard: &[super::compat::Heard], p: &RawPacket, rig: &Rig| {
            (
                relay_by(heard, p, &rig.rep_key, HS).map(rig::path_text),
                relay_by(heard, p, &rig.dep_key, HS).map(rig::path_text),
            )
        };

        let raw = self.unscoped.encode().expect("encodes");
        let heard = rig
            .send(nodes, "unscoped flood GRP_DATA", &raw, WAIT_MS)
            .await?;
        parts.check(
            nodes,
            "unscoped flood relayed by A and B",
            match both(&heard, &self.unscoped, &rig) {
                (Some(a), Some(b)) => Ok(format!("A {a}, B {b}")),
                (a, b) => Err(format!(
                    "A relayed: {}, B relayed: {}",
                    a.is_some(),
                    b.is_some()
                )),
            },
        );

        let raw = self.scoped.encode().expect("encodes");
        let heard = rig
            .send(nodes, &format!("flood scoped to {REGION}"), &raw, WAIT_MS)
            .await?;
        parts.check(
            nodes,
            "scoped flood relayed by A, not by B",
            match both(&heard, &self.scoped, &rig) {
                (Some(a), None) => Ok(format!("A {a}, B silent")),
                (None, None) => Err(
                    "A did not relay it: does A hold the region (region put, region save)?".into(),
                ),
                (a, Some(b)) => Err(format!("B relayed it ({b}); A relayed: {}", a.is_some())),
            },
        );

        let raw = self.other.encode().expect("encodes");
        let heard = rig
            .send(nodes, &format!("flood scoped to {OTHER}"), &raw, WAIT_MS)
            .await?;
        parts.check(
            nodes,
            "flood of another region relayed by neither",
            match both(&heard, &self.other, &rig) {
                (None, None) => Ok("both silent".into()),
                (a, b) => Err(format!(
                    "A relayed: {}, B relayed: {}",
                    a.is_some(),
                    b.is_some()
                )),
            },
        );
        Ok(parts.verdict())
    }
}

impl Scenario for B1 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn roles(&self) -> &'static [&'static str] {
        &[rig::COMPANION, rig::REPEATER, rig::DEPOT]
    }

    fn cli_roles(&self) -> &'static [&'static str] {
        &[rig::REPEATER, rig::DEPOT]
    }

    fn plan(&self) -> Vec<Planned> {
        vec![
            Planned {
                role: rig::REPEATER,
                what: format!(
                    "owner sets this first, the run does not: region put {REGION}, region save"
                ),
                raw: Vec::new(),
            },
            Planned {
                role: rig::COMPANION,
                what: "unscoped flood GRP_DATA".into(),
                raw: self.unscoped.encode().expect("encodes").to_vec(),
            },
            Planned {
                role: rig::COMPANION,
                what: format!("flood GRP_DATA scoped to {REGION}"),
                raw: self.scoped.encode().expect("encodes").to_vec(),
            },
            Planned {
                role: rig::COMPANION,
                what: format!("flood GRP_DATA scoped to {OTHER}"),
                raw: self.other.encode().expect("encodes").to_vec(),
            },
        ]
    }

    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        _clock: &C,
    ) -> Verdict {
        match self.steps(nodes).await {
            Ok(v) => v,
            Err(e) => Verdict::Inconclusive(e.to_string()),
        }
    }
}

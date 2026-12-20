//! Bench test 2: targeted local broadcast (spec `docs/open-questions.md`, Bench tests, item 2;
//! spec issue #43; ADR 0009).
//!
//! What this run can show on a bench with one companion and no physical separation: a packet sent
//! along a path that names repeater B is transmitted by B once and by A not at all, and a
//! zero-hop packet is transmitted by neither. The repeaters' own packet counters (`stats-packets`
//! `sent` and `recv`) say who transmitted, since a forwarded direct packet carries no hash of its
//! forwarder; the companion's rx log is the listener near B and shows the forwarded hop.
//!
//! What it cannot show: that a listener only near A hears nothing of B's hop. That needs A and B
//! out of each other's range, with listeners placed by the owner, or attenuators (spec issue
//! #43). Every node here is within earshot of every other, so `recv` rises on both repeaters and
//! the radio-level half of the criterion is not testable. The notes say so.
//!
//! Parts, each with its own verdict line in `notes.txt`:
//!
//! 1. Direct `GRP_DATA` along a 2-byte path naming B: B's `sent` rises by one, A's not, and the
//!    companion hears the hop with the path used up.
//! 2. Direct `RAW_CUSTOM` link packet (an announcement) along B: the same.
//! 3. Direct `GRP_DATA` along A: the mirror image.
//! 4. Zero-hop `GRP_DATA` (header 0x1A, `path_len` 0x00): neither `sent` rises.
//! 5. Zero-hop `RAW_CUSTOM` (header 0x3E): neither `sent` rises.

use meshkeep_core::{PT_GRP_DATA, Path, RawPacket, Route, channel};

use super::compat::Heard;
use super::rig::{self, Parts, Rig, copies, hash_of, json_u64};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "b2";
const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x62, 0x65, 0x6e, 0x63, 0x68, 0x2d, 0x32, 0x7b, 0x14, 0xd8, 0x03, 0x6e, 0xa9,
];
/// The ADR 0009 hash width.
const HS: usize = 2;
/// How long to listen after a direct packet.
const WAIT_MS: u64 = 15_000;

pub struct B2 {
    run: u32,
}

fn grp_data(run: u32, seq: u32, label: &str, path: Path) -> RawPacket {
    let keys = rig::keys_for(CHANNEL_SECRET);
    let record = rig::text_record(&keys, *b"MKB2", run, seq, label, 0);
    RawPacket {
        route: Route::Direct,
        payload_type: PT_GRP_DATA,
        path,
        payload: channel::seal(&keys, &record).expect("bench record fits"),
    }
}

fn announcement(run: u32, n: u32, path: Path) -> RawPacket {
    let keys = rig::keys_for(CHANNEL_SECRET);
    let payload = rig::announce_payload(&keys, run.wrapping_add(n), &path, 2);
    rig::direct_custom(path, &payload)
}

fn along(hash: &[u8]) -> Path {
    Path::from_wire(0x40 | (hash.len() / HS) as u8, hash).expect("path")
}

/// `recv` and `sent` of a repeater.
async fn counters<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    i: usize,
) -> Result<(u64, u64), BenchError> {
    let r = nodes.cli(i, "stats-packets").await?;
    match (json_u64(&r, "recv"), json_u64(&r, "sent")) {
        (Some(a), Some(b)) => Ok((a, b)),
        _ => Err(BenchError::Config(format!("stats-packets: {r:?}"))),
    }
}

/// The hop a repeater forwarded: the same payload, direct, one hash shorter.
fn hop_heard<'a>(heard: &'a [Heard], sent: &RawPacket) -> Option<&'a RawPacket> {
    copies(heard, sent)
        .into_iter()
        .find(|p| p.route == Route::Direct && p.path.hops() + 1 == sent.path.hops())
}

impl B2 {
    pub fn new(run: u32) -> Self {
        B2 { run }
    }

    /// Packets for repeaters whose hashes are `a` (stock) and `b` (depot).
    fn packets(&self, a: &[u8], b: &[u8]) -> [RawPacket; 5] {
        let run = self.run;
        [
            grp_data(run, 0, "bench 2 along B", along(b)),
            announcement(run, 1, along(b)),
            grp_data(run, 2, "bench 2 along A", along(a)),
            grp_data(run, 3, "bench 2 zero-hop", Path::empty(HS as u8)),
            announcement(run, 4, Path::empty(HS as u8)),
        ]
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, BenchError> {
        let mut rig = Rig::open(nodes, self.run, HS).await?;
        let pk = self.packets(hash_of(&rig.rep_key, HS), hash_of(&rig.dep_key, HS));
        let mut parts = Parts::default();
        let steps = [
            ("direct GRP_DATA along B", "B", &pk[0]),
            ("direct RAW_CUSTOM along B", "B", &pk[1]),
            ("direct GRP_DATA along A", "A", &pk[2]),
            ("zero-hop GRP_DATA", "", &pk[3]),
            ("zero-hop RAW_CUSTOM", "", &pk[4]),
        ];
        for (what, target, pkt) in steps {
            let (a0, b0) = (
                counters(nodes, rig.rep).await?,
                counters(nodes, rig.dep).await?,
            );
            let raw = pkt.encode().expect("encodes");
            let heard = rig.send(nodes, what, &raw, WAIT_MS).await?;
            let (a1, b1) = (
                counters(nodes, rig.rep).await?,
                counters(nodes, rig.dep).await?,
            );
            let (a_sent, b_sent) = (a1.1 - a0.1, b1.1 - b0.1);
            nodes.note(format!(
                "{what}: A recv +{} sent +{}, B recv +{} sent +{}",
                a1.0 - a0.0,
                a_sent,
                b1.0 - b0.0,
                b_sent
            ));
            let hop = hop_heard(&heard, pkt);
            let (want_a, want_b) = match target {
                "A" => (1, 0),
                "B" => (0, 1),
                _ => (0, 0),
            };
            let r = if (a_sent, b_sent) != (want_a, want_b) {
                Err(format!(
                    "A sent +{a_sent}, B sent +{b_sent}, want +{want_a} and +{want_b}"
                ))
            } else if target.is_empty() {
                match copies(&heard, pkt).len() {
                    0 => Ok("neither repeater transmitted, nothing heard".into()),
                    n => Err(format!("{n} copy(ies) heard")),
                }
            } else {
                match hop {
                    Some(p) => Ok(format!(
                        "{target} transmitted once, hop heard with {}",
                        rig::path_text(p)
                    )),
                    None => Err(format!("{target} sent once but the companion heard no hop")),
                }
            };
            parts.check(nodes, what, r);
        }
        nodes.note(
            "not run: a listener only near A hearing nothing of B's hop (every node is in earshot of every other; needs separation or attenuators)",
        );
        parts.skipped(
            "a listener only near A hearing nothing of B's hop (needs separation or attenuators)",
        );
        Ok(parts.verdict())
    }
}

impl Scenario for B2 {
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
        let pk = self.packets(&[0xaa, 0xaa], &[0xbb, 0xbb]);
        [
            "direct GRP_DATA along B",
            "direct RAW_CUSTOM along B",
            "direct GRP_DATA along A",
            "zero-hop GRP_DATA",
            "zero-hop RAW_CUSTOM",
        ]
        .iter()
        .zip(pk)
        .map(|(what, p)| Planned {
            role: rig::COMPANION,
            what: format!("{what} (path hashes shown are stand-ins)"),
            raw: p.encode().expect("encodes").to_vec(),
        })
        .collect()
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

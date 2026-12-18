//! Bench test 7: 2-byte path hashes (spec `docs/open-questions.md`, Bench tests, item 7; spec
//! issue #45; ADR 0009).
//!
//! Each repeater on the bench, the stock repeater and the depot build, is sent an unscoped flood
//! `GRP_DATA` whose `path_len` is 0x40 (2-byte hashes, no hops). Each must relay it with its own
//! 2-byte hash appended (`path_len` 0x41), and the packet must otherwise be unchanged.
//!
//! The second hop is not a chain of repeaters: both repeaters are in earshot of the companion, so
//! the same flood would reach both directly. Instead the companion sends a second flood that
//! already carries one made-up hop (`path_len` 0x41, hash [`FAKE_HOP`]); each repeater must relay
//! it with `path_len` 0x42, the made-up hop first and its own hash last. That is what a repeater
//! does to a packet that has been through one other repeater.
//!
//! The firmware version of each repeater is in the evidence, so a version that does not forward is
//! listed by name in the verdict.

use meshkeep_core::{PT_GRP_DATA, Path, RawPacket, Route, channel};

use super::rig::{self, Parts, Rig, WAIT_MS, hash_of, path_text, relay_by};
use super::{Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "b7";
const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x62, 0x65, 0x6e, 0x63, 0x68, 0x2d, 0x37, 0x1d, 0x84, 0x6a, 0xc0, 0x3e, 0x95,
];
/// The hash width under test.
const HS: usize = 2;
/// A hop no bench node has: a 2-byte hash standing for the first repeater of a longer path.
pub const FAKE_HOP: [u8; 2] = [0xee, 0xee];

pub struct B7 {
    run: u32,
    first: RawPacket,
    second: RawPacket,
}

fn packet(run: u32, seq: u32, label: &str, path: Path) -> RawPacket {
    let keys = rig::keys_for(CHANNEL_SECRET);
    let record = rig::text_record(&keys, *b"MKB7", run, seq, label, 0);
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path,
        payload: channel::seal(&keys, &record).expect("bench record fits"),
    }
}

impl B7 {
    pub fn new(run: u32) -> Self {
        B7 {
            run,
            first: packet(run, 0, "bench 7 no hops", Path::empty(HS as u8)),
            second: packet(
                run,
                1,
                "bench 7 one hop",
                Path::from_wire(0x41, &FAKE_HOP).expect("path"),
            ),
        }
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, super::BenchError> {
        let mut rig = Rig::open(nodes, self.run, HS).await?;
        if hash_of(&rig.rep_key, HS) == FAKE_HOP || hash_of(&rig.dep_key, HS) == FAKE_HOP {
            return Ok(Verdict::Inconclusive(
                "a repeater's 2-byte hash equals the made-up hop".into(),
            ));
        }
        let mut parts = Parts::default();
        for (n, (what, pkt)) in [
            ("flood, path_len 0x40", self.first.clone()),
            (
                "flood, path_len 0x41 (one hop already)",
                self.second.clone(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let raw = pkt.encode().expect("encodes");
            let heard = rig.send(nodes, what, &raw, WAIT_MS).await?;
            for (who, key) in [("stock repeater", rig.rep_key), ("depot", rig.dep_key)] {
                let want = pkt.path.path_len_byte() + 1;
                let r = match relay_by(&heard, &pkt, &key, HS) {
                    Some(p) if p.path.path_len_byte() == want => {
                        let d = super::compat::compare_relays(&pkt, p);
                        if d.is_empty() {
                            Ok(path_text(p))
                        } else {
                            Err(d.join(", "))
                        }
                    }
                    Some(p) => Err(format!("relayed as {}, want path_len 0x{want:02x}", path_text(p))),
                    None => Err("no relay with its 2-byte hash heard: does this firmware forward 2-byte floods?".into()),
                };
                parts.check(
                    nodes,
                    &format!("{who} relays the {} flood", ["first", "one-hop"][n]),
                    r,
                );
            }
        }
        nodes.note("the second hop is a made-up first hop in the path, not a second repeater");
        Ok(parts.verdict())
    }
}

impl Scenario for B7 {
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
                role: rig::COMPANION,
                what: "flood GRP_DATA, path_len 0x40".into(),
                raw: self.first.encode().expect("encodes").to_vec(),
            },
            Planned {
                role: rig::COMPANION,
                what: "flood GRP_DATA, path_len 0x41, made-up hop".into(),
                raw: self.second.encode().expect("encodes").to_vec(),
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

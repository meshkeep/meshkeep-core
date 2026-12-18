//! Bench test 3: duplicate suppression (spec `docs/open-questions.md`, Bench tests, item 3; spec
//! issue #44; wire format, Retries).
//!
//! Repeaters drop a packet they have seen, identified by a hash of payload type and payload, not
//! route or path (firmware facts). The scenario checks that Meshkeep's resends are not mistaken
//! for repeats. The bench has two repeaters, A (stock) and B (the depot build), both in earshot of
//! the companion, so "through A then B" is read as what each repeater does with the same flood
//! and with the other's relay of it.
//!
//! Parts, each with its own verdict line in `notes.txt`:
//!
//! 1. A flood `GRP_DATA` is relayed once by A and once by B, and the companion hears no second
//!    relay (no path with both repeaters): each dropped the copy it heard from the other.
//! 2. The identical flood is sent again: neither repeater relays it. This is the exact repeat.
//! 3. The attempt-1 resend of the record (new payload, same record: [`meshkeep_core::message::attempt`])
//!    is relayed by both.
//! 4. Two push symbols of one batch, ESI 0 and ESI 1, are sent as `RAW_CUSTOM` link packets
//!    along a one-hop path naming A, then another batch's along B. Both symbols of each batch
//!    must be forwarded: different ESIs make different payloads.
//!
//! Part 4 uses direct packets, which a repeater forwards only when its hash is next in the path.
//! Whether a repeater also drops an identical direct packet is noted, not judged: the issue asks
//! only that distinct push symbols pass.

use meshkeep_core::fec::push::{BatchEncoder, push_symbol};
use meshkeep_core::link::seal_push_symbol;
use meshkeep_core::message::attempt;
use meshkeep_core::{
    DepotId, PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route, StoreEpoch, channel,
};

use super::compat::Heard;
use super::rig::{self, Parts, Rig, WAIT_MS, copies, path_text, relay_by};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "b3";
const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x62, 0x65, 0x6e, 0x63, 0x68, 0x2d, 0x33, 0x58, 0xe2, 0x0f, 0x97, 0xb4, 0x61,
];
/// One-byte path hashes: every repeater generation relays them.
const HS: usize = 1;
/// How long to listen after a direct packet.
const DIRECT_WAIT_MS: u64 = 15_000;
const DEPOT: DepotId = DepotId([0xb3, 0xb3, 0xb3, 0xb3]);
const EPOCH: StoreEpoch = StoreEpoch(0xb3b3);

pub struct B3 {
    run: u32,
    flood: RawPacket,
    resend: RawPacket,
}

fn flood(payload: &[u8]) -> RawPacket {
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::empty(HS as u8),
        payload: heapless::Vec::from_slice(payload).expect("payload fits"),
    }
}

/// The two push symbols of a batch of two stored packets, sealed to travel along `hop`.
fn push_pair(run: u32, which: u32, hop: u8) -> [RawPacket; 2] {
    let keys = rig::keys_for(CHANNEL_SECRET);
    let stored: Vec<_> = (0..2)
        .map(|i| {
            let rec = rig::text_record(
                &keys,
                *b"MKB3",
                run,
                10 + which * 2 + i,
                "bench 3 stored",
                0,
            );
            channel::seal(&keys, &rec).expect("bench record fits")
        })
        .collect();
    let refs: Vec<&[u8]> = stored.iter().map(|p| p.as_slice()).collect();
    let batch_id = ((run & 0x7fff) as u16) ^ (which as u16);
    let (enc, batch) = BatchEncoder::new(batch_id, &refs).expect("batch");
    let link = keys.link(DEPOT);
    let sym = |esi: u16| {
        let s = push_symbol(&batch, esi, enc.source_symbol(esi)).expect("symbol");
        let payload = seal_push_symbol(&link, DEPOT, EPOCH, &s, 1).expect("seals");
        RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: Path::from_wire(1, &[hop]).expect("path"),
            payload,
        }
    };
    [sym(0), sym(1)]
}

impl B3 {
    pub fn new(run: u32) -> Self {
        let keys = rig::keys_for(CHANNEL_SECRET);
        let record = rig::text_record(&keys, *b"MKB3", run, 0, "bench 3", 0);
        let (first, _) = attempt(&keys, &record, 0).expect("attempt 0");
        let (second, _) = attempt(&keys, &record, 1).expect("attempt 1");
        B3 {
            run,
            flood: flood(&first),
            resend: flood(&second),
        }
    }

    /// The push symbols for the two targets, once the repeaters' hashes are known.
    fn pushes(&self, rep: u8, dep: u8) -> ([RawPacket; 2], [RawPacket; 2]) {
        (push_pair(self.run, 0, rep), push_pair(self.run, 1, dep))
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, BenchError> {
        let mut rig = Rig::open(nodes, self.run, HS).await?;
        let mut parts = Parts::default();

        // 1. One relay each, nothing relayed twice.
        let raw = self.flood.encode().expect("encodes");
        let heard = rig.send(nodes, "flood GRP_DATA", &raw, WAIT_MS).await?;
        let a = relay_by(&heard, &self.flood, &rig.rep_key, HS);
        let b = relay_by(&heard, &self.flood, &rig.dep_key, HS);
        let twice = copies(&heard, &self.flood)
            .into_iter()
            .filter(|p| p.path.hops() >= 2)
            .count();
        parts.check(
            nodes,
            "each repeater relays once and drops the other's relay",
            match (a, b, twice) {
                (Some(a), Some(b), 0) => Ok(format!("A {}, B {}", path_text(a), path_text(b))),
                (_, _, n) if n > 0 => Err(format!(
                    "{n} packet(s) with two hops: a repeater relayed what it heard from the other"
                )),
                (a, b, _) => Err(format!(
                    "A relayed: {}, B relayed: {} (the control relay is missing)",
                    a.is_some(),
                    b.is_some()
                )),
            },
        );

        // 2. The exact repeat.
        let heard = rig
            .send(nodes, "the same flood again", &raw, WAIT_MS)
            .await?;
        let n = copies(&heard, &self.flood).len();
        parts.check(
            nodes,
            "exact repeat dropped by both",
            if n == 0 {
                Ok("no relay heard".into())
            } else {
                Err(format!("{n} relay(s) of the repeat heard"))
            },
        );

        // 3. Attempt 1.
        let raw1 = self.resend.encode().expect("encodes");
        let heard = rig.send(nodes, "attempt-1 resend", &raw1, WAIT_MS).await?;
        let a = relay_by(&heard, &self.resend, &rig.rep_key, HS);
        let b = relay_by(&heard, &self.resend, &rig.dep_key, HS);
        parts.check(
            nodes,
            "attempt-1 resend relayed by both",
            match (a, b) {
                (Some(a), Some(b)) => Ok(format!("A {}, B {}", path_text(a), path_text(b))),
                (a, b) => Err(format!(
                    "A relayed: {}, B relayed: {}",
                    a.is_some(),
                    b.is_some()
                )),
            },
        );

        // 4. Push symbols.
        let (to_a, to_b) = self.pushes(rig.rep_key[0], rig.dep_key[0]);
        for (who, pair) in [("A", &to_a), ("B", &to_b)] {
            let mut forwarded = Vec::new();
            for (esi, sym) in pair.iter().enumerate() {
                let raw = sym.encode().expect("encodes");
                let heard = rig
                    .send(
                        nodes,
                        &format!("push symbol ESI {esi} along {who}"),
                        &raw,
                        DIRECT_WAIT_MS,
                    )
                    .await?;
                forwarded.push(forward_of(&heard, sym).is_some());
            }
            parts.check(
                nodes,
                &format!("both push symbols pass {who}"),
                if forwarded.iter().all(|f| *f) {
                    Ok("ESI 0 and ESI 1 forwarded".into())
                } else {
                    Err(format!(
                        "forwarded ESI 0: {}, ESI 1: {}",
                        forwarded[0], forwarded[1]
                    ))
                },
            );
        }
        // An identical direct packet, for the record only.
        let raw = to_a[0].encode().expect("encodes");
        let heard = rig
            .send(
                nodes,
                "push symbol ESI 0 along A again (not judged)",
                &raw,
                DIRECT_WAIT_MS,
            )
            .await?;
        nodes.note(format!(
            "A forwards an identical direct packet again: {}",
            forward_of(&heard, &to_a[0]).is_some()
        ));
        Ok(parts.verdict())
    }
}

/// The forward of a direct packet by the repeater it names: the same payload, direct, one hash
/// shorter.
fn forward_of<'a>(heard: &'a [Heard], sent: &RawPacket) -> Option<&'a RawPacket> {
    copies(heard, sent)
        .into_iter()
        .find(|p| p.route == Route::Direct && p.path.hops() + 1 == sent.path.hops())
}

impl Scenario for B3 {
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
        let (a, b) = self.pushes(0xaa, 0xbb);
        let mut plan = vec![
            Planned {
                role: rig::COMPANION,
                what: "flood GRP_DATA".into(),
                raw: self.flood.encode().expect("encodes").to_vec(),
            },
            Planned {
                role: rig::COMPANION,
                what: "the same flood again".into(),
                raw: self.flood.encode().expect("encodes").to_vec(),
            },
            Planned {
                role: rig::COMPANION,
                what: "attempt-1 resend of the record".into(),
                raw: self.resend.encode().expect("encodes").to_vec(),
            },
        ];
        for (who, pair) in [("A", a.clone()), ("B", b)] {
            for (esi, p) in pair.iter().enumerate() {
                plan.push(Planned {
                    role: rig::COMPANION,
                    what: format!("push symbol ESI {esi} along {who} (hash shown is a stand-in)"),
                    raw: p.encode().expect("encodes").to_vec(),
                });
            }
        }
        plan.push(Planned {
            role: rig::COMPANION,
            what: "push symbol ESI 0 along A again (not judged)".into(),
            raw: a[0].encode().expect("encodes").to_vec(),
        });
        plan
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

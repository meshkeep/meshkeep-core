//! Bench test 5: airtime (spec `docs/open-questions.md`, Bench tests, item 5; spec issue #63;
//! `docs/airtime.md`).
//!
//! Measures what a full message, an announcement and a replay cost on air, and compares it with the
//! time-on-air formula in the airtime doc.
//!
//! Method. The stock repeater and the depot build keep a transmit-time counter: `stats-radio`
//! reports `tx_air_secs`, the sum of measured start-to-end times of every packet the radio sent
//! (`Dispatcher.cpp`: `total_air_time += millis() - outbound_start`), truncated to whole seconds.
//! The companion sends a short run of distinct packets of one kind. Each repeater transmits one
//! relay or forward per packet, of a length known from the packet (a flood relay adds a 2-byte
//! hash; a forward along a path removes one hash). The scenario reads each counter before and
//! after, and `stats-packets` `sent`, which says how many packets that was. Measured seconds per
//! packet are then compared with the formula for the length the repeater sent.
//!
//! Accuracy. A counter reading is truncated to a second, so a difference of two readings is out
//! by up to 1 s. A run of N packets of T seconds each has an accuracy of 1 / (N T): about 9% for
//! the message and replay runs, 10% for the announcement run. The verdict passes when the measured
//! time is within 5% of the formula plus that 1 s, and the notes give the figure. This resolves
//! gross errors (a wrong size, a firmware that adds preamble or turns the radio around), not a
//! 5% error; a tighter figure needs a second radio or an SDR timing the packets, which the bench
//! does not have. The companion's own transmit time is not measured (its estimate is in the
//! summary). The runs are short on purpose: about 8 packets of 1.5 s, 16 of 0.6 s, 8 of 1.6 s,
//! per repeater, and the same again from the companion.
//!
//! Packets: a full unscoped flood `GRP_DATA` (record 125 bytes) with 2-byte hashes; an
//! announcement of 2 prefixes along a 4-byte path naming both repeaters (56 bytes from the
//! companion); a replay of a full message along the same path (165 bytes). The first repeater
//! forwards the direct packets, then the second hears the forward and forwards it again, so each
//! repeater measures one transmission per packet.

use meshkeep_core::link::seal_replay;
use meshkeep_core::{PT_GRP_DATA, Path, RawPacket, Route, channel, identity};

use super::rig::{self, LINK_DEPOT, LINK_EPOCH, Parts, Rig, hash_of, json_u64};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict, airtime_text, airtime_us};
use crate::clock::HostClock;

pub const NAME: &str = "b5";
const CHANNEL_SECRET: [u8; 16] = [
    0x6d, 0x6b, 0x2d, 0x62, 0x65, 0x6e, 0x63, 0x68, 0x2d, 0x35, 0x3a, 0xc7, 0x91, 0x0e, 0x62, 0xd4,
];
const HS: usize = 2;
/// Packets in a run of each kind, and the pause between them on the injected clock.
pub const N_MESSAGE: u32 = 8;
pub const N_ANNOUNCE: u32 = 16;
pub const N_REPLAY: u32 = 8;
pub const GAP_LONG_MS: u64 = 6_000;
pub const GAP_SHORT_MS: u64 = 3_000;
/// Wait after the last packet of a run for the repeaters to finish.
pub const SETTLE_MS: u64 = 20_000;
/// Share of the formula a measurement may differ by, apart from the counter's 1 s resolution.
const TOLERANCE: f64 = 0.05;

pub struct B5 {
    run: u32,
}

/// One kind of packet: what the companion sends and what each repeater transmits.
struct Kind {
    name: &'static str,
    packets: Vec<RawPacket>,
    gap_ms: u64,
    /// Bytes on air of one transmission by the stock repeater, and by the depot.
    rep_len: usize,
    dep_len: usize,
}

impl B5 {
    pub fn new(run: u32) -> Self {
        B5 { run }
    }

    fn kinds(&self, a: &[u8], b: &[u8]) -> Vec<Kind> {
        let keys = rig::keys_for(CHANNEL_SECRET);
        let run = self.run;
        let chain = || {
            let mut both = a.to_vec();
            both.extend_from_slice(b);
            Path::from_wire(0x42, &both).expect("path")
        };
        let size = |p: &RawPacket| p.encode().expect("encodes").len();

        let messages: Vec<RawPacket> = (0..N_MESSAGE)
            .map(|i| {
                let rec = rig::text_record(
                    &keys,
                    *b"MKB5",
                    run,
                    i,
                    "bench 5 message",
                    channel::MAX_RECORD,
                );
                RawPacket {
                    route: Route::Flood,
                    payload_type: PT_GRP_DATA,
                    path: Path::empty(HS as u8),
                    payload: channel::seal(&keys, &rec).expect("bench record fits"),
                }
            })
            .collect();
        let anns: Vec<RawPacket> = (0..N_ANNOUNCE)
            .map(|i| {
                let path = chain();
                let payload = rig::announce_payload(&keys, run.wrapping_add(i), &path, 2);
                rig::direct_custom(path, &payload)
            })
            .collect();
        let stored = {
            let rec = rig::text_record(
                &keys,
                *b"MKB5",
                run,
                100,
                "bench 5 stored",
                channel::MAX_RECORD,
            );
            let mut p = channel::seal(&keys, &rec)
                .expect("bench record fits")
                .to_vec();
            identity::canonicalize(&mut p);
            p
        };
        let replays: Vec<RawPacket> = (0..N_REPLAY)
            .map(|i| {
                let payload = seal_replay(
                    &keys.link(LINK_DEPOT),
                    LINK_DEPOT,
                    LINK_EPOCH,
                    run.wrapping_add(i).to_le_bytes(),
                    0,
                    &stored,
                )
                .expect("replay seals");
                rig::direct_custom(chain(), &payload)
            })
            .collect();
        let (m, n, r) = (size(&messages[0]), size(&anns[0]), size(&replays[0]));
        vec![
            Kind {
                name: "full message relay",
                packets: messages,
                gap_ms: GAP_LONG_MS,
                rep_len: m + HS,
                dep_len: m + HS,
            },
            Kind {
                name: "announcement forward",
                packets: anns,
                gap_ms: GAP_SHORT_MS,
                rep_len: n - HS,
                dep_len: n - 2 * HS,
            },
            Kind {
                name: "replay forward",
                packets: replays,
                gap_ms: GAP_LONG_MS,
                rep_len: r - HS,
                dep_len: r - 2 * HS,
            },
        ]
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
    ) -> Result<Verdict, BenchError> {
        let mut rig = Rig::open(nodes, self.run, HS).await?;
        let kinds = self.kinds(hash_of(&rig.rep_key, HS), hash_of(&rig.dep_key, HS));
        let mut parts = Parts::default();
        let mut measured = 0;
        for k in &kinds {
            let n = k.packets.len() as u64;
            let before = [
                reading(nodes, rig.rep).await?,
                reading(nodes, rig.dep).await?,
            ];
            nodes.note(format!(
                "{}: {} packets, sent {} bytes by the companion",
                k.name,
                n,
                k.packets[0].encode().expect("encodes").len()
            ));
            for p in &k.packets {
                let raw = p.encode().expect("encodes");
                nodes.send_raw(rig.co, &raw).await?;
                nodes.sleep(k.gap_ms).await;
            }
            rig.listen(nodes, SETTLE_MS).await?;
            let after = [
                reading(nodes, rig.rep).await?,
                reading(nodes, rig.dep).await?,
            ];
            for (j, (who, len)) in [("stock repeater", k.rep_len), ("depot", k.dep_len)]
                .into_iter()
                .enumerate()
            {
                let sent = after[j].sent - before[j].sent;
                let secs = after[j].tx_secs - before[j].tx_secs;
                let part = format!("{}, {who}", k.name);
                nodes.note(format!(
                    "{part}: sent +{sent}, tx_air_secs +{secs}, {len} bytes each"
                ));
                if sent != n {
                    nodes.note(format!(
                        "{part}: not measured, it sent {sent} packets, expected {n}"
                    ));
                    continue;
                }
                measured += 1;
                let each = airtime_us(len) as f64 / 1e6;
                let want = n as f64 * each;
                let slack = TOLERANCE * want + 1.0;
                let per = secs as f64 / n as f64;
                let r = format!(
                    "{per:.2} s per packet measured, {} formula for {len} bytes (run {secs} s of {want:.1} s, accuracy +-{:.0}%)",
                    airtime_text(airtime_us(len)),
                    100.0 / want
                );
                parts.check(
                    nodes,
                    &part,
                    if (secs as f64 - want).abs() <= slack {
                        Ok(r)
                    } else {
                        Err(r)
                    },
                );
            }
        }
        if measured == 0 {
            return Ok(Verdict::Inconclusive(
                "no repeater sent the expected number of packets in any run".into(),
            ));
        }
        Ok(parts.verdict())
    }
}

/// A repeater's transmit-time and packet counters.
struct Reading {
    tx_secs: u64,
    sent: u64,
}

async fn reading<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    i: usize,
) -> Result<Reading, BenchError> {
    let radio = nodes.cli(i, "stats-radio").await?;
    let packets = nodes.cli(i, "stats-packets").await?;
    match (json_u64(&radio, "tx_air_secs"), json_u64(&packets, "sent")) {
        (Some(tx_secs), Some(sent)) => Ok(Reading { tx_secs, sent }),
        _ => Err(BenchError::Config(format!(
            "stats-radio {radio:?}, stats-packets {packets:?}"
        ))),
    }
}

impl Scenario for B5 {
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
        self.kinds(&[0xaa, 0xaa], &[0xbb, 0xbb])
            .into_iter()
            .map(|k| Planned {
                role: rig::COMPANION,
                what: format!(
                    "{} x {} ({} then {} bytes per repeater; path hashes shown are stand-ins)",
                    k.packets.len(),
                    k.name,
                    k.rep_len,
                    k.dep_len
                ),
                raw: k.packets[0].encode().expect("encodes").to_vec(),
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

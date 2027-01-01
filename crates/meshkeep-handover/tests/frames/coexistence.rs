//! Paired hidden-terminal controls. Count raw packets reaching the far
//! endpoint. Arrival is neither an app display nor protected handover.
use super::*;
use meshkeep_companion::{Companion, Event, FakeRadio};
use meshkeep_core::{ChannelSecret, MemberKeys, channel};
use meshkeep_sim::{NodeOpts, TraceEvent, Tx};

const CHAT: u8 = 5;
const DIRECT: u8 = 2;
const SEEDS: u64 = 101;

fn other(kind: u8) -> RawPacket {
    let (route, path, payload) = match kind {
        CHAT => {
            let mut text = 28800u32.to_le_bytes().to_vec();
            text.push(0);
            text.extend_from_slice(b"Other: ordinary chat");
            (Route::Flood, Path::empty(3), group_envelope(text))
        }
        // Timing fixture only. A peer-text-shaped direct payload of 36
        // bytes. The repeater does not have the recipient's private keys.
        DIRECT => (Route::Direct, path(3, 1), vec![0x45; 36]),
        _ => unreachable!(),
    };
    RawPacket {
        route,
        payload_type: kind,
        path,
        payload: payload.as_slice().try_into().unwrap(),
    }
}

fn queue(sim: &mut Sim, node: NodeId, raw: &[u8], at: u64) {
    sim.with_node::<Endpoint, _>(node, |_, _, _| {
        ((), vec![Tx::new(raw.to_vec(), 0).delayed(at)])
    });
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    ordinary: bool,
    offer: bool,
    collisions: u64,
    forwarded: u64,
}

fn paired(seed: u64, ordinary: &[u8], offer: Option<&[u8]>, offset: i64) -> Outcome {
    run(seed, ordinary, offer, offset, NodeOpts::default())
}

fn run(
    seed: u64,
    ordinary: &[u8],
    offer: Option<&[u8]>,
    offset: i64,
    other_opts: NodeOpts,
) -> Outcome {
    let mut sim = Sim::new(SimConfig::new(seed));
    let a = sim.add_node("Alice", Endpoint::new());
    let b = sim.add_node_with("unrelated", Endpoint::new(), other_opts);
    let mut cfg = RepeaterConfig::new([1, 2, 3], RadioParams::UK_NARROW);
    cfg.regions.push(RegionCfg {
        key: REGION,
        allow_flood: true,
    });
    let r = sim.add_node("shared", StockRepeater::new(cfg));
    let c = sim.add_node("receiver", Endpoint::new());
    sim.link_both(a, r, LinkCfg::perfect());
    sim.link_both(b, r, LinkCfg::perfect());
    sim.link(r, c, LinkCfg::perfect());
    // The ordinary station's start stays fixed. Only the offer moves.
    queue(&mut sim, b, ordinary, 10000);
    if let Some(packet) = offer {
        queue(&mut sim, a, packet, (10000 + offset).try_into().unwrap());
    }
    sim.run_until(30000).unwrap();
    let received = &sim.node::<Endpoint>(c).heard;
    let mut outcome = Outcome {
        ordinary: false,
        offer: false,
        collisions: sim.stats(r).rx_collisions,
        forwarded: sim.stats(r).tx_packets,
    };
    for entry in received {
        let frame = RawPacket::decode(&entry.raw).unwrap();
        match frame.payload_type {
            PT_GRP_DATA => {
                assert_eq!(
                    frame.payload,
                    RawPacket::decode(offer.unwrap()).unwrap().payload
                );
                assert!(!outcome.offer);
                outcome.offer = true;
            }
            CHAT | DIRECT => {
                assert_eq!(frame.payload, RawPacket::decode(ordinary).unwrap().payload);
                assert!(!outcome.ordinary);
                outcome.ordinary = true;
            }
            _ => panic!("unexpected frame"),
        }
    }
    if seed == 74 && offset == -5000 && offer.is_some() && other_opts == NodeOpts::default() {
        let events: Vec<_> = sim
            .trace()
            .iter()
            .filter_map(|e| match e {
                TraceEvent::Tx { node, at, .. } => Some((*node, *at)),
                _ => None,
            })
            .collect();
        assert_eq!(events, [(a, 5000), (r, 9991), (b, 10000)]);
        assert!(!outcome.ordinary && outcome.offer);
    }
    outcome
}

#[test]
fn compare_ordinary_traffic_with_and_without_one_offer() {
    let payload = group(&admitted([header(1, 1), object(TEXT).unwrap()].concat()));
    let offer = packet(true, Path::empty(3), &payload).encode().unwrap();
    let mut csv="traffic,offer_offset_ms,runs,ordinary_alone,ordinary_with_offer,offer_received,both,repeater_collisions,repeater_transmissions\n".to_string();
    for (name, kind) in [("channel", CHAT), ("direct", DIRECT)] {
        let background = other(kind).encode().unwrap();
        for offset in (-10000..=10000).step_by(250) {
            let mut ordinary = 0;
            let mut reports = 0;
            let mut both = 0;
            let mut collisions = 0;
            let mut transmissions = 0;
            for seed in 0..SEEDS {
                let control = paired(seed, &background, None, offset);
                assert!(
                    control.ordinary
                        && !control.offer
                        && control.collisions == 0
                        && control.forwarded == 1
                );
                let combined = paired(seed, &background, Some(&offer), offset);
                ordinary += u64::from(combined.ordinary);
                reports += u64::from(combined.offer);
                both += u64::from(combined.ordinary && combined.offer);
                collisions += combined.collisions;
                transmissions += combined.forwarded;
            }
            if offset == 0 {
                assert_eq!((ordinary, reports), (0, 0));
            }
            if offset.abs() == 10000 {
                assert_eq!(both, SEEDS);
            }
            csv.push_str(&format!("{name},{offset},{SEEDS},{SEEDS},{ordinary},{reports},{both},{collisions},{transmissions}\n"));
        }
    }
    let file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/frames/coexistence.csv");
    if std::env::var_os("WRITE_HANDOVER_COEXISTENCE").is_some() {
        std::fs::write(&file, &csv).unwrap();
    }
    assert_eq!(std::fs::read_to_string(file).unwrap(), csv);
}

#[tokio::test]
async fn same_channel_other_application_and_chat_stay_separate() {
    // Deliberately use the very same transport key and slot. A different
    // application may share them. Never use the short channel hash as identity.
    let keys = MemberKeys::derive(&ChannelSecret(CHANNEL));
    let data = admitted([header(1, 1), object(TEXT).unwrap()].concat());
    let cold = group(&data);
    assert_eq!(cold[0], keys.channel_hash);
    assert!(channel::open(&keys, &cold).is_err());
    let legacy = channel::seal(&keys, b"earlier application").unwrap();
    let received = packet(true, path(3, 1), &legacy).encode().unwrap();
    assert!(super::journey::extract_cold(&received).is_none());
    let chat = other(CHAT);
    assert_eq!(chat.payload[0], keys.channel_hash);
    assert!(super::journey::extract_cold(&chat.encode().unwrap()).is_none());
    assert!(super::journey::parse_offer(&other(DIRECT).encode().unwrap()).is_none());

    // Inject the firmware-side frame directly. SimCompanion only queues
    // earlier trial records and is not a generic GRP_DATA implementation.
    let mut radio = FakeRadio::new();
    for (kind, body) in [
        (ENVELOPE, data.as_slice()),
        (channel::DATA_TYPE, b"existing".as_slice()),
    ] {
        let mut frame = vec![27, 0, 0, 0, 1, 1];
        frame.extend(kind.to_le_bytes());
        frame.push(body.len().try_into().unwrap());
        frame.extend_from_slice(body);
        radio.push_frame(&frame);
    }
    let mut client = Companion::new(radio);
    for (kind, want) in [
        (ENVELOPE, data.as_slice()),
        (channel::DATA_TYPE, b"existing".as_slice()),
    ] {
        let Some(Event::ChannelData {
            data_type, data, ..
        }) = client.sync_next_message().await.unwrap()
        else {
            panic!("unexpected companion response");
        };
        assert_eq!(data_type, kind);
        assert_eq!(data, want);
    }
    assert_ne!(ENVELOPE, channel::DATA_TYPE);
}

#[test]
fn the_nine_millisecond_overlap_depends_on_sensing_delay() {
    let data = group(&admitted([header(1, 1), object(TEXT).unwrap()].concat()));
    let offer = packet(true, Path::empty(3), &data).encode().unwrap();
    for traffic in [CHAT, DIRECT] {
        let ordinary = other(traffic).encode().unwrap();
        for delay in [1, 5, 9, 10, 20, 40] {
            let radio = NodeOpts {
                sense_delay_ms: delay,
                ..NodeOpts::default()
            };
            let observed = run(74, &ordinary, Some(&offer), -5000, radio);
            assert!(observed.offer);
            assert_eq!(observed.ordinary, delay <= 9, "delay={delay}");
        }
    }
}

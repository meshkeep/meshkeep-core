//! Paired hidden-terminal controls. Count raw packets reaching the far
//! endpoint. Arrival is neither an app display nor protected handover.
use super::*;
use meshkeep_companion::{Companion, Event, codes::resp};
use meshkeep_core::{ChannelSecret, MemberKeys, channel};
use meshkeep_sim::{NodeOpts, OFFLINE_QUEUE, SimCompanion, TraceEvent, Tx};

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

    let (radio, mut client) = tuned().await;
    radio.set_connected(false);
    let offered = packet(true, path(3, 2), &cold).encode().unwrap();
    for raw in [&offered, &received, &chat.encode().unwrap(), &offered] {
        assert!(!radio.push_rx(-4, -95, raw));
    }
    // Repeated packet suppressed on the queued side only.
    assert_eq!(radio.rx_dropped(), 4);
    assert_eq!(radio.queued(), 3);
    radio.set_connected(true);
    for (kind, want, path) in [
        (ENVELOPE, data.as_slice(), 0x82),
        (channel::DATA_TYPE, b"earlier application".as_slice(), 0x81),
    ] {
        let Some(Event::ChannelData {
            channel_idx,
            path_len,
            snr,
            data_type,
            data,
        }) = client.sync_next_message().await.unwrap()
        else {
            panic!("unexpected companion response");
        };
        assert_eq!((channel_idx, path_len, snr), (1, Some(path), -4));
        assert_eq!(data_type, kind);
        assert_eq!(data, want);
    }
    let Some(Event::Other(resp::CHANNEL_MSG_RECV_V3, body)) =
        client.sync_next_message().await.unwrap()
    else {
        panic!("lost chat")
    };
    assert_eq!(body[..6], [252, 0, 0, 1, 0x80, 0]);
    assert_eq!(body[6..10], 28800u32.to_le_bytes());
    assert_eq!(&body[10..], b"Other: ordinary chat");
    assert!(client.sync_next_message().await.unwrap().is_none());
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

async fn tuned() -> (SimCompanion, Companion<SimCompanion>) {
    let radio = SimCompanion::new([0x35; 32], "test", 2, 0);
    let mut client = Companion::new(radio.clone());
    client.device_query(3).await.unwrap();
    client.set_channel(1, "Shared", CHANNEL).await.unwrap();
    (radio, client)
}

fn offer_packet(n: u8) -> Vec<u8> {
    let payload = group(&admitted([header(1, n), object(TEXT).unwrap()].concat()));
    packet(true, path(3, 2), &payload)
        .encode()
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn full_channel_queue_evicts_the_oldest_in_both_directions() {
    let keys = MemberKeys::derive(&ChannelSecret(CHANNEL));
    let chat = other(CHAT).encode().unwrap();
    for oldest_is_offer in [true, false] {
        let (radio, mut client) = tuned().await;
        radio.set_connected(false);
        let offer = offer_packet(1);
        let (first, last) = if oldest_is_offer {
            (offer.as_slice(), chat.as_slice())
        } else {
            (chat.as_slice(), offer.as_slice())
        };
        assert!(!radio.push_rx(0, 0, first));
        for n in 1..OFFLINE_QUEUE {
            let legacy = channel::seal(&keys, &[n as u8]).unwrap();
            let raw = packet(true, path(1, 1), &legacy).encode().unwrap();
            assert!(!radio.push_rx(0, 0, &raw));
        }
        assert_eq!((radio.queued(), radio.queue_dropped()), (OFFLINE_QUEUE, 0));
        assert!(!radio.push_rx(0, 0, last));
        assert!(!radio.push_rx(0, 0, first)); // eviction doesn't forget the packet
        assert_eq!((radio.queued(), radio.queue_dropped()), (OFFLINE_QUEUE, 1));
        radio.set_connected(true);
        for n in 1..OFFLINE_QUEUE {
            let Some(Event::ChannelData {
                data_type, data, ..
            }) = client.sync_next_message().await.unwrap()
            else {
                panic!("wrong survivor")
            };
            assert_eq!(data_type, channel::DATA_TYPE);
            assert_eq!(data, [n as u8]);
        }
        match client.sync_next_message().await.unwrap().unwrap() {
            Event::Other(resp::CHANNEL_MSG_RECV_V3, _) => assert!(oldest_is_offer),
            Event::ChannelData {
                data_type: ENVELOPE,
                ..
            } => assert!(!oldest_is_offer),
            _ => panic!("newest message missing"),
        }
        assert!(client.sync_next_message().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn group_dispatch_and_host_admission_have_different_checks() {
    let (radio, mut client) = tuned().await;
    let mut invalid = admitted([header(1, 1), object(TEXT).unwrap()].concat());
    invalid[40] ^= 1;
    let raw = packet(true, path(3, 2), &group(&invalid)).encode().unwrap();
    assert!(radio.push_rx(0, 0, &raw));
    assert_eq!(radio.pending(), 2);
    assert!(matches!(
        client.next_event().await.unwrap(),
        Event::MessagesWaiting
    ));
    let Event::RxLog { raw, .. } = client.next_event().await.unwrap() else {
        panic!("log")
    };
    assert!(super::journey::parse_offer(&raw).is_none());
    let Some(Event::ChannelData {
        data_type: ENVELOPE,
        data,
        ..
    }) = client.sync_next_message().await.unwrap()
    else {
        panic!("missing group data")
    };
    assert_eq!(data, invalid);
    // Outer group authentication is valid, but the declared length
    // exceeds the clear bytes available in the first example.
    let short = group_envelope(vec![0x34, 0x12, 14]);
    let mut bad_tag = group(&[1]);
    bad_tag[1] ^= 1;
    for payload in [short, bad_tag] {
        let raw = packet(true, path(1, 0), &payload).encode().unwrap();
        assert!(radio.push_rx(0, 0, &raw));
        assert_eq!(radio.queued(), 0);
        assert!(matches!(
            client.next_event().await.unwrap(),
            Event::RxLog { .. }
        ));
    }
}

#[tokio::test]
async fn only_configured_slots_receive_new_packets_and_power_loss_clears_pending_data() {
    let (radio, mut client) = tuned().await;
    client.set_channel(1, "", CHANNEL).await.unwrap();
    let first = offer_packet(1);
    assert!(radio.push_rx(0, 0, &first));
    assert_eq!(radio.queued(), 0);
    client.set_channel(1, "Shared", CHANNEL).await.unwrap();
    assert!(radio.push_rx(0, 0, &first));
    assert_eq!(radio.queued(), 0);
    assert!(radio.push_rx(0, 0, &offer_packet(2)));
    assert_eq!(radio.queued(), 1);
    radio.set_powered(false);
    radio.set_powered(true);
    assert_eq!(radio.queued(), 0);
    assert_eq!(radio.slot(1).unwrap(), ("Shared".into(), CHANNEL));
    assert!(!radio.push_rx(0, 0, &first));
    assert_eq!(radio.queued(), 1);
}

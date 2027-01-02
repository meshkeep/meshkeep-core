//! An unrelated client owns the slot and the channel queue. It configures
//! the radio before the visit and drains its own messages afterwards.
use super::*;
use meshkeep_companion::codes::{cmd, resp};
use meshkeep_sim::OFFLINE_QUEUE;

fn chat(secret: &[u8; 16], n: usize) -> Vec<u8> {
    let mut body = (START as u32).to_le_bytes().to_vec();
    body.push(0);
    body.extend(format!("Chat: {n}").as_bytes());
    let payload = group_envelope_with(secret, body);
    RawPacket {
        route: Route::Flood,
        payload_type: 5,
        path: Path::empty(1),
        payload: payload.as_slice().try_into().unwrap(),
    }
    .encode()
    .unwrap()
    .to_vec()
}

async fn prefill(station: &mut Station, secret: [u8; 16]) {
    let mut owner = Companion::new(station.radio.clone());
    owner.device_query(3).await.unwrap();
    owner.set_channel(0, "Conversation", secret).await.unwrap();
    drop(owner);
    station.radio.set_connected(false);
    for n in 0..OFFLINE_QUEUE {
        assert!(!station.radio.push_rx(-2, -95, &chat(&secret, n)));
    }
    assert_eq!(station.radio.queued(), OFFLINE_QUEUE);
    assert_eq!(station.radio.queue_dropped(), 0);
    station.reconnect().await;
}

// Only the owner is allowed to ask the companion to pop a queue entry.
// Check command counters before handing the radio back.
async fn inspect(station: Station, secret: [u8; 16], displaced: bool) {
    let radio = station.radio;
    drop(station.client);
    assert_eq!(radio.commands(cmd::SYNC_NEXT_MESSAGE), 0);
    assert_eq!(radio.commands(cmd::SET_CHANNEL), 1);
    assert_eq!(radio.slot(0).unwrap(), ("Conversation".into(), secret));
    assert_eq!(radio.queued(), OFFLINE_QUEUE);
    assert_eq!(radio.queue_dropped(), u64::from(displaced));
    let mut owner = Companion::new(radio);
    for n in usize::from(displaced)..OFFLINE_QUEUE {
        let Some(Event::Other(resp::CHANNEL_MSG_RECV_V3, body)) =
            owner.sync_next_message().await.unwrap()
        else {
            panic!("missing chat {n}")
        };
        assert_eq!(&body[10..], format!("Chat: {n}").as_bytes());
    }
    if displaced {
        let Some(Event::ChannelData {
            data_type: ENVELOPE,
            channel_idx: 0,
            path_len: Some(0x82),
            data,
            ..
        }) = owner.sync_next_message().await.unwrap()
        else {
            panic!("missing queued offer")
        };
        // The bytes identify the request but the descriptor alone cannot
        // reconstruct the two hash values needed for its return path.
        assert!(body(&data, 1).is_some());
    }
    assert!(owner.sync_next_message().await.unwrap().is_none());
}

#[tokio::test]
async fn raw_handover_never_drains_either_queue_but_a_shared_slot_can_evict_chat() {
    for same_channel in [false, true] {
        let secret = if same_channel { CHANNEL } else { [43; 16] };
        for fault in [
            Fault::Healthy,
            Fault::SiteAway,
            Fault::SiteUnread,
            Fault::AuthorAway,
        ] {
            let mut run = Visit::new(&format!("owner-{same_channel}-{fault:?}"));
            prefill(&mut run.author, secret).await;
            prefill(&mut run.site, secret).await;
            // Duplicate chat produces a raw log but no extra channel entry.
            // It arrives before the handover. On the author it is buffered
            // by the client while the local readiness query completes.
            for station in [&run.author, &run.site] {
                assert!(station.radio.push_rx(-2, -95, &chat(&secret, 0)));
            }
            let first = run.exchange(START, true, fault).await;
            assert_eq!(first.is_some(), fault == Fault::Healthy);
            let proof = if let Some(proof) = first {
                proof
            } else {
                run.author.reconnect().await;
                run.site.reconnect().await;
                // A queued copy alone cannot complete this exchange.
                assert_eq!(run.reservations(), usize::from(fault == Fault::AuthorAway));
                assert!(run.stores.sender().read().unwrap().answers.is_empty());
                run.exchange(START + 60, false, Fault::Healthy)
                    .await
                    .unwrap()
            };
            assert_eq!(proof.0, Decision::Satisfied);
            assert_eq!(run.reservations(), 1);
            let state = run.stores.sender().read().unwrap();
            assert_eq!(state.model.task(PRESS).unwrap().original(), TEXT);
            assert_eq!(
                state.offers.len(),
                if fault == Fault::Healthy { 1 } else { 2 }
            );
            // The directed reply is raw custom data. Only the cold offer
            // passes through group dispatch at the receiving companion.
            inspect(run.author, secret, false).await;
            inspect(run.site, secret, same_channel).await;
        }
    }
}

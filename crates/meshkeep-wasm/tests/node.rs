//! The bindings under Node: `cargo test --target wasm32-unknown-unknown`
//! with `wasm-bindgen-test-runner` as the runner (see `build.sh test`).
#![cfg(target_arch = "wasm32")]

use js_sys::Uint8Array;
use meshkeep_core::depot::depot_record;
use meshkeep_core::invite::Invite as CoreInvite;
use meshkeep_core::keys::ChannelSecret;
use meshkeep_core::proto::client as core;
use meshkeep_core::proto::{
    CMD_MESHKEEP, CONTINUE, LOCKED, OP_DEPOT_INFO, OP_UNLOCK, RESP_CODE_MESHKEEP,
};
use meshkeep_core::types::DepotId;
use meshkeep_wasm::{Client, Exchange, Invite, Step};
use wasm_bindgen_test::wasm_bindgen_test;

const SECRET: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn vector_text() -> &'static str {
    let json = include_str!("../../../vectors/v1.json");
    let at = json.find("\"id\": \"invite\"").expect("invite vector");
    let rest = &json[at..];
    let key = "\"text\": \"";
    let start = rest.find(key).expect("text") + key.len();
    let end = rest[start..].find('"').expect("end of text");
    &rest[start..start + end]
}

#[wasm_bindgen_test]
fn the_invite_vector_opens() {
    let inv = Invite::parse(format!("  {}\n", vector_text())).unwrap();
    assert_eq!(inv.version(), 3);
    assert_eq!(inv.event_name(), "Reading Half");
    assert_eq!(inv.region(), "#reading-half-k3f9");
    assert_eq!(inv.valid_from(), 1_800_000_000);
    assert_eq!(inv.valid_until(), 1_800_172_800);
    assert!(inv.is_valid_at(1_800_000_000));
    assert!(!inv.is_valid_at(1_800_172_801));
    let ids: Vec<Vec<u8>> = inv.depot_ids().iter().map(Uint8Array::to_vec).collect();
    assert_eq!(ids, vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);
    assert_eq!(inv.espnow_channel(), 1);
    assert_eq!(
        inv.channel_hash(),
        meshkeep_core::keys::channel_hash(&ChannelSecret(SECRET))
    );
    assert_eq!(String::from(inv.to_text()), vector_text());
}

#[wasm_bindgen_test]
fn with_depot_equals_the_rust_result() {
    let inv = Invite::parse(vector_text().into()).unwrap();
    let next = inv.with_depot(&[9, 8, 7, 6]).unwrap();
    let rust = CoreInvite::from_text(vector_text())
        .unwrap()
        .with_depot(DepotId([9, 8, 7, 6]))
        .unwrap();
    assert_eq!(String::from(next.to_text()), rust.to_text());
    assert_eq!(next.version(), 4);
    assert!(inv.with_depot(&[1, 2, 3, 4]).is_err());
    assert!(inv.with_depot(&[1, 2, 3]).is_err());
}

#[wasm_bindgen_test]
fn depot_record_equals_the_rust_result() {
    let inv = Invite::parse(vector_text().into()).unwrap();
    // Two area paths: hash size 1 with 2 hops, hash size 2 with 1 hop.
    let paths: [&[u8]; 2] = [&[0x02, 0xA1, 0xB2], &[0x41, 0xC3, 0xD4]];
    let js: Vec<Uint8Array> = paths.iter().map(|p| Uint8Array::from(*p)).collect();
    let ours = inv.depot_record(&[9, 8, 7, 6], js).unwrap().to_vec();
    let rust = depot_record(&ChannelSecret(SECRET), DepotId([9, 8, 7, 6]), &paths).unwrap();
    assert_eq!(ours, rust);
    let none = inv
        .depot_record(&[9, 8, 7, 6], Vec::new())
        .unwrap()
        .to_vec();
    assert_eq!(
        none,
        depot_record(&ChannelSecret(SECRET), DepotId([9, 8, 7, 6]), &[]).unwrap()
    );
}

#[wasm_bindgen_test]
fn the_draw_uses_get_random_values_and_skips_pinned_ids() {
    let inv = Invite::parse(vector_text().into()).unwrap();
    let d = inv.draw_depot_id().unwrap();
    assert_eq!(d.len(), 4);
    assert!(d != [1, 2, 3, 4] && d != [5, 6, 7, 8]);
}

fn reply(op: u8, tag: u8, status: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![RESP_CODE_MESHKEEP, op, tag, status];
    v.extend_from_slice(body);
    v
}

/// Frames sent by the binding's exchange, answering each part with CONTINUE.
fn ours(mut e: Exchange, op: u8) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut s: Step = e.start();
    while s.kind() == "send" {
        out.push(s.frame().unwrap().to_vec());
        s = e.on_frame(&reply(op, e.tag(), CONTINUE, &[(out.len() - 1) as u8]));
    }
    out
}

/// The same for the core's exchange.
fn theirs(mut e: core::Exchange, op: u8) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut s = e.start();
    while let core::Step::Send(f) = s {
        out.push(f);
        s = e.on_frame(&reply(op, e.tag(), CONTINUE, &[(out.len() - 1) as u8]));
    }
    out
}

#[wasm_bindgen_test]
fn chunked_unlock_frames_equal_the_core_codec() {
    let password: Vec<u8> = (0..63u8).map(|i| b'a' + i % 26).collect();
    for f in [64usize, 173] {
        let mut c = Client::new(f, 0x20);
        let mut k = core::Client::new(f, 0x20);
        let a = ours(c.unlock(password.clone()), OP_UNLOCK);
        let b = theirs(k.unlock(&password), OP_UNLOCK);
        assert_eq!(a, b);
        assert_eq!(a.len(), if f == 64 { 2 } else { 1 });
        // No serial marker or length: the frame starts with CMD_MESHKEEP.
        assert_eq!(
            &a[0][..5],
            &[CMD_MESHKEEP, OP_UNLOCK, 0x20, 0, a.len() as u8]
        );
    }
}

#[wasm_bindgen_test]
fn a_done_step_carries_the_reply_and_timeouts_give_up() {
    let mut c = Client::new(173, 0);
    let mut e = c.depot_info();
    assert_eq!(e.start().kind(), "send");
    let s = e.on_frame(&reply(OP_DEPOT_INFO, 0, LOCKED, &[]));
    assert_eq!(s.kind(), "done");
    let r = s.response().unwrap();
    assert_eq!(r.status_name(), "LOCKED");
    assert!(!r.ok());

    let mut e = c.depot_info();
    e.start();
    for _ in 1..core::MAX_SENDS {
        assert_eq!(e.on_timeout().kind(), "send");
    }
    let s = e.on_timeout();
    assert_eq!(s.kind(), "failed");
    assert_eq!(s.failure().unwrap(), "no-reply");
}

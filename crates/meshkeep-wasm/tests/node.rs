//! The bindings under Node: `cargo test --target wasm32-unknown-unknown`
//! with `wasm-bindgen-test-runner` as the runner (see `build.sh test`).
#![cfg(target_arch = "wasm32")]

use js_sys::Uint8Array;
use meshkeep_core::depot::depot_record;
use meshkeep_core::invite::Invite as CoreInvite;
use meshkeep_core::keys::ChannelSecret;
use meshkeep_core::proto::client as core;
use meshkeep_core::proto::{
    CFG_INVITE, CFG_REMOVE_CHANNEL, CMD_MESHKEEP, CONTINUE, GAP, LOCKED, OP_COMMAND, OP_CONFIGURE,
    OP_DEPOT_INFO, OP_READ_EVENTS, OP_SET_CLOCK, OP_STATUS, OP_UNLOCK, PUSH_CODE_MESHKEEP,
    PUSH_EVENT, RESP_CODE_MESHKEEP,
};
use meshkeep_core::types::DepotId;
use meshkeep_wasm::{
    Client, EventReader, Exchange, Invite, Step, may_resend, parse_hello, parse_read_events,
    parse_status,
};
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

#[wasm_bindgen_test]
fn new_client_ops_match_the_core_codec() {
    let invite: Vec<u8> = (0..130u8).map(|i| b'a' + i % 26).collect();
    let command = meshkeep_core::api::Command::ReportState {
        all: true,
        channel: Some(0x42),
    }
    .encode(meshkeep_core::api::FORMAT_2)
    .unwrap();
    for f in [64usize, 173] {
        let mut c = Client::new(f, 0x20);
        let mut k = core::Client::new(f, 0x20);
        let a = ours(c.status(), OP_STATUS);
        let b = theirs(k.status(), OP_STATUS);
        assert_eq!(a, b);
        assert_eq!(a.len(), 1);
        assert_eq!(&a[0][..3], &[CMD_MESHKEEP, OP_STATUS, 0x20]);

        let a = ours(c.set_clock(0x1234_5678), OP_SET_CLOCK);
        let b = theirs(k.set_clock(0x1234_5678), OP_SET_CLOCK);
        assert_eq!(a, b);
        assert_eq!(&a[0][3..7], &0x1234_5678u32.to_le_bytes());

        let a = ours(c.configure_invite(invite.clone()), OP_CONFIGURE);
        let b = theirs(k.configure_invite(&invite), OP_CONFIGURE);
        assert_eq!(a, b);
        assert_eq!(&a[0][5..6], &[CFG_INVITE]);
        for frame in &a {
            assert!(frame.len() <= f);
        }

        let a = ours(c.configure_remove(0xA3), OP_CONFIGURE);
        let b = theirs(k.configure_remove(0xA3), OP_CONFIGURE);
        assert_eq!(a, b);
        assert_eq!(&a[0][5..7], &[CFG_REMOVE_CHANNEL, 0xA3]);

        let a = ours(c.command(command.clone()), OP_COMMAND);
        let b = theirs(k.command(&command), OP_COMMAND);
        assert_eq!(a, b);

        let a = ours(c.read_events(0x0403_0201, 7), OP_READ_EVENTS);
        let b = theirs(k.read_events(0x0403_0201, 7), OP_READ_EVENTS);
        assert_eq!(a, b);
        assert_eq!(&a[0][3..11], &[1, 2, 3, 4, 7, 0, 0, 0]);
    }
}

#[wasm_bindgen_test]
fn status_read_events_and_hello_parsers_work() {
    let mut body = vec![0u8; 40];
    body[0] = 0x12;
    body[1..3].copy_from_slice(&0x3456u16.to_le_bytes());
    body[3..7].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    body[7..11].copy_from_slice(&0x0506_0708u32.to_le_bytes());
    body[11..15].copy_from_slice(&0x090A_0B0Cu32.to_le_bytes());
    body[15..19].copy_from_slice(&0x0D0E_0F10u32.to_le_bytes());
    body[19..23].copy_from_slice(&0x1112_1314u32.to_le_bytes());
    body[23..27].copy_from_slice(&0x1516_1718u32.to_le_bytes());
    body[27..31].copy_from_slice(&0x191A_1B1Cu32.to_le_bytes());
    body[31..35].copy_from_slice(&0x1D1E_1F20u32.to_le_bytes());
    body[35..39].copy_from_slice(&(-5i32).to_le_bytes());
    body[39] = 0x21;
    let s = parse_status(&body).unwrap();
    assert_eq!(s.store_state(), 0x12);
    assert_eq!(s.store_epoch(), 0x3456);
    assert_eq!(s.held_packets(), 0x0102_0304);
    assert_eq!(s.oldest_held_s(), 0x0506_0708);
    assert_eq!(s.outbox_messages(), 0x090A_0B0C);
    assert_eq!(s.rx_taken(), 0x0D0E_0F10);
    assert_eq!(s.rx_ignored(), 0x1112_1314);
    assert_eq!(s.heap_budget(), 0x1516_1718);
    assert_eq!(s.heap_used(), 0x191A_1B1C);
    assert_eq!(s.heap_peak(), 0x1D1E_1F20);
    assert_eq!(s.last_error(), -5);
    assert_eq!(s.faults(), 0x21);
    assert!(parse_status(&body[..39]).is_none());

    let mut r = Vec::new();
    r.extend_from_slice(&5u32.to_le_bytes());
    r.extend_from_slice(&9u32.to_le_bytes());
    let re = parse_read_events(&r).unwrap();
    assert_eq!(re.first_sequence(), 5);
    assert_eq!(re.next_sequence(), 9);
    assert!(parse_read_events(&r[..7]).is_none());

    let mut hb = vec![0u8; core::HelloReply::LEN];
    hb[0..2].copy_from_slice(b"MK");
    hb[22] = 0x82;
    let h = parse_hello(&hb).unwrap();
    assert!(h.needs_app_update(0x81));
    assert!(!h.needs_app_update(0x82));
}

fn push_frame(seq: u32, part: u8, parts: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![PUSH_CODE_MESHKEEP, PUSH_EVENT];
    v.extend_from_slice(&seq.to_le_bytes());
    v.push(part);
    v.push(parts);
    v.extend_from_slice(data);
    v
}

#[wasm_bindgen_test]
fn event_reader_handles_parts_resync_and_gap() {
    let mut r = EventReader::new(1);
    assert!(r.on_frame(&push_frame(0, 0, 1, b"old")).is_none());
    assert_eq!(r.next_sequence(), 1);
    assert!(r.on_frame(&push_frame(1, 0, 2, b"ab")).is_none());
    let ev = r.on_frame(&push_frame(1, 1, 2, b"cd")).unwrap();
    assert_eq!(ev.sequence(), 1);
    assert_eq!(ev.data(), b"abcd");
    assert_eq!(r.next_sequence(), 2);
    assert!(!r.needs_resync());

    // A part out of order sets needsResync and blocks later events.
    assert!(r.on_frame(&push_frame(2, 0, 3, b"a")).is_none());
    assert!(r.on_frame(&push_frame(2, 2, 3, b"c")).is_none());
    assert!(r.needs_resync());
    assert_eq!(r.next_sequence(), 2);
    assert!(r.on_frame(&push_frame(3, 0, 1, b"later")).is_none());
    // OK keeps the cursor; GAP restarts at firstSequence.
    r.restart_on_reply(0, 99);
    assert_eq!(r.next_sequence(), 2);
    assert!(!r.needs_resync());
    r.restart_on_reply(GAP, 0);
    assert_eq!(r.next_sequence(), 0);
    assert!(r.on_frame(&push_frame(0, 0, 1, b"zero")).is_some());
}

#[wasm_bindgen_test]
fn may_resend_export_checks_the_rule() {
    let a = [0x11u8; 32];
    let b = [0x22u8; 32];
    assert!(may_resend(&a, &a, true, false).unwrap());
    assert!(!may_resend(&a, &a, true, true).unwrap());
    assert!(!may_resend(&a, &a, false, false).unwrap());
    assert!(!may_resend(&a, &b, true, false).unwrap());
    assert!(may_resend(&a, &a[..31], true, false).is_err());
}

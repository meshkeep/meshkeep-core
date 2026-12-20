//! Tests on a fake clock with fixed seeds: the node in Rust, then the C ABI
//! entry points with Rust callbacks. The C program under `tests/c` covers the
//! same two flows through the linked library.

use alloc::vec::Vec;
use core::cell::RefCell;
use core::ffi::c_void;

use meshkeep_core::api::{Command as ApiCommand, Event as ApiEvent, FORMAT_1, FORMAT_2};
use meshkeep_core::depot::Provisioning;
use meshkeep_core::outbox::{OutboxState, Refusal};
use meshkeep_core::raw::{PT_GRP_DATA, PT_RAW_CUSTOM};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, Invite, MemberKeys, Now, Path, RawPacket, Route,
    channel,
};
use rand_core::RngCore;

use crate::node::Node;
use crate::*;

pub const SECRET: [u8; 16] = [7; 16];
pub const DEPOT: DepotId = DepotId([0x11, 0x22, 0x33, 0x44]);
pub const PREFIX: [u8; 4] = [0xA1, 0xB2, 0xC3, 0xD4];

#[derive(Clone)]
struct Xorshift(u64);

impl RngCore for Xorshift {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn at(ms: u64) -> Now {
    Now::new(ms, Some(1_800_000_000))
}

pub fn provisioning() -> Vec<u8> {
    let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
    Provisioning {
        keys,
        area_paths: Vec::new(),
    }
    .to_bytes()
    .unwrap()
}

/// A channel packet as a member floods it, heard one hop away.
pub fn sealed_grp() -> Vec<u8> {
    let payload = channel::seal(&MemberKeys::derive(&ChannelSecret(SECRET)), &[5; 20]).unwrap();
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(1, &[0xAA]).unwrap(),
        payload,
    }
    .encode()
    .unwrap()
    .to_vec()
}

pub fn invite_text() -> alloc::string::String {
    Invite {
        version: 1,
        secret: ChannelSecret(SECRET),
        valid_from: 0,
        valid_until: u32::MAX,
        depots: heapless::Vec::from_slice(&[DEPOT]).unwrap(),
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Test").unwrap(),
        espnow_channel: None,
    }
    .to_text()
}

fn node() -> Node<Xorshift> {
    Node::new(
        Xorshift(0x5eed_0055_f001_0001),
        PREFIX,
        Some((40, 4096)),
        None,
    )
}

/// Answers every persist and collects events, until nothing is waiting.
fn drain(n: &mut Node<Xorshift>, now: Now) -> (Vec<[u8; 17]>, Vec<Vec<u8>>) {
    let (mut keys, mut events) = (Vec::new(), Vec::new());
    while let Some(o) = n.poll_output(MK_RECORD_MAX).unwrap() {
        if o.kind == MK_OUT_PERSIST {
            keys.push(o.key);
            n.persist_done(now, true).unwrap();
        } else {
            assert_eq!(o.kind, MK_OUT_EVENT);
            events.push(o.value);
        }
    }
    (keys, events)
}

#[test]
fn removing_a_depot_waits_for_its_persist_in_flight() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    // The depot's epoch record is out and the host has not answered.
    let o = n.poll_output(MK_RECORD_MAX).unwrap().expect("a persist");
    assert_eq!(o.kind, MK_OUT_PERSIST);
    assert!(!o.value.is_empty());
    n.configure(at(1), MK_CFG_DEPOT_REMOVE, &DEPOT.0).unwrap();
    assert!(n.persist_in_flight());
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
    // Only once that write is answered does the delete come.
    n.persist_done(at(2), true).unwrap();
    let d = n.poll_output(MK_RECORD_MAX).unwrap().expect("the delete");
    assert_eq!((d.kind, d.key, d.value.len()), (MK_OUT_PERSIST, o.key, 0));
    n.persist_done(at(3), true).unwrap();
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
}

#[test]
fn depot_stores_a_packet_and_announces_it_after_the_hold() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    let (keys, _) = drain(&mut n, at(0));
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0][0], 4, "the depot's epoch record");
    assert_eq!(n.roles(), 2);

    assert!(n.on_rx(at(1_000), &sealed_grp(), 20, -90).unwrap());
    assert_eq!(n.depot_summary().held, 1);
    // Nothing is due before HOLD (20 s) has passed.
    n.tick(at(10_000)).unwrap();
    assert!(n.poll_transmit(at(10_000), MK_TX_MAX).unwrap().is_none());

    let mut now = 10_000;
    let mut announced = None;
    while announced.is_none() && now < 120_000 {
        let next = n.next_deadline().unwrap().max(now);
        now = next;
        n.tick(at(now)).unwrap();
        drain(&mut n, at(now));
        announced = n.poll_transmit(at(now), MK_TX_MAX).unwrap();
        now += 1;
    }
    let tx = announced.expect("an announcement after HOLD");
    assert!(now >= 21_000, "not before HOLD: {now}");
    assert_eq!(tx.class, MK_TX_ANNOUNCE);
    let pkt = RawPacket::decode(&tx.raw).unwrap();
    assert_eq!(pkt.payload_type, PT_RAW_CUSTOM);
}

#[test]
fn outputs_come_before_transmits_and_a_persist_blocks_until_answered() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    let first = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(first.kind, MK_OUT_PERSIST);
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
    assert!(n.poll_transmit(at(0), MK_TX_MAX).unwrap().is_none());
    n.persist_done(at(0), true).unwrap();
}

#[test]
fn a_small_buffer_leaves_the_item_queued() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    assert_eq!(n.poll_output(1).err(), Some(MK_ERR_BUFFER));
    assert_eq!(
        n.poll_output(MK_RECORD_MAX).unwrap().unwrap().kind,
        MK_OUT_PERSIST
    );
}

#[test]
fn member_sends_a_text_as_a_flood() {
    let mut n = node();
    n.configure(at(0), MK_CFG_INVITE, invite_text().as_bytes())
        .unwrap();
    n.start(at(0)).unwrap();
    drain(&mut n, at(0));
    assert_eq!(n.roles(), 1);
    n.command(at(1_000), &codec::encode_send("hello")).unwrap();
    let (keys, events) = drain(&mut n, at(1_000));
    assert!(
        !keys.is_empty(),
        "the message and stream are recorded first"
    );
    assert!(events.iter().any(|e| e[1] == MK_EV_QUEUED));
    let tx = n
        .poll_transmit(at(1_000), MK_TX_MAX)
        .unwrap()
        .expect("the flood");
    assert_eq!(tx.class, MK_TX_MEMBER);
    assert!(tx.handle.is_some());
    let pkt = RawPacket::decode(&tx.raw).unwrap();
    assert_eq!(pkt.payload_type, PT_GRP_DATA);
    assert_eq!(pkt.route, Route::Flood);
    assert_eq!(n.last_handle(), tx.handle);
}

#[test]
fn records_restored_before_the_invite_reach_the_member() {
    let mut first = node();
    first
        .configure(at(0), MK_CFG_INVITE, invite_text().as_bytes())
        .unwrap();
    first.start(at(0)).unwrap();
    let (keys, _) = drain(&mut first, at(0));
    first.command(at(1), &codec::encode_send("one")).unwrap();
    // Collect the records the first run wrote.
    let mut written: Vec<([u8; 17], Vec<u8>)> = Vec::new();
    while let Some(o) = first.poll_output(MK_RECORD_MAX).unwrap() {
        if o.kind == MK_OUT_PERSIST {
            written.retain(|(k, _)| *k != o.key);
            written.push((o.key, o.value));
            first.persist_done(at(1), true).unwrap();
        }
    }
    assert!(!written.is_empty() || !keys.is_empty());
    let mut second = node();
    for (k, v) in &written {
        second.restore(&node::record_key(k), v).unwrap();
    }
    second
        .configure(at(0), MK_CFG_INVITE, invite_text().as_bytes())
        .unwrap();
    second.start(at(0)).unwrap();
    assert_eq!(second.member_status().unwrap().outbox_messages, 1);
}

#[test]
fn calls_out_of_order_and_bad_input_are_errors() {
    let mut n = node();
    assert_eq!(n.on_rx(at(0), &[1, 2], 0, 0).err(), Some(MK_ERR_STATE));
    assert_eq!(n.tick(at(0)).err(), Some(MK_ERR_STATE));
    assert_eq!(
        n.configure(at(0), MK_CFG_INVITE, b"nonsense").err(),
        Some(MK_ERR_INPUT)
    );
    assert_eq!(n.configure(at(0), 99, b"").err(), Some(MK_ERR_INPUT));
    n.start(at(0)).unwrap();
    assert_eq!(n.start(at(0)).err(), Some(MK_ERR_STATE));
    // No member: a command has nothing to act on.
    assert_eq!(
        n.command(at(0), &codec::encode_send("x")).err(),
        Some(MK_ERR_STATE)
    );
    // Junk on air is ignored, not an error.
    assert!(!n.on_rx(at(0), &[0xff; 3], 0, 0).unwrap());
    assert_eq!(n.counters.rx_ignored, 1);
}

#[test]
fn a_depot_needs_storage_and_a_removed_channel_deletes_its_record() {
    let mut none = Node::new(Xorshift(1), PREFIX, None, None);
    assert_eq!(
        none.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
            .err(),
        Some(MK_ERR_STATE)
    );
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    // The same record again is a replace, not an error.
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    assert_eq!(n.depot_count(), 1);
    n.start(at(0)).unwrap();
    drain(&mut n, at(0));
    let hash = meshkeep_core::channel_hash(&ChannelSecret(SECRET));
    // Kind 3 is the member's leave: depot channels stay.
    assert_eq!(
        n.configure(at(0), MK_CFG_REMOVE_CHANNEL, &[hash]).err(),
        Some(MK_ERR_INPUT)
    );
    assert_eq!(n.depot_count(), 1);
    n.configure(at(0), MK_CFG_DEPOT_REMOVE, &DEPOT.0).unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!((o.kind, o.key[0], o.value.len()), (MK_OUT_PERSIST, 4, 0));
    assert_eq!(n.roles(), 0);
}

#[test]
fn a_restored_depot_record_keeps_its_epoch() {
    let mut a = node();
    a.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    a.start(at(0)).unwrap();
    let rec = a.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    a.persist_done(at(0), true).unwrap();
    let mut b = node();
    b.restore(&node::record_key(&rec.key), &rec.value).unwrap();
    // A newer format is refused and kept by the host.
    let mut newer = rec.value.clone();
    newer[0] = 99;
    assert_eq!(
        b.restore(&node::record_key(&rec.key), &newer).err(),
        Some(MK_ERR_VERSION)
    );
}

// ---- the C entry points, with Rust callbacks ----

fn platform_copy(p: &mk_platform) -> mk_platform {
    mk_platform {
        size: p.size,
        ctx: p.ctx,
        random: p.random,
        alloc: p.alloc,
        free: p.free,
        heap_budget: p.heap_budget,
        log: p.log,
        panic: p.panic,
        store: p.store,
        own_prefix: p.own_prefix,
        features: p.features,
        realloc: p.realloc,
        max_channels: p.max_channels,
        ceiling: p.ceiling,
        max_member_channels: p.max_member_channels,
        journal: p.journal,
        journal_nor: p.journal_nor,
    }
}

unsafe extern "C" fn c_random(ctx: *mut c_void, dest: *mut u8, len: usize) {
    // SAFETY: the test passes a pointer to a u64 seed.
    let seed = unsafe { &mut *(ctx as *mut Xorshift) };
    // SAFETY: the library gives `len` writable bytes.
    seed.fill_bytes(unsafe { core::slice::from_raw_parts_mut(dest, len) });
}

unsafe extern "C" fn c_alloc(_: *mut c_void, _: usize, _: usize) -> *mut c_void {
    core::ptr::null_mut()
}

unsafe extern "C" fn c_free(_: *mut c_void, _: *mut c_void, _: usize, _: usize) {}

unsafe extern "C" fn c_panic(_: *mut c_void, _: *const core::ffi::c_char, _: usize) {}

/// The C entry points share one node, so their tests take turns.
pub(crate) static ONE_NODE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn the_c_entry_points_drive_a_depot() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0055_f002_0002);
    let ops = mk_storage_ops {
        ctx: core::ptr::null_mut(),
        block_size: 4096,
        block_count: 40,
        prog_size: 4,
        read: None,
        prog: None,
        erase: None,
        sync: None,
        blank: None,
    };
    let platform = mk_platform {
        size: core::mem::size_of::<mk_platform>() as u32,
        ctx: (&mut seed as *mut Xorshift).cast(),
        random: Some(c_random),
        alloc: Some(c_alloc),
        free: Some(c_free),
        heap_budget: 0,
        log: None,
        panic: Some(c_panic),
        store: &ops,
        own_prefix: PREFIX,
        features: 0,
        realloc: None,
        max_channels: 0,
        ceiling: core::ptr::null(),
        max_member_channels: 0,
        journal: core::ptr::null(),
        journal_nor: core::ptr::null(),
    };
    let mut c: *mut mk_core = core::ptr::null_mut();
    unsafe {
        assert_eq!(mk_init(0, 8, &platform, &mut c), MK_ERR_ABI);
        assert_eq!(mk_init(1, 2, &platform, &mut c), MK_ERR_ABI);
        assert_eq!(
            mk_init(0, MK_ABI_MINOR, core::ptr::null(), &mut c),
            MK_ERR_ARG
        );
        // The panic hook is required.
        let no_panic = mk_platform {
            panic: None,
            ..platform_copy(&platform)
        };
        assert_eq!(mk_init(0, MK_ABI_MINOR, &no_panic, &mut c), MK_ERR_ARG);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        let t0 = mk_now {
            mono_ms: 0,
            unix_s: 0,
        };
        let prov = provisioning();
        assert_eq!(mk_rx(c, t0, [0u8; 4].as_ptr(), 4, 0, 0), MK_ERR_STATE);
        assert_eq!(
            mk_configure(c, t0, MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, t0), MK_OK);
        let (mut kind, mut key, mut len) = (0u8, [0u8; MK_KEY_LEN], 0usize);
        let mut buf = [0u8; MK_RECORD_MAX];
        assert_eq!(
            mk_poll_output(
                c,
                &mut kind,
                key.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len
            ),
            1
        );
        assert_eq!((kind, key[0]), (MK_OUT_PERSIST, 4));
        assert_eq!(mk_persist_done(c, t0, true), MK_OK);
        let grp = sealed_grp();
        let t1 = mk_now {
            mono_ms: 1_000,
            unix_s: 0,
        };
        assert_eq!(mk_rx(c, t1, grp.as_ptr(), grp.len(), 20, -90), MK_RX_TAKEN);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!((st.roles, st.held_packets, st.rx_taken), (2, 1, 1));
        assert_eq!(st.abi_version, MK_ABI_MINOR);
        assert_eq!(st.capabilities, MK_CAP_DEPOT);
        let t2 = mk_now {
            mono_ms: 25_000,
            unix_s: 0,
        };
        assert_eq!(mk_tick(c, t2), MK_OK);
        let mut class = 0u8;
        let mut tx = [0u8; MK_TX_MAX];
        assert_eq!(
            mk_poll_tx(c, t2, tx.as_mut_ptr(), tx.len(), &mut len, &mut class),
            1
        );
        assert_eq!(class, MK_TX_ANNOUNCE);
        assert_ne!(mk_next_deadline(c), MK_NO_DEADLINE);
        assert_eq!(mk_abi_version(), MK_ABI_MINOR);
    }
}

fn hex_array(name: &str, b: &[u8]) -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    let _ = writeln!(s, "static const uint8_t {name}[{}] = {{", b.len());
    for line in b.chunks(12) {
        s.push_str("   ");
        for x in line {
            let _ = write!(s, " 0x{x:02x},");
        }
        s.push('\n');
    }
    s.push_str("};\n");
    s
}

/// The vectors the C program uses, written by this test so they cannot drift
/// from the core. `MK_UPDATE_FIXTURES=1 cargo test -p meshkeep-ffi` rewrites
/// the file.
#[test]
fn the_c_fixtures_are_current() {
    let mut s = alloc::string::String::from(
        "/* Generated by `cargo test -p meshkeep-ffi` (the_c_fixtures_are_current). */\n#include <stdint.h>\n\n",
    );
    s.push_str(&hex_array("FIX_DEPOT_PROVISIONING", &provisioning()));
    s.push_str(&hex_array("FIX_SEALED_GRP_DATA", &sealed_grp()));
    s.push_str(&hex_array("FIX_OWN_PREFIX", &PREFIX));
    s.push_str(&hex_array("FIX_DEPOT_RECORD_PATHS", &record_with_paths()));
    s.push_str(&hex_array("FIX_PATHS_DIGEST", &record_paths_digest()));
    s.push_str(&hex_array("FIX_PASSWORD", PASSWORD));
    s.push_str(&alloc::format!(
        "static const char FIX_INVITE[] = \"{}\";\n",
        invite_text()
    ));
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/c/fixtures.h");
    if std::env::var_os("MK_UPDATE_FIXTURES").is_some() {
        std::fs::write(path, &s).unwrap();
    }
    let have = std::fs::read_to_string(path).expect("tests/c/fixtures.h");
    assert!(
        have == s,
        "fixtures.h is stale: rerun with MK_UPDATE_FIXTURES=1"
    );
}

#[test]
fn a_member_record_restored_after_the_invite_still_reaches_it() {
    let mut first = node();
    first
        .configure(at(0), MK_CFG_INVITE, invite_text().as_bytes())
        .unwrap();
    first.start(at(0)).unwrap();
    drain(&mut first, at(0));
    first.command(at(1), &codec::encode_send("one")).unwrap();
    let mut written: Vec<([u8; 17], Vec<u8>)> = Vec::new();
    while let Some(o) = first.poll_output(MK_RECORD_MAX).unwrap() {
        if o.kind == MK_OUT_PERSIST {
            written.retain(|(k, _)| *k != o.key);
            written.push((o.key, o.value));
            first.persist_done(at(1), true).unwrap();
        }
    }
    assert!(!written.is_empty());
    let mut second = node();
    second
        .configure(at(0), MK_CFG_INVITE, invite_text().as_bytes())
        .unwrap();
    for (k, v) in &written {
        second.restore(&node::record_key(k), v).unwrap();
    }
    second.start(at(0)).unwrap();
    assert_eq!(second.member_status().unwrap().outbox_messages, 1);
}

#[test]
fn earlier_on_depot_comes_back_after_a_restart() {
    let mut n = node();
    // A version 2 sync record for the invite's depot with the flag set.
    let mut rec = alloc::vec![2u8];
    rec.extend_from_slice(&DEPOT.0);
    rec.push(1);
    rec.extend_from_slice(&7u16.to_le_bytes());
    rec.extend_from_slice(&100u32.to_le_bytes());
    rec.push(0);
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.push(1);
    let mut key = [0u8; 17];
    key[0] = meshkeep_core::RecordKey::sync(DEPOT).class;
    key[1..5].copy_from_slice(&DEPOT.0);
    n.configure(at(0), MK_CFG_INVITE, invite_text().as_bytes())
        .unwrap();
    n.restore(&node::record_key(&key), &rec).unwrap();
    n.start(at(0)).unwrap();
    let (_, events) = drain(&mut n, at(0));
    let want = [MK_FORMAT, MK_EV_EARLIER_ON_DEPOT, 0x11, 0x22, 0x33, 0x44, 1];
    assert!(events.iter().any(|e| e[..] == want), "{events:?}");
}

#[test]
fn the_ram_log_is_clamped_to_the_budget_and_too_small_a_budget_is_refused() {
    // 40 blocks of 4 KB would be 160 KB; a 32 KB cap leaves 8 blocks.
    let mut n = Node::new(Xorshift(3), PREFIX, Some((40, 4096)), Some(32 * 1024));
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    // Too few blocks for the log's reserve is a geometry error.
    let mut tiny = Node::new(Xorshift(3), PREFIX, Some((40, 4096)), Some(8 * 1024));
    assert_eq!(
        tiny.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
            .err(),
        Some(MK_ERR_ARG)
    );
}

#[test]
fn a_full_buffer_reports_the_size_needed_and_a_foreign_packet_is_not_taken() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    assert_eq!(n.poll_output(1).err(), Some(MK_ERR_BUFFER));
    assert!(n.needed() > 1);
    drain(&mut n, at(0));
    // A channel packet of another channel.
    let other = MemberKeys::derive(&ChannelSecret([9; 16]));
    let payload = channel::seal(&other, &[1; 20]).unwrap();
    let foreign = RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(1, &[0xAA]).unwrap(),
        payload,
    }
    .encode()
    .unwrap();
    assert!(!n.on_rx(at(10), &foreign, 0, 0).unwrap());
    assert_eq!((n.counters.rx_taken, n.counters.rx_ignored), (0, 1));
    assert!(n.on_rx(at(20), &sealed_grp(), 0, 0).unwrap());
    assert_eq!(n.counters.rx_taken, 1);
}

#[test]
fn removing_a_channel_drops_its_queued_packets() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    drain(&mut n, at(0));
    n.on_rx(at(1_000), &sealed_grp(), 0, 0).unwrap();
    n.tick(at(30_000)).unwrap();
    assert!(n.depot_summary().pending > 0);
    n.configure(at(30_000), MK_CFG_DEPOT_REMOVE, &DEPOT.0)
        .unwrap();
    assert_eq!(n.depot_summary().pending, 0);
}

static ENTERED: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(i32::MIN);

unsafe extern "C" fn reentrant_random(c: *mut c_void, dest: *mut u8, len: usize) {
    // SAFETY: the test passes a pointer to the node pointer as the context.
    unsafe {
        let core = *(c as *mut *mut mk_core);
        let r = mk_tick(
            core,
            mk_now {
                mono_ms: 0,
                unix_s: 0,
            },
        );
        ENTERED.store(r, core::sync::atomic::Ordering::Relaxed);
        core::ptr::write_bytes(dest, 0, len);
    }
}

#[test]
fn a_callback_that_calls_back_in_gets_an_error() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut core_ptr: *mut mk_core = core::ptr::null_mut();
    let platform = mk_platform {
        size: core::mem::size_of::<mk_platform>() as u32,
        ctx: (&mut core_ptr as *mut *mut mk_core).cast(),
        random: Some(reentrant_random),
        alloc: Some(c_alloc),
        free: Some(c_free),
        heap_budget: 0,
        log: None,
        panic: Some(c_panic),
        store: core::ptr::null(),
        own_prefix: PREFIX,
        features: 0,
        realloc: None,
        max_channels: 0,
        ceiling: core::ptr::null(),
        max_member_channels: 0,
        journal: core::ptr::null(),
        journal_nor: core::ptr::null(),
    };
    let t = mk_now {
        mono_ms: 0,
        unix_s: 0,
    };
    let invite = invite_text();
    // SAFETY: valid platform and buffers. Starting a member draws random
    // bytes, and the hook ticks the node from inside the call.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut core_ptr), MK_OK);
        assert_eq!(
            mk_configure(core_ptr, t, MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(core_ptr, t), MK_OK);
        let cmd = codec::encode_send("x");
        assert_eq!(mk_command(core_ptr, t, cmd.as_ptr(), cmd.len()), MK_OK);
        // The node is usable again afterwards.
        assert_eq!(mk_tick(core_ptr, t), MK_OK);
    }
    assert_eq!(
        ENTERED.load(core::sync::atomic::Ordering::Relaxed),
        MK_ERR_STATE,
        "the callback's call was refused"
    );
}

// ---- depot channel record rules (wire format section 8, Depot ID) ----

fn record_for(secret: [u8; 16], d: [u8; 4], paths: &[&[u8]]) -> Vec<u8> {
    meshkeep_core::depot::depot_record(&ChannelSecret(secret), DepotId(d), paths).unwrap()
}

fn read(n: &Node<Xorshift>, i: u8) -> node::ChannelInfo {
    n.depot_channel(i).unwrap()
}

fn started() -> Node<Xorshift> {
    let mut n = node();
    n.start(at(0)).unwrap();
    n
}

#[test]
fn a_new_depot_id_adds_and_the_same_channel_under_a_second_id_is_refused() {
    let mut n = started();
    n.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[]),
    )
    .unwrap();
    assert_eq!(n.depot_count(), 1);
    assert_eq!(
        n.configure(
            at(0),
            MK_CFG_DEPOT_CHANNEL,
            &record_for(SECRET, [2, 2, 2, 2], &[])
        )
        .err(),
        Some(MK_ERR_INPUT)
    );
    assert_eq!(n.depot_count(), 1);
    // Another channel is another channel.
    n.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for([8; 16], [2, 2, 2, 2], &[]),
    )
    .unwrap();
    assert_eq!(n.depot_count(), 2);
}

#[test]
fn a_held_id_with_other_keys_is_refused() {
    let mut n = started();
    n.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[]),
    )
    .unwrap();
    assert_eq!(
        n.configure(
            at(0),
            MK_CFG_DEPOT_CHANNEL,
            &record_for([8; 16], [1, 1, 1, 1], &[])
        )
        .err(),
        Some(MK_ERR_INPUT)
    );
    // The held channel is untouched.
    assert_eq!(n.depot_count(), 1);
    assert_eq!(read(&n, 0).id, [1, 1, 1, 1]);
}

#[test]
fn a_resend_replaces_area_paths_and_keeps_epoch_and_packets() {
    let mut n = started();
    let a: &[u8] = &[0x41, 0xa1, 0xa2];
    n.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[]),
    )
    .unwrap();
    drain(&mut n, at(0));
    assert!(n.on_rx(at(1_000), &sealed_grp(), 20, -90).unwrap());
    let before = read(&n, 0);
    assert_eq!((before.held, before.path_count), (1, 0));
    assert_ne!(before.epoch, 0);

    n.configure(
        at(2_000),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[a]),
    )
    .unwrap();
    let after = read(&n, 0);
    assert_eq!((after.epoch, after.held), (before.epoch, 1));
    assert_eq!(after.path_count, 1);
    assert_eq!(
        after.digest,
        meshkeep_core::depot::record::paths_digest(
            &[Path::from_wire(0x41, &[0xa1, 0xa2]).unwrap()]
        )
    );
    assert_ne!(after.digest, before.digest);

    // The same record again changes nothing.
    n.configure(
        at(3_000),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[a]),
    )
    .unwrap();
    let again = read(&n, 0);
    assert_eq!(
        (again.epoch, again.held, again.digest),
        (after.epoch, 1, after.digest)
    );
    assert_eq!(n.depot_count(), 1);
}

#[test]
fn a_tenth_channel_is_full() {
    let mut n = started();
    for i in 0..9u8 {
        n.configure(
            at(0),
            MK_CFG_DEPOT_CHANNEL,
            &record_for([i + 20; 16], [i, 0, 0, 0], &[]),
        )
        .unwrap();
    }
    assert_eq!(
        n.configure(
            at(0),
            MK_CFG_DEPOT_CHANNEL,
            &record_for([99; 16], [9, 0, 0, 0], &[])
        )
        .err(),
        Some(MK_ERR_FULL)
    );
    assert_eq!(n.depot_count(), 9);
    // Slot order: the order they were added.
    assert_eq!(read(&n, 0).id, [0, 0, 0, 0]);
    assert_eq!(read(&n, 8).id, [8, 0, 0, 0]);
    assert!(n.depot_channel(9).is_none());
}

#[test]
fn removing_by_depot_id_deletes_the_record_and_a_new_add_gets_a_new_epoch() {
    let mut n = started();
    let rec = record_for(SECRET, [1, 1, 1, 1], &[]);
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &rec).unwrap();
    let (keys, _) = drain(&mut n, at(0));
    assert_eq!(
        &keys[0][1..5],
        &[1, 1, 1, 1],
        "the record is keyed by depot ID"
    );
    let first = read(&n, 0).epoch;
    n.on_rx(at(1_000), &sealed_grp(), 20, -90).unwrap();

    n.configure(at(2_000), MK_CFG_DEPOT_REMOVE, &[1, 1, 1, 1])
        .unwrap();
    assert_eq!(n.depot_count(), 0);
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(
        (o.kind, &o.key[1..5], o.value.len()),
        (MK_OUT_PERSIST, &[1u8, 1, 1, 1][..], 0)
    );
    n.persist_done(at(2_000), true).unwrap();
    // Removing again, or an id never held, is Ok and says nothing more.
    n.configure(at(2_000), MK_CFG_DEPOT_REMOVE, &[1, 1, 1, 1])
        .unwrap();
    n.configure(at(2_000), MK_CFG_DEPOT_REMOVE, &[7, 7, 7, 7])
        .unwrap();
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
    assert_eq!(
        n.configure(at(2_000), MK_CFG_DEPOT_REMOVE, &[1, 1, 1])
            .err(),
        Some(MK_ERR_INPUT)
    );
    // Its packets are no longer served.
    assert!(!n.on_rx(at(3_000), &sealed_grp(), 20, -90).unwrap());

    n.configure(at(4_000), MK_CFG_DEPOT_CHANNEL, &rec).unwrap();
    drain(&mut n, at(4_000));
    let second = read(&n, 0);
    assert_ne!(second.epoch, 0);
    assert_ne!(second.epoch, first, "a new epoch");
    assert_eq!(second.held, 0);
}

#[test]
fn a_restored_record_is_matched_by_depot_id() {
    let mut a = node();
    a.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[]),
    )
    .unwrap();
    a.start(at(0)).unwrap();
    let rec = a.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    let epoch = read(&a, 0).epoch;
    let mut b = node();
    b.restore(&node::record_key(&rec.key), &rec.value).unwrap();
    b.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[]),
    )
    .unwrap();
    b.start(at(0)).unwrap();
    // The restored epoch is kept: no new epoch, no persist.
    assert_eq!(read(&b, 0).epoch, epoch);
    // Removing it before it was configured deletes the stored record too.
    let mut c = node();
    c.restore(&node::record_key(&rec.key), &rec.value).unwrap();
    c.configure(at(0), MK_CFG_DEPOT_REMOVE, &[1, 1, 1, 1])
        .unwrap();
    let o = c.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!((o.kind, o.value.len()), (MK_OUT_PERSIST, 0));
}

#[test]
fn announcements_read_newest_eight_first() {
    let mut n = started();
    let a: &[u8] = &[0x41, 0xa1, 0xa2];
    n.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[a]),
    )
    .unwrap();
    drain(&mut n, at(0));
    assert!(
        n.next_deadline().is_some(),
        "armed once the epoch is durable"
    );
    // Idle announcements, two per round (zero-hop and the area path), for
    // far more than 8 of them.
    let mut now = 0u64;
    for _ in 0..40 {
        now = n
            .next_deadline()
            .expect("a quiet depot has a deadline")
            .max(now + 1);
        n.tick(at(now)).unwrap();
        drain(&mut n, at(now));
        while n.poll_transmit(at(now), MK_TX_MAX).unwrap().is_some() {}
    }
    let log = n.depot_announcements(0).unwrap();
    assert_eq!(log.len(), 8);
    assert!(log.windows(2).all(|w| w[0].depot_time >= w[1].depot_time));
    assert_eq!((log[0].kind, log[0].where_), (0, 1), "area path 1 last");
    assert_eq!((log[1].kind, log[1].where_), (0, 0), "zero-hop before it");
    assert!(n.depot_announcements(1).is_none());
}

#[test]
fn status_reports_log_space_and_running_time() {
    let mut n = started();
    assert_eq!(n.depot_summary().store_bytes, 0);
    n.configure(
        at(0),
        MK_CFG_DEPOT_CHANNEL,
        &record_for(SECRET, [1, 1, 1, 1], &[]),
    )
    .unwrap();
    drain(&mut n, at(0));
    n.on_rx(at(1_000), &sealed_grp(), 20, -90).unwrap();
    n.tick(at(5_000)).unwrap();
    let s = n.depot_summary();
    assert_eq!(s.store_bytes, 40 * 4096);
    assert!(s.store_used > 0);
    assert!(s.running_s >= 5);
}

// ---- the companion sub-protocol through the C entry points ----

/// A depot channel record with three 32-hop area paths: 185 bytes, so two
/// `CONFIGURE` parts at F = 173.
pub fn record_with_paths() -> Vec<u8> {
    let mut p = [0xABu8; 33];
    p[0] = 32;
    let r = record_for(SECRET, DEPOT.0, &[&p, &p, &p]);
    assert_eq!(r.len(), 185);
    r
}

pub const PASSWORD: &[u8] = b"correct horse";

/// The digest `DEPOT_CHANNEL` reports for [`record_with_paths`].
pub fn record_paths_digest() -> [u8; 4] {
    meshkeep_core::depot::Provisioning::from_bytes(&record_with_paths())
        .unwrap()
        .paths_digest()
}

fn ms(t: u64) -> mk_now {
    mk_now {
        mono_ms: t,
        unix_s: 0,
    }
}

/// The host's record store, as a firmware keeps it.
#[derive(Default)]
struct Records(Vec<([u8; MK_KEY_LEN], Vec<u8>)>);

#[derive(Debug)]
enum Item {
    Persist([u8; MK_KEY_LEN], Vec<u8>),
    Event(Vec<u8>),
}

impl Records {
    /// Answers every persist `ok`, keeping or deleting the record.
    unsafe fn drain(&mut self, c: *mut mk_core, t: u64) -> usize {
        let mut events = Vec::new();
        // SAFETY: `c` is the node.
        unsafe { self.drain_into(c, t, &mut events) }
    }

    /// Like [`Self::drain`], collecting every event too.
    unsafe fn drain_into(&mut self, c: *mut mk_core, t: u64, events: &mut Vec<Vec<u8>>) -> usize {
        let (mut kind, mut key, mut len) = (0u8, [0u8; MK_KEY_LEN], 0usize);
        let mut buf = [0u8; MK_RECORD_MAX];
        let mut n = 0;
        loop {
            // SAFETY: the buffers are valid for their lengths.
            let r = unsafe {
                mk_poll_output(
                    c,
                    &mut kind,
                    key.as_mut_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut len,
                )
            };
            assert!(r >= 0);
            if r == 0 {
                return n;
            }
            if kind == MK_OUT_EVENT {
                events.push(buf[..len].to_vec());
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            n += 1;
            self.0.retain(|(k, _)| *k != key);
            if len > 0 {
                self.0.push((key, buf[..len].to_vec()));
            }
            // SAFETY: `c` is the node.
            assert_eq!(unsafe { mk_persist_done(c, ms(t), true) }, MK_OK);
        }
    }

    fn get(&self, class: u8) -> Option<&Vec<u8>> {
        self.0.iter().find(|(k, _)| k[0] == class).map(|(_, v)| v)
    }

    /// Like [`Self::drain`], keeping the order and every item.
    unsafe fn drain_items(&mut self, c: *mut mk_core, t: u64) -> Vec<Item> {
        let mut items = Vec::new();
        let (mut kind, mut key, mut len) = (0u8, [0u8; MK_KEY_LEN], 0usize);
        let mut buf = [0u8; MK_RECORD_MAX];
        loop {
            // SAFETY: the buffers are valid for their lengths.
            let r = unsafe {
                mk_poll_output(
                    c,
                    &mut kind,
                    key.as_mut_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut len,
                )
            };
            assert!(r >= 0);
            if r == 0 {
                return items;
            }
            if kind == MK_OUT_EVENT {
                items.push(Item::Event(buf[..len].to_vec()));
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            let value = buf[..len].to_vec();
            self.0.retain(|(k, _)| *k != key);
            if !value.is_empty() {
                self.0.push((key, value.clone()));
            }
            items.push(Item::Persist(key, value));
            // SAFETY: `c` is the node.
            assert_eq!(unsafe { mk_persist_done(c, ms(t), true) }, MK_OK);
        }
    }

    /// Stored keys of the member classes for a channel hash, in store order.
    fn keys_for(&self, hash: u8) -> Vec<[u8; MK_KEY_LEN]> {
        self.0
            .iter()
            .filter(|(k, _)| matches!(k[0], 1..=3 | 8 | 9) && k[16] == hash)
            .map(|(k, _)| *k)
            .collect()
    }
}

fn role_platform(seed: &mut Xorshift, max_member_channels: u32) -> mk_platform {
    mk_platform {
        size: core::mem::size_of::<mk_platform>() as u32,
        ctx: (seed as *mut Xorshift).cast(),
        random: Some(c_random),
        alloc: Some(c_alloc),
        free: Some(c_free),
        heap_budget: 0,
        log: None,
        panic: Some(c_panic),
        store: core::ptr::null(),
        own_prefix: PREFIX,
        features: 0,
        realloc: None,
        max_channels: 0,
        ceiling: core::ptr::null(),
        max_member_channels,
        journal: core::ptr::null(),
        journal_nor: core::ptr::null(),
    }
}

fn invite_for(secret: [u8; 16]) -> alloc::string::String {
    invite_window_for(secret, 0, u32::MAX)
}

fn invite_window_for(secret: [u8; 16], valid_from: u32, valid_until: u32) -> alloc::string::String {
    Invite {
        version: 1,
        secret: ChannelSecret(secret),
        valid_from,
        valid_until,
        depots: heapless::Vec::from_slice(&[DEPOT]).unwrap(),
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Test").unwrap(),
        espnow_channel: None,
    }
    .to_text()
}

fn invite_text_with(
    secret: [u8; 16],
    version: u16,
    valid_from: u32,
    valid_until: u32,
    depots: &[DepotId],
) -> alloc::string::String {
    let mut ds = heapless::Vec::new();
    for d in depots {
        ds.push(*d).unwrap();
    }
    Invite {
        version,
        secret: ChannelSecret(secret),
        valid_from,
        valid_until,
        depots: ds,
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Test").unwrap(),
        espnow_channel: None,
    }
    .to_text()
}

fn invite_update_packet(
    secret: [u8; 16],
    version: u16,
    valid_until: u32,
    depots: &[DepotId],
    sequence: u32,
) -> Vec<u8> {
    let keys = MemberKeys::derive(&ChannelSecret(secret));
    let mut ds = heapless::Vec::new();
    for d in depots {
        ds.push(*d).unwrap();
    }
    let hdr = meshkeep_core::RecordHeader {
        version: 1,
        kind: 3,
        attempt: 0,
        sender_prefix: [0x91, 0x92, 0x93, 0x94],
        sender_epoch: 7,
        sequence,
        timestamp: 1_800_000_000,
    };
    let rec = meshkeep_core::record::build(
        &keys,
        &hdr,
        &meshkeep_core::Content::InviteUpdate(meshkeep_core::record::InviteUpdate {
            invite_version: version,
            valid_until,
            depots: ds,
        }),
    )
    .unwrap();
    let payload = channel::seal(&keys, &rec).unwrap();
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(1, &[0xAA]).unwrap(),
        payload,
    }
    .encode()
    .unwrap()
    .to_vec()
}

fn hash_of(secret: u8) -> u8 {
    meshkeep_core::channel_hash(&ChannelSecret([secret; 16]))
}

static LOG_LINES: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn c_log_lines(_: *mut c_void, _: u8, msg: *const core::ffi::c_char, len: usize) {
    // SAFETY: the library passes `len` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(msg.cast::<u8>(), len) }.to_vec();
    LOG_LINES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(bytes);
}

fn send_cmd(channel: Option<u8>, format: u8, text: &str) -> Vec<u8> {
    send_ref_cmd(channel, format, [0; 12], text)
}

fn send_ref_cmd(channel: Option<u8>, format: u8, reference: [u8; 12], text: &str) -> Vec<u8> {
    ApiCommand::Send {
        channel,
        reference,
        text,
    }
    .encode(format)
    .unwrap()
}

fn client_ref(install: u64, counter: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[..8].copy_from_slice(&install.to_be_bytes());
    r[8..].copy_from_slice(&counter.to_le_bytes());
    r
}

fn report_cmd(all: bool, channel: Option<u8>) -> Vec<u8> {
    ApiCommand::ReportState { all, channel }
        .encode(FORMAT_2)
        .unwrap()
}

fn remember_state(
    states: &mut Vec<(meshkeep_core::MessageId, OutboxState)>,
    id: meshkeep_core::MessageId,
    state: OutboxState,
) {
    if let Some(e) = states.iter_mut().find(|(i, _)| *i == id) {
        e.1 = state;
    } else {
        states.push((id, state));
    }
}

fn state_of(
    states: &[(meshkeep_core::MessageId, OutboxState)],
    id: meshkeep_core::MessageId,
) -> Option<OutboxState> {
    states.iter().find(|(i, _)| *i == id).map(|(_, s)| *s)
}

fn transmitted_cmd(handle: u32, format: u8) -> Vec<u8> {
    ApiCommand::Transmitted { handle }.encode(format).unwrap()
}

/// The next outbox transmit from `mk_poll_tx`, with its handle if any.
unsafe fn next_member_tx(c: *mut mk_core, t: u64) -> Option<(Vec<u8>, u8, Option<u32>)> {
    let mut buf = [0u8; MK_TX_MAX];
    let mut len = 0usize;
    let mut class = 0u8;
    // SAFETY: `c` is the node; buffers are valid.
    let r = unsafe { mk_poll_tx(c, ms(t), buf.as_mut_ptr(), buf.len(), &mut len, &mut class) };
    if r == 0 {
        return None;
    }
    assert_eq!(r, 1);
    let mut handle = 0u32;
    // SAFETY: `c` is the node.
    let has = unsafe { mk_last_tx_handle(c, &mut handle) };
    Some((buf[..len].to_vec(), class, (has == 1).then_some(handle)))
}

fn decode_event(bytes: &[u8]) -> ApiEvent {
    ApiEvent::decode(bytes)
        .unwrap()
        .unwrap_or_else(|| panic!("unknown event: {bytes:?}"))
}

/// Takes one output without answering a persist.
unsafe fn poll_one(c: *mut mk_core) -> Option<(u8, [u8; MK_KEY_LEN], Vec<u8>)> {
    let (mut kind, mut key, mut len) = (0u8, [0u8; MK_KEY_LEN], 0usize);
    let mut buf = [0u8; MK_RECORD_MAX];
    // SAFETY: `c` is the node; the buffers are valid.
    let r = unsafe {
        mk_poll_output(
            c,
            &mut kind,
            key.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    assert!(r >= 0);
    if r == 0 {
        return None;
    }
    Some((kind, key, buf[..len].to_vec()))
}

/// Sends a frame; returns the reply once every write is answered.
unsafe fn ask(
    c: *mut mk_core,
    recs: &mut Records,
    t: u64,
    client: u8,
    tr: u8,
    f: &[u8],
) -> Vec<u8> {
    // SAFETY: `c` is the node; the buffers are valid.
    unsafe { ask_now(c, recs, ms(t), client, tr, f) }
}

/// Sends a frame with a chosen `mk_now`; returns the reply once every write
/// is answered.
unsafe fn ask_now(
    c: *mut mk_core,
    recs: &mut Records,
    now: mk_now,
    client: u8,
    tr: u8,
    f: &[u8],
) -> Vec<u8> {
    // SAFETY: `c` is the node; the buffers are valid.
    unsafe {
        assert_eq!(mk_proto_rx(c, now, tr, client, f.as_ptr(), f.len()), 1);
        recs.drain(c, now.mono_ms);
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            now,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, tr, client, 0));
        buf[..len].to_vec()
    }
}

fn depot_platform(seed: &mut Xorshift, ops: &mk_storage_ops) -> mk_platform {
    mk_platform {
        size: core::mem::size_of::<mk_platform>() as u32,
        ctx: (seed as *mut Xorshift).cast(),
        random: Some(c_random),
        alloc: Some(c_alloc),
        free: Some(c_free),
        heap_budget: 0,
        log: None,
        panic: Some(c_panic),
        store: ops,
        own_prefix: PREFIX,
        features: MK_FEATURE_ESPNOW,
        realloc: None,
        max_channels: 0,
        ceiling: core::ptr::null(),
        max_member_channels: 0,
        journal: core::ptr::null(),
        journal_nor: core::ptr::null(),
    }
}

const OPS: mk_storage_ops = mk_storage_ops {
    ctx: core::ptr::null_mut(),
    block_size: 4096,
    block_count: 40,
    prog_size: 4,
    read: None,
    prog: None,
    erase: None,
    sync: None,
    blank: None,
};

#[test]
fn the_c_entry_points_claim_and_add_byte_for_byte() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0190_0000_0001);
    let platform = depot_platform(&mut seed, &OPS);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let rec = record_with_paths();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, 0x81, 173];
        assert_eq!(
            mk_proto_rx(c, ms(0), ser, 1, hello.as_ptr(), 8),
            MK_ERR_STATE
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(mk_proto_rx(c, ms(0), 4, 1, hello.as_ptr(), 8), MK_ERR_ARG);

        // The stock handshake is not Meshkeep.
        assert_eq!(mk_proto_rx(c, ms(0), ser, 1, [22u8, 3].as_ptr(), 2), 0);

        let mut want = alloc::vec![
            0x50,
            0x01,
            0x10,
            0x00,
            b'M',
            b'K',
            1,
            MK_ABI_MINOR as u8,
            0,
            0,
            0
        ];
        for v in meshkeep_core::proto::CORE_VERSION_NUMBERS {
            want.extend_from_slice(&v.to_le_bytes());
        }
        want.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x81, 0x00, 0x04, 0x02, 0, 0]);
        want.extend_from_slice(&[0; 12]);
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello), want);

        // No password, not unlocked, serial, 0 of 9 channels, running, no log
        // until the first channel, ESP-NOW on channel 1.
        let r = ask(c, &mut recs, 0, 1, ser, &[0xD0, 0x07, 0x11]);
        assert_eq!(
            r,
            [
                0x50, 0x07, 0x11, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1
            ]
        );

        let mut f = alloc::vec![0xD0, 0x09, 0x12, 0, 1];
        f.extend_from_slice(PASSWORD);
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &f), [0x50, 0x09, 0x12, 0]);
        assert_eq!(recs.get(MK_CLASS_PASSWORD).unwrap().len(), 50);

        let mut p0 = alloc::vec![0xD0, 0x04, 0x13, 0, 2, 1];
        p0.extend_from_slice(&rec[..167]);
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &p0), [0x50, 0x04, 0x13, 1, 0]);
        let mut p1 = alloc::vec![0xD0, 0x04, 0x13, 1, 2];
        p1.extend_from_slice(&rec[167..]);
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &p1), [0x50, 0x04, 0x13, 0]);
        let stored = recs.get(MK_CLASS_DEPOT_RECORD).unwrap();
        assert_eq!((stored[0], &stored[1..]), (1, &rec[..]));
        let epoch = recs.get(CLASS_DEPOT).unwrap();
        let e = [epoch[2], epoch[3]];

        let r = ask(c, &mut recs, 0, 1, ser, &[0xD0, 0x0A, 0x14, 0]);
        let mut want = alloc::vec![0x50, 0x0A, 0x14, 0, 1, rec[0]];
        want.extend_from_slice(&DEPOT.0);
        want.extend_from_slice(&e);
        want.extend_from_slice(&[0; 8]);
        want.push(3);
        want.extend_from_slice(&record_paths_digest());
        assert_eq!(r, want);

        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello)[3], 0);
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &[0xD0, 0x0A, 0x16, 0])[3], 7);

        // Settings over BLE after an unlock; they take effect at once.
        let ble = MK_TRANSPORT_BLE;
        let (mut on, mut ch) = (9u8, 9u8);
        assert_eq!(mk_depot_settings_read(c, &mut on, &mut ch), MK_OK);
        assert_eq!((on, ch), (1, 1));
        ask(c, &mut recs, 0, 2, ble, &hello);
        let mut u = alloc::vec![0xD0, 0x08, 0x20, 0, 1];
        u.extend_from_slice(PASSWORD);
        assert_eq!(ask(c, &mut recs, 0, 2, ble, &u)[3], 0);
        assert_eq!(
            ask(c, &mut recs, 0, 2, ble, &[0xD0, 0x0D, 0x21, 0, 6])[3],
            0
        );
        assert_eq!(mk_depot_settings_read(c, &mut on, &mut ch), MK_OK);
        assert_eq!((on, ch), (0, 6));
        assert_eq!(mk_proto_session_end(c, ble, 2), MK_OK);

        // A reboot: the records come back and the channel with them.
        let stored = core::mem::take(&mut recs.0);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(mk_depot_settings_read(c, &mut on, &mut ch), MK_OK);
        assert_eq!((on, ch), (0, 6));
        let mut d = mk_depot_channel::default();
        assert_eq!(mk_depot_channel_read(c, 0, &mut d), 1);
        // The RAM log draws a new epoch at each start until the flash store.
        assert_eq!(d.depot_id, DEPOT.0);
        let e = d.store_epoch.to_le_bytes();
        ask(c, &mut recs, 0, 3, ble, &hello);
        assert_eq!(ask(c, &mut recs, 0, 3, ble, &[0xD0, 0x07, 1])[4], 1);
        assert_eq!(ask(c, &mut recs, 0, 3, ble, &u)[3], 0);
        let r = ask(c, &mut recs, 0, 3, ble, &[0xD0, 0x0A, 0x22, 0]);
        assert_eq!(&r[4..12], &[1, rec[0], 0x11, 0x22, 0x33, 0x44, e[0], e[1]]);

        // DEPOT_RESET is serial only, and comes with the wipe flag.
        let wipe = [0xD0, 0x0B, 0x30, b'W', b'I', b'P', b'E'];
        assert_eq!(ask(c, &mut recs, 0, 3, ble, &wipe)[3], 9);
        ask(c, &mut recs, 0, 4, ser, &hello);
        assert_eq!(mk_proto_rx(c, ms(0), ser, 4, wipe.as_ptr(), 7), 1);
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        assert_eq!(
            mk_proto_poll(
                c,
                ms(0),
                &mut via,
                &mut who,
                buf.as_mut_ptr(),
                2,
                &mut len,
                &mut flags
            ),
            MK_ERR_BUFFER
        );
        assert_eq!(len, 4);
        assert_eq!(
            mk_proto_poll(
                c,
                ms(0),
                &mut via,
                &mut who,
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
                &mut flags
            ),
            1
        );
        assert_eq!(
            (via, who, flags, &buf[..len]),
            (ser, 4, MK_PROTO_WIPE, &[0x50, 0x0B, 0x30, 0][..])
        );
        assert_eq!(recs.drain(c, 0), 0);
    }
}

#[test]
fn a_failed_password_write_holds_the_reply_and_the_transmits() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0190_0000_0002);
    let platform = depot_platform(&mut seed, &OPS);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        let mut recs = Records::default();
        ask(
            c,
            &mut recs,
            0,
            1,
            ser,
            &[0xD0, 0x01, 1, b'M', b'K', 1, 0x81, 64],
        );
        let mut f = alloc::vec![0xD0, 0x09, 2, 0, 1];
        f.extend_from_slice(PASSWORD);
        assert_eq!(mk_proto_rx(c, ms(0), ser, 1, f.as_ptr(), f.len()), 1);
        let out = |key: &mut [u8; MK_KEY_LEN]| {
            let (mut kind, mut len) = (0u8, 0usize);
            let mut buf = [0u8; MK_RECORD_MAX];
            mk_poll_output(
                c,
                &mut kind,
                key.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        let mut frame = [0u8; MK_PROTO_FRAME_MAX];
        let poll = |t, frame: &mut [u8; MK_PROTO_FRAME_MAX]| {
            let (mut via, mut who, mut flags, mut len) = (0u8, 0u8, 0u8, 0usize);
            mk_proto_poll(
                c,
                ms(t),
                &mut via,
                &mut who,
                frame.as_mut_ptr(),
                frame.len(),
                &mut len,
                &mut flags,
            )
        };
        let mut key = [0u8; MK_KEY_LEN];
        assert_eq!(out(&mut key), 1);
        // Nothing else while the write is out, and no transmit.
        let mut tx = [0u8; MK_TX_MAX];
        let mut class = 0u8;
        let mut tl = 0usize;
        assert_eq!(
            mk_poll_tx(c, ms(0), tx.as_mut_ptr(), tx.len(), &mut tl, &mut class),
            0
        );
        assert_eq!(mk_persist_done(c, ms(0), false), MK_OK);
        assert_eq!(poll(0, &mut frame), 0);
        assert_eq!(mk_next_deadline(c), 1_000);
        assert_eq!(mk_tick(c, ms(1_000)), MK_OK);
        assert_eq!(out(&mut key), 1);
        assert_eq!(key[0], MK_CLASS_PASSWORD);
        assert_eq!(mk_persist_done(c, ms(1_000), true), MK_OK);
        assert_eq!(poll(1_000, &mut frame), 1);
        assert_eq!(&frame[..4], &[0x50, 0x09, 2, 0]);
    }
}

// ---- the depot log on a block device, through the C entry points ----

/// A block device in memory. Only synced data survives a power cut.
struct FakeDev {
    cur: Vec<u8>,
    dur: Vec<u8>,
    block: usize,
    progs: u32,
    syncs: u32,
    fail_reads: bool,
    fail_progs: bool,
    /// A card: erase does nothing, a program overwrites, blank is always true.
    card: bool,
}

impl FakeDev {
    fn new(blocks: usize, block: usize) -> Self {
        Self {
            cur: alloc::vec![0xff; blocks * block],
            dur: alloc::vec![0xff; blocks * block],
            block,
            progs: 0,
            syncs: 0,
            fail_reads: false,
            fail_progs: false,
            card: false,
        }
    }

    fn power_cut(&mut self) {
        self.cur = self.dur.clone();
    }

    fn ops(&mut self, with_callbacks: bool) -> mk_storage_ops {
        mk_storage_ops {
            ctx: (self as *mut FakeDev).cast(),
            block_size: self.block as u32,
            block_count: (self.cur.len() / self.block) as u32,
            prog_size: 4,
            read: with_callbacks.then_some(dev_read as _),
            prog: with_callbacks.then_some(dev_prog as _),
            erase: with_callbacks.then_some(dev_erase as _),
            sync: with_callbacks.then_some(dev_sync as _),
            blank: (with_callbacks && self.card).then_some(dev_blank as _),
        }
    }
}

unsafe extern "C" fn dev_read(ctx: *mut c_void, b: u32, off: u32, buf: *mut u8, len: usize) -> i32 {
    // SAFETY: the test passes a FakeDev; the library gives `len` writable bytes.
    let d = unsafe { &mut *(ctx as *mut FakeDev) };
    if d.fail_reads {
        return -1;
    }
    let at = b as usize * d.block + off as usize;
    unsafe { core::slice::from_raw_parts_mut(buf, len) }.copy_from_slice(&d.cur[at..at + len]);
    0
}

unsafe extern "C" fn dev_prog(
    ctx: *mut c_void,
    b: u32,
    off: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut FakeDev) };
    if d.fail_progs {
        return -1;
    }
    let at = b as usize * d.block + off as usize;
    let src = unsafe { core::slice::from_raw_parts(data, len) };
    // NOR rule: a program only clears bits. A card overwrites.
    for (o, s) in d.cur[at..at + len].iter_mut().zip(src) {
        *o = if d.card { *s } else { *o & *s };
    }
    d.progs += 1;
    0
}

unsafe extern "C" fn dev_erase(ctx: *mut c_void, b: u32) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut FakeDev) };
    if d.card {
        return 0;
    }
    let at = b as usize * d.block;
    let n = d.block;
    d.cur[at..at + n].fill(0xff);
    0
}

unsafe extern "C" fn dev_blank(_: *mut c_void, _: u32, _: u32, _: u32) -> i32 {
    1
}

unsafe extern "C" fn dev_sync(ctx: *mut c_void) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut FakeDev) };
    d.dur = d.cur.clone();
    d.syncs += 1;
    0
}

unsafe fn channel(c: *mut mk_core) -> mk_depot_channel {
    let mut d = mk_depot_channel::default();
    // SAFETY: `c` is the node.
    assert_eq!(unsafe { mk_depot_channel_read(c, 0, &mut d) }, 1);
    d
}

unsafe fn held(c: *mut mk_core) -> u32 {
    let mut st = mk_status {
        size: core::mem::size_of::<mk_status>() as u32,
        ..Default::default()
    };
    // SAFETY: `c` is the node.
    assert_eq!(unsafe { mk_status_read(c, &mut st) }, MK_OK);
    st.held_packets
}

#[test]
fn the_log_on_a_block_device_survives_a_reboot() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0227_0000_0001);
    let mut dev = FakeDev::new(16, 4096);
    let ops = dev.ops(true);
    let platform = depot_platform(&mut seed, &ops);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let grp = sealed_grp();
    let prov = provisioning();
    // SAFETY: valid platform, node and buffers throughout; the device
    // outlives every call.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let first = channel(c).store_epoch;
        assert_ne!(first, 0);
        assert_eq!(
            mk_rx(c, ms(1_000), grp.as_ptr(), grp.len(), 20, -90),
            MK_RX_TAKEN
        );
        assert_eq!(held(c), 1);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.store_bytes, 16 * 4096);
        assert!(st.store_used > 0);
        // The packet went to the device, not the heap.
        assert!(dev.progs > 0);

        // Power cut mid-run: only synced data is left.
        dev.power_cut();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(recs.drain(c, 0), 0, "same epoch: no new record");
        assert_eq!(channel(c).store_epoch, first);
        assert_eq!(held(c), 1);
        assert_eq!(channel(c).held_packets, 1);
        // The same packet again is a duplicate of the stored one.
        assert_eq!(
            mk_rx(c, ms(2_000), grp.as_ptr(), grp.len(), 20, -90),
            MK_RX_TAKEN
        );
        assert_eq!(held(c), 1);

        // A device that lost its log: a new epoch, and nothing held.
        let mut blank = FakeDev::new(16, 4096);
        let ops2 = blank.ops(true);
        let platform2 = depot_platform(&mut seed, &ops2);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform2, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(recs.drain(c, 0), 1, "new epoch record");
        assert_ne!(channel(c).store_epoch, first);
        assert_eq!(held(c), 0);
    }
    assert!(dev.syncs > 0);
}

#[test]
fn the_log_device_is_checked_at_init() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0227_0000_0002);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut dev = FakeDev::new(16, 4096);
    // SAFETY: valid platforms and device.
    unsafe {
        // Some callbacks but not all.
        let mut ops = dev.ops(true);
        ops.erase = None;
        let p = depot_platform(&mut seed, &ops);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_ARG);
        // A device that cannot be read.
        dev.fail_reads = true;
        let ops = dev.ops(true);
        let p = depot_platform(&mut seed, &ops);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_STORAGE);
        dev.fail_reads = false;
        // Too few blocks for a log.
        let mut small = FakeDev::new(4, 4096);
        let ops = small.ops(true);
        let p = depot_platform(&mut seed, &ops);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_ARG);
        // An index that could outgrow the budget: a flat 1 byte in 256 of the
        // log would pass this, the minimum-record worst case does not.
        let mut big = FakeDev::new(16, 4096);
        let ops = big.ops(true);
        let mut p = depot_platform(&mut seed, &ops);
        p.heap_budget = 8 * 1024;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_ARG);
        p.heap_budget = 64 * 1024;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_OK);
        // `max_channels` shrinks the bound: a budget that refuses nine
        // channels takes one.
        let geo = meshkeep_core::depot::blockstore::Geometry {
            block_size: 4096,
            block_count: 16,
            prog_size: 4,
        };
        let one = meshkeep_core::depot::blockstore::index_bound(geo, 1) as usize;
        let nine = meshkeep_core::depot::blockstore::index_bound(geo, 9) as usize;
        assert!(one < nine);
        let mut p = depot_platform(&mut seed, &ops);
        p.heap_budget = one + nine;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_ARG);
        p.max_channels = 1;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_OK);
        // A RAM log (no callbacks) whose quarter of the budget is below the
        // smallest log.
        let mut ram = FakeDev::new(64, 4096);
        let ops = ram.ops(false);
        let mut p = depot_platform(&mut seed, &ops);
        p.heap_budget = 64 * 1024;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_ARG);
        p.heap_budget = 128 * 1024;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_OK);
    }
}

#[test]
fn init_refuses_a_channel_limit_below_the_stores_channels() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0227_0000_0004);
    let mut dev = FakeDev::new(16, 4096);
    let ops = dev.ops(true);
    let mut platform = depot_platform(&mut seed, &ops);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let first = provisioning();
    let second = record_for([8; 16], [0x55; 4], &[]);
    // SAFETY: valid platform, node and device throughout; the device
    // outlives every call.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_DEPOT_CHANNEL, first.as_ptr(), first.len()),
            MK_OK
        );
        assert_eq!(
            mk_configure(
                c,
                ms(0),
                MK_CFG_DEPOT_CHANNEL,
                second.as_ptr(),
                second.len()
            ),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        dev.power_cut();
        platform.max_channels = 1;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_ERR_ARG);
        platform.max_channels = 2;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
    }
}

#[test]
fn a_card_log_is_not_opened_or_evicted_by_restarts_alone() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0227_0000_0003);
    let mut dev = FakeDev::new(16, 65536);
    dev.card = true;
    // A used card: junk, not 0xFF.
    dev.cur.fill(0x5a);
    dev.dur.fill(0x5a);
    let ops = dev.ops(true);
    assert!(ops.blank.is_some());
    let platform = depot_platform(&mut seed, &ops);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let grp = sealed_grp();
    let prov = provisioning();
    let mut used = Vec::new();
    // SAFETY: valid platform, node and buffers; the device outlives the calls.
    unsafe {
        for boot in 0..40 {
            assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
            for (k, v) in &recs.0 {
                assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
            }
            assert_eq!(
                mk_configure(c, ms(0), MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
                MK_OK
            );
            assert_eq!(mk_start(c, ms(0)), MK_OK);
            recs.drain(c, 0);
            if boot == 0 {
                assert_eq!(
                    mk_rx(c, ms(1_000), grp.as_ptr(), grp.len(), 20, -90),
                    MK_RX_TAKEN
                );
            }
            // Run until the depot transmits, which raises its send ceiling.
            let mut now = 0;
            let mut sent = false;
            for _ in 0..200 {
                let d = mk_next_deadline(c);
                assert_ne!(d, MK_NO_DEADLINE);
                now = now.max(d);
                assert_eq!(mk_tick(c, ms(now)), MK_OK);
                recs.drain(c, now);
                let (mut tx, mut len, mut class) = ([0u8; MK_TX_MAX], 0usize, 0u8);
                if mk_poll_tx(c, ms(now), tx.as_mut_ptr(), tx.len(), &mut len, &mut class) == 1 {
                    sent = true;
                    break;
                }
                now += 1;
            }
            assert!(sent);
            let mut st = mk_status {
                size: core::mem::size_of::<mk_status>() as u32,
                ..Default::default()
            };
            assert_eq!(mk_status_read(c, &mut st), MK_OK);
            used.push(st.store_used);
            assert_eq!(st.held_packets, 1, "boot {boot}");
            dev.power_cut();
        }
    }
    // Restarts alone never opened another segment.
    assert!(used.iter().all(|u| *u == used[0]), "{used:?}");
}

mod platform_realloc {
    use super::*;
    use core::alloc::{GlobalAlloc, Layout};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static REALLOCS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn h_alloc(_: *mut c_void, size: usize, align: usize) -> *mut c_void {
        unsafe { std::alloc::alloc(Layout::from_size_align(size, align).unwrap()).cast() }
    }
    unsafe extern "C" fn h_free(_: *mut c_void, p: *mut c_void, size: usize, align: usize) {
        unsafe { std::alloc::dealloc(p.cast(), Layout::from_size_align(size, align).unwrap()) }
    }
    unsafe extern "C" fn h_realloc(
        _: *mut c_void,
        p: *mut c_void,
        old: usize,
        align: usize,
        new: usize,
    ) -> *mut c_void {
        REALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe {
            std::alloc::realloc(p.cast(), Layout::from_size_align(old, align).unwrap(), new).cast()
        }
    }

    fn hooks(realloc: Option<crate::rt::ReallocFn>) -> crate::rt::Hooks {
        crate::rt::Hooks {
            ctx: core::ptr::null_mut(),
            random: None,
            alloc: Some(h_alloc),
            free: Some(h_free),
            realloc,
            log: None,
            panic: None,
        }
    }

    #[test]
    fn realloc_goes_to_the_platform_and_is_counted_against_the_budget() {
        let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
        crate::rt::set_hooks(hooks(Some(h_realloc)), 1000);
        let a = crate::rt::PlatformAlloc;
        let l = Layout::from_size_align(400, 4).unwrap();
        unsafe {
            let p = a.alloc(l);
            assert!(!p.is_null());
            p.write_bytes(7, 400);
            let before = REALLOCS.load(Ordering::Relaxed);
            let q = a.realloc(p, l, 800);
            assert!(!q.is_null());
            assert_eq!(REALLOCS.load(Ordering::Relaxed), before + 1);
            assert_eq!(*q.add(399), 7);
            assert_eq!(crate::rt::heap().0, 800);
            // Past the budget fails and leaves the allocation valid.
            let l8 = Layout::from_size_align(800, 4).unwrap();
            assert!(a.realloc(q, l8, 1001).is_null());
            assert_eq!(crate::rt::heap().0, 800);
            // Shrinking releases budget.
            let r = a.realloc(q, l8, 200);
            assert_eq!(crate::rt::heap().0, 200);
            a.dealloc(r, Layout::from_size_align(200, 4).unwrap());
            assert_eq!(crate::rt::heap().0, 0);
        }
    }

    #[test]
    fn without_a_realloc_hook_it_allocates_copies_and_frees() {
        let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
        crate::rt::set_hooks(hooks(None), 0);
        let a = crate::rt::PlatformAlloc;
        let l = Layout::from_size_align(64, 4).unwrap();
        unsafe {
            let p = a.alloc(l);
            p.write_bytes(9, 64);
            let q = a.realloc(p, l, 128);
            assert_eq!(*q.add(63), 9);
            assert_eq!(crate::rt::heap().0, 128);
            a.dealloc(q, Layout::from_size_align(128, 4).unwrap());
            assert_eq!(crate::rt::heap().0, 0);
        }
    }
}

/// What the platform's keyed ceiling copies were asked.
#[derive(Default)]
struct Ceilings {
    time_reads: u32,
    saves: Vec<(u32, u8, u8, u16, u32)>,
}

unsafe extern "C" fn ceil_time(ctx: *mut c_void) -> u32 {
    // SAFETY: the test passes a pointer to its `Ceilings`.
    unsafe { &mut *(ctx as *mut Ceilings) }.time_reads += 1;
    0
}

unsafe extern "C" fn ceil_send(_: *mut c_void, _: u8, _: u16) -> u32 {
    0
}

unsafe extern "C" fn ceil_save(
    ctx: *mut c_void,
    t: u32,
    has: u8,
    slot: u8,
    epoch: u16,
    v: u32,
) -> i32 {
    // SAFETY: the test passes a pointer to its `Ceilings`.
    unsafe { &mut *(ctx as *mut Ceilings) }
        .saves
        .push((t, has, slot, epoch, v));
    0
}

#[test]
fn a_block_device_depot_uses_the_platforms_ceiling_copies() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0272_0000_0001);
    let mut dev = FakeDev::new(16, 4096);
    dev.card = true;
    let ops = dev.ops(true);
    let mut seen = Ceilings::default();
    let ceil = mk_ceiling_ops {
        ctx: (&mut seen as *mut Ceilings).cast(),
        time: Some(ceil_time),
        send: Some(ceil_send),
        save: Some(ceil_save),
    };
    let mut platform = depot_platform(&mut seed, &ops);
    platform.ceiling = &ceil;
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let grp = sealed_grp();
    let prov = provisioning();
    // SAFETY: valid platform, node and buffers throughout; the device and
    // the ceiling state outlive every call.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert!(seen.time_reads > 0, "the saved ceiling is read at open");
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_rx(c, ms(1_000), grp.as_ptr(), grp.len(), 20, -90),
            MK_RX_TAKEN
        );
        assert!(!seen.saves.is_empty(), "a raise is saved to the copies");
        // Some callbacks but not all.
        let mut half = mk_ceiling_ops { ..ceil };
        half.save = None;
        platform.ceiling = &half;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_ERR_ARG);
    }
}

// ---- several member channels (ABI 0.9, spec #311) ----

#[test]
fn two_member_channels_keep_records_apart_and_restore_their_states() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0001);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let invite_c = invite_for([9; 16]);
    // Same channel hash as [7; 16], different secret (D2).
    let clash_bytes = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0xc0];
    let invite_clash = invite_for(clash_bytes);
    let ha = hash_of(7);
    let hb = hash_of(8);
    assert_ne!(ha, hb);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        let five = role_platform(&mut seed, 5);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &five, &mut c), MK_ERR_ARG);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
            MK_OK
        );
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
            MK_OK
        );
        assert_eq!(
            mk_configure(
                c,
                ms(0),
                MK_CFG_INVITE,
                invite_clash.as_ptr(),
                invite_clash.len()
            ),
            MK_ERR_FULL
        );
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_c.as_ptr(), invite_c.len()),
            MK_ERR_FULL
        );
        // The same secret updates a held channel without taking a slot.
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 0, &mut events);
        let stream_keys: Vec<[u8; MK_KEY_LEN]> = recs
            .0
            .iter()
            .filter(|(k, _)| k[0] == 1)
            .map(|(k, _)| *k)
            .collect();
        assert!(stream_keys.iter().any(|k| k[16] == ha));
        assert!(stream_keys.iter().any(|k| k[16] == hb));
        assert!(
            recs.0
                .iter()
                .filter(|(k, _)| (1..=3).contains(&k[0]))
                .all(|(k, _)| k[16] == ha || k[16] == hb)
        );

        // Two sends on A, one on B: distinct stream positions and states.
        let mut ids_a = Vec::new();
        for (i, text) in ["alpha", "bravo"].iter().enumerate() {
            let t = 1_000 + i as u64;
            let cmd = send_cmd(Some(ha), FORMAT_2, text);
            assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
            let mut ev = Vec::new();
            recs.drain_into(c, t, &mut ev);
            for e in &ev {
                assert_eq!(e[0], FORMAT_2);
                match decode_event(e) {
                    ApiEvent::Queued {
                        channel,
                        id,
                        reference,
                        ..
                    } => {
                        assert_eq!((channel, reference), (Some(ha), [0; 12]));
                        ids_a.push(id);
                    }
                    ApiEvent::State { channel, id, state } => {
                        assert_eq!(channel, Some(ha));
                        assert_eq!(state, OutboxState::Queued);
                        assert!(ids_a.contains(&id));
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(ids_a.len(), 2);
        assert_eq!(ids_a[1].sequence, ids_a[0].sequence + 1);

        let cmd_b = send_cmd(Some(hb), FORMAT_2, "beta");
        assert_eq!(mk_command(c, ms(1_002), cmd_b.as_ptr(), cmd_b.len()), MK_OK);
        let mut ev_b = Vec::new();
        recs.drain_into(c, 1_002, &mut ev_b);
        let mut id_b = None;
        for e in &ev_b {
            assert_eq!(e[0], FORMAT_2);
            match decode_event(e) {
                ApiEvent::Queued { channel, id, .. } => {
                    assert_eq!(channel, Some(hb));
                    id_b = Some(id);
                }
                ApiEvent::State { channel, id, state } => {
                    assert_eq!(channel, Some(hb));
                    assert_eq!(state, OutboxState::Queued);
                    if id_b.is_none() {
                        id_b = Some(id);
                    }
                }
                _ => {}
            }
        }
        let id_b = id_b.expect("queued on B");
        assert!(!ids_a.contains(&id_b));

        // Report B's flood transmitted so B shows Sent while A stays Queued.
        let mut handle_b = None;
        for _ in 0..3 {
            let (raw, class, handle) = next_member_tx(c, 1_003).expect("member transmit");
            assert_eq!(class, MK_TX_MEMBER);
            assert_eq!(RawPacket::decode(&raw).unwrap().payload_type, PT_GRP_DATA);
            let h = handle.expect("flood handle");
            if h >> 30 == 1 {
                handle_b = Some(h);
                break;
            }
        }
        let handle_b = handle_b.expect("B's handle");
        let trans = transmitted_cmd(handle_b, FORMAT_2);
        assert_eq!(mk_command(c, ms(1_004), trans.as_ptr(), trans.len()), MK_OK);
        let mut ev_trans = Vec::new();
        recs.drain_into(c, 1_004, &mut ev_trans);
        let mut b_sent = false;
        for e in &ev_trans {
            assert_eq!(e[0], FORMAT_2);
            if let ApiEvent::State { channel, id, state } = decode_event(e) {
                assert!(
                    !(state == OutboxState::Sent && channel == Some(ha) && ids_a.contains(&id))
                );
                if channel == Some(hb) && id == id_b && state == OutboxState::Sent {
                    b_sent = true;
                }
            }
        }
        assert!(b_sent, "B moved to Sent");

        for cls in 1..=3u8 {
            let a: Vec<[u8; MK_KEY_LEN]> = recs
                .0
                .iter()
                .filter(|(k, _)| k[0] == cls && k[16] == ha)
                .map(|(k, _)| *k)
                .collect();
            let b: Vec<[u8; MK_KEY_LEN]> = recs
                .0
                .iter()
                .filter(|(k, _)| k[0] == cls && k[16] == hb)
                .map(|(k, _)| *k)
                .collect();
            assert!(a.iter().all(|k| !b.contains(k)));
        }
        assert!(recs.0.iter().any(|(k, _)| k[0] == 2 && k[16] == ha));
        assert!(recs.0.iter().any(|(k, _)| k[0] == 2 && k[16] == hb));

        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 3, "outbox messages sum the channels");
        assert_eq!(st.roles, 1);
        assert_eq!(
            st.capabilities & (MK_CAP_OUTBOX | MK_CAP_MEMBER_SYNC),
            MK_CAP_OUTBOX | MK_CAP_MEMBER_SYNC
        );

        // A reboot from both sets of records, both orderings.
        let stored = recs.0.clone();
        for after_invites in [false, true] {
            assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
            recs.0.clear();
            if after_invites {
                assert_eq!(
                    mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
                    MK_OK
                );
                assert_eq!(
                    mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
                    MK_OK
                );
                for (k, v) in &stored {
                    assert_eq!(
                        mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()),
                        MK_OK,
                        "restore key {k:02x?}"
                    );
                }
            } else {
                for (k, v) in &stored {
                    assert_eq!(
                        mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()),
                        MK_OK,
                        "restore key {k:02x?}"
                    );
                }
                assert_eq!(
                    mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
                    MK_OK
                );
                assert_eq!(
                    mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
                    MK_OK
                );
            }
            assert_eq!(
                mk_configure(c, ms(0), MK_CFG_INVITE, invite_c.as_ptr(), invite_c.len()),
                MK_ERR_FULL
            );
            assert_eq!(mk_start(c, ms(0)), MK_OK);
            let mut ev2 = Vec::new();
            recs.drain_into(c, 0, &mut ev2);
            let mut st2 = mk_status {
                size: core::mem::size_of::<mk_status>() as u32,
                ..Default::default()
            };
            assert_eq!(mk_status_read(c, &mut st2), MK_OK);
            assert_eq!(st2.outbox_messages, 3);
            let mut states2 = Vec::new();
            for e in &ev2 {
                assert_eq!(e[0], FORMAT_2);
                if let ApiEvent::State { channel, id, state } = decode_event(e)
                    && (channel == Some(ha) || channel == Some(hb))
                {
                    states2.push((channel.unwrap(), id, state));
                }
            }
            for id in &ids_a {
                assert!(
                    states2.contains(&(ha, *id, OutboxState::Queued)),
                    "{after_invites}: {states2:?}"
                );
            }
            assert!(
                states2.contains(&(hb, id_b, OutboxState::Sent)),
                "{after_invites}: {states2:?}"
            );

            // Each channel's next send continues its own stream.
            let cmd_na = send_cmd(Some(ha), FORMAT_2, "charlie");
            assert_eq!(
                mk_command(c, ms(5_000), cmd_na.as_ptr(), cmd_na.len()),
                MK_OK
            );
            let mut ev_na = Vec::new();
            recs.drain_into(c, 5_000, &mut ev_na);
            let id_na = ev_na
                .iter()
                .find_map(|e| match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == ha => Some(id),
                    _ => None,
                })
                .expect("queued on A after reboot");
            assert_eq!(id_na.sequence, ids_a[1].sequence + 1);
            assert_eq!(id_na.sender_epoch, ids_a[1].sender_epoch);

            let cmd_nb = send_cmd(Some(hb), FORMAT_2, "delta");
            assert_eq!(
                mk_command(c, ms(5_001), cmd_nb.as_ptr(), cmd_nb.len()),
                MK_OK
            );
            let mut ev_nb = Vec::new();
            recs.drain_into(c, 5_001, &mut ev_nb);
            let id_nb = ev_nb
                .iter()
                .find_map(|e| match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == hb => Some(id),
                    _ => None,
                })
                .expect("queued on B after reboot");
            assert_eq!(id_nb.sequence, id_b.sequence + 1);
            assert_eq!(id_nb.sender_epoch, id_b.sender_epoch);
        }
    }
}

#[test]
fn max_member_channels_zero_emits_format_1_events_byte_for_byte() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0002);
    let platform = role_platform(&mut seed, 0);
    let invite = invite_for([7; 16]);
    let now = mk_now {
        mono_ms: 1_000,
        unix_s: 1_800_000_000,
    };
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let cmd = send_cmd(None, FORMAT_1, "hello");
        assert_eq!(mk_command(c, now, cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        for e in &events {
            assert_eq!(e[0], MK_FORMAT, "{e:02x?}");
        }
        let queued = events
            .iter()
            .find(|e| e[0] == MK_FORMAT && e[1] == MK_EV_QUEUED)
            .expect("a format 1 queued event");
        // Captured from the ABI 0.8 node at origin/main with this seed.
        assert_eq!(
            queued.as_slice(),
            [
                0x81, 0x01, 0xa1, 0xb2, 0xc3, 0xd4, 0x12, 0x52, 0x00, 0x00, 0x00, 0x00, 0xb4, 0x6e,
                0x5c, 0xda, 0x09, 0xff, 0x0e, 0xf5, 0x00, 0xd2, 0x49, 0x6b, b'h', b'e', b'l', b'l',
                b'o'
            ]
        );
        let state = events
            .iter()
            .find(|e| e[0] == MK_FORMAT && e[1] == MK_EV_STATE)
            .expect("a format 1 state event");
        assert_eq!(
            state.as_slice(),
            [
                0x81, 0x02, 0xa1, 0xb2, 0xc3, 0xd4, 0x12, 0x52, 0x00, 0x00, 0x00, 0x00, 0xb4, 0x6e,
                0x5c, 0xda, 0x09, 0xff, 0x0e, 0xf5, 0x00, 0x00
            ]
        );
    }

    // Depot state events stay format 1 too.
    let mut seed_dep = Xorshift(0x5eed_0311_0000_0003);
    let mut dev = FakeDev::new(16, 4096);
    let ops = dev.ops(true);
    let mut dep_platform = depot_platform(&mut seed_dep, &ops);
    dep_platform.max_member_channels = 0;
    let prov = provisioning();
    let grp = sealed_grp();
    let mut c2: *mut mk_core = core::ptr::null_mut();
    let mut recs2 = Records::default();
    // SAFETY: valid platform, node, device and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &dep_platform, &mut c2), MK_OK);
        assert_eq!(
            mk_configure(c2, ms(0), MK_CFG_DEPOT_CHANNEL, prov.as_ptr(), prov.len()),
            MK_OK
        );
        assert_eq!(mk_start(c2, ms(0)), MK_OK);
        recs2.drain(c2, 0);
        dev.fail_progs = true;
        assert_eq!(
            mk_rx(
                c2,
                mk_now {
                    mono_ms: 1_000,
                    unix_s: 0
                },
                grp.as_ptr(),
                grp.len(),
                20,
                -90
            ),
            MK_RX_TAKEN
        );
        let mut events = Vec::new();
        recs2.drain_into(c2, 1_000, &mut events);
        let want = [MK_FORMAT, MK_EV_DEPOT_STATE, hash_of(7), 2];
        assert!(events.iter().any(|e| e[..] == want), "{events:02x?}");
    }
}

#[test]
fn format_2_send_routes_and_floods_with_the_channels_hash() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0004);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
            MK_OK
        );
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);

        for (hash, secret, text, slot, t) in [
            (ha, 7u8, "alpha", 0u32, 1_000u64),
            (hb, 8u8, "beta", 1u32, 1_001u64),
        ] {
            let cmd = send_cmd(Some(hash), FORMAT_2, text);
            assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
            let mut events = Vec::new();
            recs.drain_into(c, t, &mut events);
            assert!(!events.is_empty());
            for e in &events {
                assert_eq!(e[0], FORMAT_2, "{e:02x?}");
            }
            assert!(events.iter().any(|e| {
                matches!(
                    decode_event(e),
                    ApiEvent::Queued { channel: Some(ch), .. } if ch == hash
                )
            }));
            assert!(events.iter().any(|e| {
                matches!(
                    decode_event(e),
                    ApiEvent::State { channel: Some(ch), .. } if ch == hash
                )
            }));
            let (raw, class, handle) = next_member_tx(c, t).expect("the flood");
            assert_eq!(class, MK_TX_MEMBER);
            assert_eq!(handle.unwrap() >> 30, slot);
            let pkt = RawPacket::decode(&raw).unwrap();
            assert_eq!(pkt.payload_type, PT_GRP_DATA);
            assert_eq!(pkt.route, Route::Flood);
            assert_eq!(pkt.payload[0], hash);
            let keys = MemberKeys::derive(&ChannelSecret([secret; 16]));
            assert!(channel::open(&keys, &pkt.payload).is_ok());
        }

        // An unknown channel in format 2 is refused.
        let bad = send_cmd(Some(0x55), FORMAT_2, "nope");
        assert_eq!(
            mk_command(c, ms(2_000), bad.as_ptr(), bad.len()),
            MK_ERR_INPUT
        );
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 2);
    }
}

#[test]
fn format_1_send_works_with_one_channel_and_is_refused_with_two() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0005);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let cmd = send_cmd(None, FORMAT_1, "one");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        assert!(events.iter().any(|e| {
            matches!(
                decode_event(e),
                ApiEvent::Queued { channel: Some(ch), .. } if ch == ha
            )
        }));
        let (raw, _, _) = next_member_tx(c, 1_000).expect("the flood");
        let pkt = RawPacket::decode(&raw).unwrap();
        assert_eq!(pkt.payload[0], ha);

        assert_eq!(
            mk_configure(
                c,
                ms(2_000),
                MK_CFG_INVITE,
                invite_b.as_ptr(),
                invite_b.len()
            ),
            MK_OK
        );
        recs.drain(c, 2_000);
        let refused = send_cmd(None, FORMAT_1, "two");
        assert_eq!(
            mk_command(c, ms(3_000), refused.as_ptr(), refused.len()),
            MK_ERR_INPUT
        );
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
    }
}

#[test]
fn transmitted_command_moves_only_the_right_member_message_to_sent() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0006);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
            MK_OK
        );
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);

        let cmd_a = send_cmd(Some(ha), FORMAT_2, "alpha");
        assert_eq!(mk_command(c, ms(1_000), cmd_a.as_ptr(), cmd_a.len()), MK_OK);
        let mut ev_a = Vec::new();
        recs.drain_into(c, 1_000, &mut ev_a);
        let id_a = ev_a
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued A");

        let cmd_b = send_cmd(Some(hb), FORMAT_2, "beta");
        assert_eq!(mk_command(c, ms(1_001), cmd_b.as_ptr(), cmd_b.len()), MK_OK);
        let mut ev_b = Vec::new();
        recs.drain_into(c, 1_001, &mut ev_b);
        let id_b = ev_b
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == hb => Some(id),
                _ => None,
            })
            .expect("queued B");

        // Both floods go out; round-robin takes A then B.
        let (raw_a, class_a, handle_a) = next_member_tx(c, 1_100).expect("A flood");
        let (raw_b, class_b, handle_b) = next_member_tx(c, 1_100).expect("B flood");
        assert_eq!((class_a, class_b), (MK_TX_MEMBER, MK_TX_MEMBER));
        assert_eq!(raw_a[0] >> 2 & 0x0f, PT_GRP_DATA);
        assert_eq!(raw_b[0] >> 2 & 0x0f, PT_GRP_DATA);
        let handle_a = handle_a.expect("handle A");
        let handle_b = handle_b.expect("handle B");
        assert_eq!(handle_a >> 30, 0);
        assert_eq!(handle_b >> 30, 1);

        let trans = transmitted_cmd(handle_b, FORMAT_2);
        assert_eq!(mk_command(c, ms(1_200), trans.as_ptr(), trans.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_200, &mut events);
        let mut sent_b = false;
        for e in &events {
            assert_eq!(e[0], FORMAT_2);
            if let ApiEvent::State { channel, id, state } = decode_event(e) {
                if channel == Some(hb) && id == id_b && state == OutboxState::Sent {
                    sent_b = true;
                }
                assert!(
                    !(channel == Some(ha) && id == id_a && state == OutboxState::Sent),
                    "message A must not move to Sent"
                );
            }
        }
        assert!(sent_b, "message B moved to Sent");

        // A slot past the last member is refused.
        for slot in [2u32, 3u32] {
            let past = transmitted_cmd(slot << 30, FORMAT_2);
            assert_eq!(
                mk_command(c, ms(1_300), past.as_ptr(), past.len()),
                MK_ERR_INPUT
            );
        }
    }
}

#[test]
fn member_role_reports_format_2_in_hello_and_status() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0008);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.command_version, MK_FORMAT_2);
        assert_eq!(st.roles, 1);

        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, MK_FORMAT_2, 173];
        let r = ask(c, &mut recs, 0, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!(r.len(), 44);
        let caps = u64::from_le_bytes(r[17..25].try_into().unwrap());
        assert_eq!(
            caps & (MK_CAP_OUTBOX | MK_CAP_MEMBER_SYNC),
            MK_CAP_OUTBOX | MK_CAP_MEMBER_SYNC
        );
        assert_eq!(r[25], MK_FORMAT_2);
        assert_eq!(r[26], MK_FORMAT_2);
        assert_eq!(r[29] & 1, 1, "member role");
    }
}

#[test]
fn member_transmits_round_robin_across_channels() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0009);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_a.as_ptr(), invite_a.len()),
            MK_OK
        );
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        for (ch, text, t) in [(ha, "a1", 1_000u64), (ha, "a2", 1_001), (hb, "b1", 1_002)] {
            let cmd = send_cmd(Some(ch), FORMAT_2, text);
            assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
            let mut events = Vec::new();
            recs.drain_into(c, t, &mut events);
        }
        let mut slots = Vec::new();
        for _ in 0..3 {
            let (raw, class, handle) = next_member_tx(c, 1_100).expect("a member transmit");
            assert_eq!(class, MK_TX_MEMBER);
            assert_eq!(RawPacket::decode(&raw).unwrap().payload_type, PT_GRP_DATA);
            slots.push(handle.expect("handle") >> 30);
        }
        assert_eq!(slots, [0, 1, 0]);
        assert!(next_member_tx(c, 1_100).is_none());
    }
}

#[test]
fn after_restart_a_waiting_message_resends_zero_hop() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0311_0000_0007);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "stuck");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        let (raw, _, handle) = next_member_tx(c, 1_000).expect("the flood");
        let pkt = RawPacket::decode(&raw).unwrap();
        assert_eq!(pkt.route, Route::Flood);
        let handle = handle.expect("flood handle");
        let trans = transmitted_cmd(handle, FORMAT_2);
        assert_eq!(mk_command(c, ms(1_100), trans.as_ptr(), trans.len()), MK_OK);
        recs.drain(c, 1_100);
        // CHECK0 with no path puts the message in WAITING.
        let t_wait = 1_100 + 180_000;
        assert_eq!(mk_tick(c, ms(t_wait)), MK_OK);
        let mut ev_wait = Vec::new();
        recs.drain_into(c, t_wait, &mut ev_wait);
        assert!(ev_wait.iter().any(|e| matches!(
            decode_event(e),
            ApiEvent::State {
                state: OutboxState::Waiting,
                ..
            }
        )));

        // Reboot from the records.
        let stored = recs.0.clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        recs.0.clear();
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);

        // Run the fake clock to the first zero-hop resend.
        let mut now = 0u64;
        let mut zero_hop = None;
        for _ in 0..200 {
            let d = mk_next_deadline(c);
            if d == MK_NO_DEADLINE {
                break;
            }
            now = now.max(d);
            assert_eq!(mk_tick(c, ms(now)), MK_OK);
            recs.drain(c, now);
            while let Some((raw, class, _)) = next_member_tx(c, now) {
                assert_eq!(class, MK_TX_MEMBER);
                let p = RawPacket::decode(&raw).unwrap();
                if p.payload_type == PT_GRP_DATA && p.route == Route::Direct && p.path.hops() == 0 {
                    zero_hop = Some((raw, p));
                    break;
                }
            }
            if zero_hop.is_some() {
                break;
            }
        }
        let (_, p) = zero_hop.expect("a zero-hop resend after the reboot");
        assert_eq!(p.payload[0], ha);
    }
}

// ---- companion protocol: STATUS, SET_CLOCK and the Meshkeep clock (S08) ----

/// The HELLO reply's clock byte: header 4, then 27 body bytes before clock.
fn hello_clock(r: &[u8]) -> u8 {
    assert_eq!((r[0], r[1], r[3]), (0x50, 0x01, 0));
    r[31]
}

#[test]
fn status_body_is_byte_for_byte_against_known_counters() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0001);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);

        // One ignored packet, one taken packet, one command error, one queued
        // message. Member only: the depot fields stay zero.
        let bad = [0u8];
        assert_eq!(mk_rx(c, ms(1), bad.as_ptr(), 1, 0, 0), MK_RX_IGNORED);
        let grp = sealed_grp();
        assert_eq!(
            mk_rx(c, ms(2), grp.as_ptr(), grp.len(), 20, -90),
            MK_RX_TAKEN
        );
        let mut events = Vec::new();
        recs.drain_into(c, 2, &mut events);
        let unknown = send_cmd(Some(0x55), FORMAT_2, "nope");
        assert_eq!(
            mk_command(c, ms(3), unknown.as_ptr(), unknown.len()),
            MK_ERR_INPUT
        );
        let send = send_cmd(Some(ha), FORMAT_2, "hello");
        assert_eq!(mk_command(c, ms(4), send.as_ptr(), send.len()), MK_OK);
        recs.drain(c, 4);

        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(
            (
                st.store_state,
                st.store_epoch,
                st.held_packets,
                st.oldest_held_s,
                st.outbox_messages,
                st.rx_taken,
                st.rx_ignored,
                st.heap_budget,
                st.heap_used,
                st.heap_peak,
                st.last_error,
                st.faults,
            ),
            (0, 0, 0, 0, 1, 1, 1, 0, 0, 0, MK_ERR_INPUT, 0)
        );

        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask(c, &mut recs, 5, 1, ser, &hello)[3], 0);
        let r = ask(c, &mut recs, 6, 1, ser, &[0xD0, 0x02, 0x11]);
        assert_eq!(
            r,
            [
                0x50, 0x02, 0x11, 0x00, // reply header
                0,    // store state
                0, 0, // store epoch
                0, 0, 0, 0, // held packets
                0, 0, 0, 0, // oldest held seconds
                1, 0, 0, 0, // outbox messages
                1, 0, 0, 0, // rx taken
                1, 0, 0, 0, // rx ignored
                0, 0, 0, 0, // heap budget
                0, 0, 0, 0, // heap used
                0, 0, 0, 0, // heap peak
                0xFB, 0xFF, 0xFF, 0xFF, // last error -5
                0,    // faults
            ]
        );
        assert_eq!(r.len(), 4 + 40);
        // Not empty.
        assert_eq!(ask(c, &mut recs, 7, 1, ser, &[0xD0, 0x02, 0x12, 0])[3], 4);
    }
}

#[test]
fn before_set_clock_zero_unix_is_advisory_and_a_send_floods() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0002);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let send = send_cmd(Some(ha), FORMAT_2, "advisory");
        let now = mk_now {
            mono_ms: 1_000,
            unix_s: 0,
        };
        assert_eq!(mk_command(c, now, send.as_ptr(), send.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        let queued_ts = events
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued { sender_ts, .. } => Some(sender_ts),
                _ => None,
            })
            .expect("queued");
        assert_eq!(queued_ts, 0);
        let (raw, class, _) = next_member_tx(c, 1_000).expect("advisory window floods");
        assert_eq!(class, MK_TX_MEMBER);
        assert_eq!(RawPacket::decode(&raw).unwrap().route, Route::Flood);
    }
}

#[test]
fn set_clock_backwards_and_forwards_changes_what_a_member_sees() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0003);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        // The RTC reads inside the window.
        let rtc_inside = mk_now {
            mono_ms: 0,
            unix_s: 1_800_000_050,
        };
        assert_eq!(mk_start(c, rtc_inside), MK_OK);
        recs.drain(c, 0);
        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, rtc_inside, 1, ser, &hello)[3], 0);

        // Any transport carries these ops; no session before HELLO.
        let station = MK_TRANSPORT_STATION;
        assert_eq!(
            ask_now(c, &mut recs, rtc_inside, 2, station, &[0xD0, 0x02, 1])[3],
            6
        );
        assert_eq!(
            ask_now(
                c,
                &mut recs,
                rtc_inside,
                2,
                station,
                &[0xD0, 0x03, 1, 0, 0, 0, 0]
            )[3],
            6
        );
        assert_eq!(ask_now(c, &mut recs, rtc_inside, 2, station, &hello)[3], 0);
        assert_eq!(
            ask_now(c, &mut recs, rtc_inside, 2, station, &[0xD0, 0x02, 2]).len(),
            4 + 40
        );

        // SET_CLOCK backwards, below the RTC: before valid_from. A send is
        // queued with the Meshkeep time and does not flood.
        let early = 1_799_999_000u32.to_le_bytes();
        let mut clk = alloc::vec![0xD0, 0x03, 0x20];
        clk.extend_from_slice(&early);
        assert_eq!(
            ask_now(c, &mut recs, rtc_inside, 1, ser, &clk),
            [0x50, 0x03, 0x20, 0]
        );
        let mut taken = 0u32;
        assert_eq!(mk_clock_take(c, &mut taken), 1);
        assert_eq!(taken, 1_799_999_000);
        assert_eq!(mk_clock_take(c, &mut taken), 0);
        assert_eq!(taken, 1_799_999_000, "a zero leave the value alone");
        assert_eq!(mk_clock_take(c, core::ptr::null_mut()), MK_ERR_ARG);

        let send_early = send_cmd(Some(ha), FORMAT_2, "early");
        let now_early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_800_000_050,
        };
        assert_eq!(
            mk_command(c, now_early, send_early.as_ptr(), send_early.len()),
            MK_OK
        );
        let mut ev = Vec::new();
        recs.drain_into(c, 1_000, &mut ev);
        let ts = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued { sender_ts, .. } => Some(sender_ts),
                _ => None,
            })
            .expect("queued early");
        assert_eq!(ts, 1_799_999_001, "the member sees the Meshkeep clock");
        assert!(
            next_member_tx(c, 1_000).is_none(),
            "outside the validity window the send does not flood"
        );

        // SET_CLOCK forwards into the window: the earlier send and a new send
        // flood.
        let inside = 1_800_000_050u32.to_le_bytes();
        let mut clk = alloc::vec![0xD0, 0x03, 0x21];
        clk.extend_from_slice(&inside);
        assert_eq!(
            ask_now(c, &mut recs, rtc_inside, 1, ser, &clk),
            [0x50, 0x03, 0x21, 0]
        );
        let mut taken = 0u32;
        assert_eq!(mk_clock_take(c, &mut taken), 1);
        assert_eq!(taken, 1_800_000_050);
        assert_eq!(mk_clock_take(c, &mut taken), 0);

        let send_in = send_cmd(Some(ha), FORMAT_2, "inside");
        let now_in = mk_now {
            mono_ms: 2_000,
            unix_s: 1_800_000_050,
        };
        assert_eq!(
            mk_command(c, now_in, send_in.as_ptr(), send_in.len()),
            MK_OK
        );
        let mut ev = Vec::new();
        recs.drain_into(c, 2_000, &mut ev);
        let ts = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued { sender_ts, .. } => Some(sender_ts),
                _ => None,
            })
            .expect("queued inside");
        assert_eq!(ts, 1_800_000_052);
        let mut floods = 0;
        while let Some((raw, class, _)) = next_member_tx(c, 1_000) {
            assert_eq!(class, MK_TX_MEMBER);
            assert_eq!(RawPacket::decode(&raw).unwrap().route, Route::Flood);
            floods += 1;
        }
        assert_eq!(floods, 2, "the waiting send and the new one flood");

        // SET_CLOCK forwards past valid_until: a send does not flood.
        let late = 1_900_000_000u32.to_le_bytes();
        let mut clk = alloc::vec![0xD0, 0x03, 0x22];
        clk.extend_from_slice(&late);
        assert_eq!(
            ask_now(c, &mut recs, rtc_inside, 1, ser, &clk),
            [0x50, 0x03, 0x22, 0]
        );
        let mut taken = 0u32;
        assert_eq!(mk_clock_take(c, &mut taken), 1);
        assert_eq!(taken, 1_900_000_000);
        assert_eq!(mk_clock_take(c, &mut taken), 0);
        let send_late = send_cmd(Some(ha), FORMAT_2, "late");
        let now_late = mk_now {
            mono_ms: 3_000,
            unix_s: 1_800_000_050,
        };
        assert_eq!(
            mk_command(c, now_late, send_late.as_ptr(), send_late.len()),
            MK_OK
        );
        let mut ev = Vec::new();
        recs.drain_into(c, 3_000, &mut ev);
        let ts = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued { sender_ts, .. } => Some(sender_ts),
                _ => None,
            })
            .expect("queued late");
        assert_eq!(ts, 1_900_000_003);
        assert!(
            next_member_tx(c, 1_000).is_none(),
            "past the validity window the send does not flood"
        );
    }
}

#[test]
fn set_clock_rechecks_messages_waiting_for_the_window() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0005);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        // The RTC is wrong and reads before the invite window.
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        recs.drain(c, early.mono_ms);
        assert!(
            next_member_tx(c, early.mono_ms).is_none(),
            "no flood before the window"
        );

        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, early, 1, ser, &hello)[3], 0);

        // SET_CLOCK from the phone moves the clock into the window. The old
        // window timer is far in the future (mono 1_001_000): the message
        // must be re-checked now, with no tick and no timer reaching it.
        let set = mk_now {
            mono_ms: 2_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x41];
        clk.extend_from_slice(&1_800_000_050u32.to_le_bytes());
        assert_eq!(
            ask_now(c, &mut recs, set, 1, ser, &clk),
            [0x50, 0x03, 0x41, 0]
        );
        let (raw, class, _) =
            next_member_tx(c, set.mono_ms).expect("waiting message floods on clock set");
        assert_eq!(class, MK_TX_MEMBER);
        assert_eq!(RawPacket::decode(&raw).unwrap().route, Route::Flood);
        assert!(next_member_tx(c, set.mono_ms).is_none());
    }
}

#[test]
fn set_clock_backwards_does_not_flood_early_or_reflood() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0006);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_text_with([7; 16], 1, 1_800_000_000, 1_800_000_100, &[]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let inside = mk_now {
            mono_ms: 1_000,
            unix_s: 1_800_000_050,
        };
        assert_eq!(mk_start(c, inside), MK_OK);
        recs.drain(c, inside.mono_ms);
        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, inside, 1, ser, &hello)[3], 0);

        // A message floods inside the window.
        let send = send_cmd(Some(ha), FORMAT_2, "flooded");
        assert_eq!(mk_command(c, inside, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, inside.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        let (_, class, handle) =
            next_member_tx(c, inside.mono_ms).expect("floods inside the window");
        assert_eq!(class, MK_TX_MEMBER);
        let trans = transmitted_cmd(handle.expect("flood handle"), FORMAT_2);
        assert_eq!(mk_command(c, inside, trans.as_ptr(), trans.len()), MK_OK);
        recs.drain(c, inside.mono_ms);

        // SET_CLOCK backwards below valid_from, once CHECK0 is due: the
        // backwards re-check runs (the message leaves Sent for Waiting), puts
        // nothing on air before the window, and does not reflood it.
        let set = mk_now {
            mono_ms: 1_000 + 180_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x42];
        clk.extend_from_slice(&1_799_999_000u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, set, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, set.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Waiting,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            set,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x42, 0]);
        assert!(
            next_member_tx(c, set.mono_ms).is_none(),
            "backwards clock does not reflood or send early"
        );

        let send_early = send_cmd(Some(ha), FORMAT_2, "early");
        assert_eq!(
            mk_command(c, set, send_early.as_ptr(), send_early.len()),
            MK_OK
        );
        recs.drain(c, set.mono_ms);
        assert!(
            next_member_tx(c, set.mono_ms).is_none(),
            "before the window nothing floods"
        );

        // Forwards into the window again: only the waiting message floods.
        let set2 = mk_now {
            mono_ms: 1_000 + 180_000 + 1_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x43];
        clk.extend_from_slice(&1_800_000_050u32.to_le_bytes());
        assert_eq!(
            ask_now(c, &mut recs, set2, 1, ser, &clk),
            [0x50, 0x03, 0x43, 0]
        );
        let (raw, class, _) = next_member_tx(c, set2.mono_ms).expect("the waiting message floods");
        assert_eq!(class, MK_TX_MEMBER);
        assert_eq!(RawPacket::decode(&raw).unwrap().route, Route::Flood);
        assert!(next_member_tx(c, set2.mono_ms).is_none());
    }
}

#[test]
fn repeated_set_clock_does_not_flood_again() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0007);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_text_with([7; 16], 1, 1_800_000_000, 1_800_000_100, &[]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, early.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        assert!(next_member_tx(c, early.mono_ms).is_none());

        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, early, 1, ser, &hello)[3], 0);

        let set = mk_now {
            mono_ms: 2_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x44];
        clk.extend_from_slice(&1_800_000_050u32.to_le_bytes());
        assert_eq!(
            ask_now(c, &mut recs, set, 1, ser, &clk),
            [0x50, 0x03, 0x44, 0]
        );
        let (_, _, handle) = next_member_tx(c, set.mono_ms).expect("the waiting message floods");
        let trans = transmitted_cmd(handle.expect("flood handle"), FORMAT_2);
        assert_eq!(mk_command(c, set, trans.as_ptr(), trans.len()), MK_OK);
        recs.drain(c, set.mono_ms);

        // The same clock set again, once CHECK0 is due, re-checks (Sent to
        // Waiting) and transmits nothing.
        let again = mk_now {
            mono_ms: 2_000 + 180_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x45];
        clk.extend_from_slice(&1_800_000_050u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, again, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, again.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Waiting,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            again,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x45, 0]);
        assert!(
            next_member_tx(c, again.mono_ms).is_none(),
            "a repeated SET_CLOCK floods nothing"
        );
    }
}

#[test]
fn set_clock_past_window_end_holds_a_checking_message() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0008);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let epoch = meshkeep_core::StoreEpoch(0x1234);
    let keys = MemberKeys::derive(&ChannelSecret([7; 16]));

    // A version 2 sync record for DEPOT with its epoch confirmed.
    let mut sync_rec = alloc::vec![2u8];
    sync_rec.extend_from_slice(&DEPOT.0);
    sync_rec.push(1);
    sync_rec.extend_from_slice(&epoch.0.to_le_bytes());
    sync_rec.extend_from_slice(&0u32.to_le_bytes());
    sync_rec.push(0);
    sync_rec.extend_from_slice(&0u32.to_le_bytes());
    sync_rec.push(0);
    let mut sync_key = [0u8; MK_KEY_LEN];
    sync_key[0] = meshkeep_core::RecordKey::sync(DEPOT).class;
    sync_key[1..5].copy_from_slice(&DEPOT.0);
    sync_key[16] = ha;

    // An announcement in the confirmed epoch gives the outbox a path.
    let via = Path::from_wire(0x42, &[0x70, 0x01, 0x70, 0x02]).unwrap();
    let ann = meshkeep_core::link::Announce {
        depot_time: 0,
        oldest_age: 0,
        held: 0,
        newest_index: 0,
        fingerprint: 0,
        via: via.clone(),
        prefixes: heapless::Vec::new(),
    };
    let hdr = meshkeep_core::link::LinkHeader {
        kind: meshkeep_core::link::LinkKind::Announce,
        depot: DEPOT,
        epoch,
        n: 1u32.to_le_bytes(),
    };
    let sealed =
        meshkeep_core::link::seal(&keys.link(DEPOT), &hdr, 0, &ann.encode_body(), true, 0).unwrap();
    let raw = RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: Path::from_wire(0, &[]).unwrap(),
        payload: heapless::Vec::from_slice(&sealed).unwrap(),
    }
    .encode()
    .unwrap()
    .to_vec();

    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(
            mk_restore(c, sync_key.as_ptr(), sync_rec.as_ptr(), sync_rec.len()),
            MK_OK
        );
        let inside = mk_now {
            mono_ms: 1_000,
            unix_s: 1_800_000_052,
        };
        assert_eq!(mk_start(c, inside), MK_OK);
        recs.drain(c, inside.mono_ms);

        let ann_now = mk_now {
            mono_ms: 1_100,
            unix_s: 1_800_000_052,
        };
        // A path learned in RAM changes no output, so the return value may be
        // ignored even though the announcement was taken; an error would not.
        assert!(mk_rx(c, ann_now, raw.as_ptr(), raw.len(), 0, 0) >= 0);
        recs.drain(c, ann_now.mono_ms);
        while next_member_tx(c, ann_now.mono_ms).is_some() {}

        let send = send_cmd(Some(ha), FORMAT_2, "checking");
        let send_now = mk_now {
            mono_ms: 1_400,
            unix_s: 1_800_000_052,
        };
        assert_eq!(mk_command(c, send_now, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, send_now.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        let mut flood = None;
        while let Some((raw, class, handle)) = next_member_tx(c, send_now.mono_ms) {
            assert_eq!(class, MK_TX_MEMBER);
            let p = RawPacket::decode(&raw).unwrap();
            if p.payload_type == PT_GRP_DATA && p.route == Route::Flood {
                flood = Some(handle.expect("flood handle"));
                break;
            }
        }
        let handle = flood.expect("the message floods");

        let ack_now = mk_now {
            mono_ms: 1_500,
            unix_s: 1_800_000_052,
        };
        let trans = transmitted_cmd(handle, FORMAT_2);
        assert_eq!(mk_command(c, ack_now, trans.as_ptr(), trans.len()), MK_OK);
        recs.drain(c, ack_now.mono_ms);

        // CHECK0 expires with a depot path known: the message checks.
        let check_now = mk_now {
            mono_ms: 1_500 + 180_000,
            unix_s: 1_800_000_052,
        };
        assert_eq!(mk_tick(c, check_now), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, check_now.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Checking,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        while next_member_tx(c, check_now.mono_ms).is_some() {}

        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, check_now, 1, ser, &hello)[3], 0);

        // SET_CLOCK past valid_until moves the checking message to HELD.
        let set = mk_now {
            mono_ms: 182_000,
            unix_s: 1_800_000_052,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x46];
        clk.extend_from_slice(&1_800_000_200u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, set, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, set.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Held,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            set,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x46, 0]);
        assert!(
            next_member_tx(c, set.mono_ms).is_none(),
            "no transmit once the window has ended"
        );
    }
}

#[test]
fn set_clock_past_window_end_holds_a_queued_message() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0009);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, early.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        assert!(next_member_tx(c, early.mono_ms).is_none());

        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, early, 1, ser, &hello)[3], 0);

        // SET_CLOCK past valid_until: the never-flooded message goes Held on
        // the clock re-check, without a transmit.
        let set = mk_now {
            mono_ms: 2_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x47];
        clk.extend_from_slice(&1_800_000_200u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, set, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, set.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Held,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            set,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x47, 0]);
        assert!(next_member_tx(c, set.mono_ms).is_none());
    }
}

#[test]
fn set_clock_back_inside_window_floods_a_held_message() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0011);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, early.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        assert!(next_member_tx(c, early.mono_ms).is_none());

        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask_now(c, &mut recs, early, 1, ser, &hello)[3], 0);

        // Clock past valid_until: the never-flooded message goes Held.
        let past = mk_now {
            mono_ms: 2_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x48];
        clk.extend_from_slice(&1_800_000_200u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, past, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, past.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Held,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            past,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x48, 0]);
        assert!(next_member_tx(c, past.mono_ms).is_none());

        // Clock corrected back inside the window: Held goes Queued and floods.
        let back = mk_now {
            mono_ms: 3_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x49];
        clk.extend_from_slice(&1_800_000_050u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, back, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, back.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Queued,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            back,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x49, 0]);
        let (raw, class, _) = next_member_tx(c, back.mono_ms).expect("the held message floods");
        assert_eq!(class, MK_TX_MEMBER);
        let p = RawPacket::decode(&raw).unwrap();
        assert_eq!(p.payload_type, PT_GRP_DATA);
        assert_eq!(p.route, Route::Flood);
        assert_eq!(p.payload.first(), Some(&ha));
        assert!(next_member_tx(c, back.mono_ms).is_none());
    }
}

#[test]
fn try_again_floods_a_held_never_flooded_message() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0012);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, early.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        assert!(next_member_tx(c, early.mono_ms).is_none());

        // The normal window timer with the clock past valid_until: Held.
        let timer = mk_now {
            mono_ms: early.mono_ms + 1_000_000,
            unix_s: 1_800_000_200,
        };
        assert_eq!(mk_tick(c, timer), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, timer.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Held,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        assert!(next_member_tx(c, timer.mono_ms).is_none());

        // Try again with the caller's clock back inside the window floods it.
        let retry = mk_now {
            mono_ms: timer.mono_ms + 1_000,
            unix_s: 1_800_000_050,
        };
        let cmd = ApiCommand::TryAgain {
            channel: Some(ha),
            id,
        }
        .encode(FORMAT_2)
        .unwrap();
        assert_eq!(mk_command(c, retry, cmd.as_ptr(), cmd.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, retry.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Queued,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        let (raw, class, _) = next_member_tx(c, retry.mono_ms).expect("Try again floods");
        assert_eq!(class, MK_TX_MEMBER);
        let p = RawPacket::decode(&raw).unwrap();
        assert_eq!(p.payload_type, PT_GRP_DATA);
        assert_eq!(p.route, Route::Flood);
        assert_eq!(p.payload.first(), Some(&ha));
        assert!(next_member_tx(c, retry.mono_ms).is_none());
    }
}

/// Queues "waiting" before the window (1_800_000_000 to 1_800_000_100) and
/// holds it with the clock past the end. Returns the id.
unsafe fn held_before_flood(
    c: *mut mk_core,
    recs: &mut Records,
    ha: u8,
) -> meshkeep_core::MessageId {
    unsafe {
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, early.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        assert!(next_member_tx(c, early.mono_ms).is_none());
        let past = mk_now {
            mono_ms: 2_000,
            unix_s: 1_800_000_200,
        };
        assert_eq!(mk_tick(c, past), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, past.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Held,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        id
    }
}

fn has_state(ev: &[Vec<u8>], ha: u8, id: meshkeep_core::MessageId, want: OutboxState) -> bool {
    ev.iter().any(|e| {
        matches!(
            decode_event(e),
            ApiEvent::State { channel: Some(ch), id: got, state } if ch == ha && got == id && state == want
        )
    })
}

fn assert_member_flood(c: *mut mk_core, recs: &mut Records, mono_ms: u64, ha: u8) {
    // SAFETY: valid node throughout the calling test.
    unsafe { recs.drain(c, mono_ms) };
    // SAFETY: valid node throughout the calling test.
    let (raw, class, _) = unsafe { next_member_tx(c, mono_ms) }.expect("the message floods");
    assert_eq!(class, MK_TX_MEMBER);
    let p = RawPacket::decode(&raw).unwrap();
    assert_eq!(p.payload_type, PT_GRP_DATA);
    assert_eq!(p.route, Route::Flood);
    assert_eq!(p.payload.first(), Some(&ha));
}

#[test]
fn held_never_flooded_corrected_before_window_start_floods_when_it_opens() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0013);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let id = held_before_flood(c, &mut recs, ha);
        // Clock corrected to 100 s before the window start: Queued, no flood,
        // and the firmware deadline is the window opening.
        let back = mk_now {
            mono_ms: 3_000,
            unix_s: 1_799_999_900,
        };
        assert_eq!(mk_tick(c, back), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, back.mono_ms, &mut ev);
        assert!(has_state(&ev, ha, id, OutboxState::Queued), "{ev:?}");
        assert!(next_member_tx(c, back.mono_ms).is_none());
        assert_eq!(mk_next_deadline(c), 3_000 + 100_000);
        // At the deadline the clock reads the window start: it floods.
        let open = mk_now {
            mono_ms: 103_000,
            unix_s: 1_800_000_000,
        };
        assert_eq!(mk_tick(c, open), MK_OK);
        assert_member_flood(c, &mut recs, open.mono_ms, ha);
        assert!(next_member_tx(c, open.mono_ms).is_none());
    }
}

#[test]
fn try_again_never_flooded_past_window_end_stays_held() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0014);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let id = held_before_flood(c, &mut recs, ha);
        let retry = mk_now {
            mono_ms: 3_000,
            unix_s: 1_800_000_200,
        };
        let cmd = ApiCommand::TryAgain {
            channel: Some(ha),
            id,
        }
        .encode(FORMAT_2)
        .unwrap();
        assert_eq!(mk_command(c, retry, cmd.as_ptr(), cmd.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, retry.mono_ms, &mut ev);
        // No move to Waiting (shown as Queued) and no flood.
        assert!(!has_state(&ev, ha, id, OutboxState::Queued), "{ev:?}");
        assert!(next_member_tx(c, retry.mono_ms).is_none());
        // Well past NO_DEPOT_WAIT it is still Held, not requeued by a timer.
        let later = mk_now {
            mono_ms: 3_000 + 3_600_000,
            unix_s: 1_800_003_800,
        };
        assert_eq!(mk_tick(c, later), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, later.mono_ms, &mut ev);
        assert!(!has_state(&ev, ha, id, OutboxState::Queued), "{ev:?}");
        assert!(next_member_tx(c, later.mono_ms).is_none());
        // The clock corrected back inside the window floods it.
        let inside = mk_now {
            mono_ms: later.mono_ms + 1_000,
            unix_s: 1_800_000_050,
        };
        assert_eq!(mk_tick(c, inside), MK_OK);
        assert_member_flood(c, &mut recs, inside.mono_ms, ha);
    }
}

#[test]
fn try_again_never_flooded_before_window_start_floods_when_it_opens() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0015);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let id = held_before_flood(c, &mut recs, ha);
        let retry = mk_now {
            mono_ms: 3_000,
            unix_s: 1_799_999_900,
        };
        let cmd = ApiCommand::TryAgain {
            channel: Some(ha),
            id,
        }
        .encode(FORMAT_2)
        .unwrap();
        assert_eq!(mk_command(c, retry, cmd.as_ptr(), cmd.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, retry.mono_ms, &mut ev);
        assert!(has_state(&ev, ha, id, OutboxState::Queued), "{ev:?}");
        assert!(next_member_tx(c, retry.mono_ms).is_none());
        assert_eq!(mk_next_deadline(c), 3_000 + 100_000);
        let open = mk_now {
            mono_ms: 103_000,
            unix_s: 1_800_000_000,
        };
        assert_eq!(mk_tick(c, open), MK_OK);
        assert_member_flood(c, &mut recs, open.mono_ms, ha);
    }
}

/// Floods a message once without confirming it, saves the records, and
/// restarts with the clock past the window end: Held, due its second flood.
unsafe fn restarted_reflood_past_window(
    platform: &mk_platform,
    recs: &mut Records,
    ha: u8,
) -> (*mut mk_core, meshkeep_core::MessageId) {
    let mut c: *mut mk_core = core::ptr::null_mut();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, platform, &mut c), MK_OK);
        let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let inside = mk_now {
            mono_ms: 1_000,
            unix_s: 1_800_000_050,
        };
        recs.drain(c, inside.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "reflood");
        assert_eq!(mk_command(c, inside, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, inside.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        let (raw, class, _) = next_member_tx(c, inside.mono_ms).expect("the first flood");
        assert_eq!(class, MK_TX_MEMBER);
        let p = RawPacket::decode(&raw).unwrap();
        assert_eq!(p.payload_type, PT_GRP_DATA);
        assert_eq!(p.route, Route::Flood);
        assert_eq!(p.payload.first(), Some(&ha));
        assert!(next_member_tx(c, inside.mono_ms).is_none());
        // The flood was never confirmed; the record marks it flooded.
        let stored = recs.0.clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, platform, &mut c), MK_OK);
        for (k, v) in stored.iter().filter(|(k, _)| k[0] != MK_CLASS_INVITE) {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        for (k, v) in stored.iter().filter(|(k, _)| k[0] == MK_CLASS_INVITE) {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        let past = mk_now {
            mono_ms: 0,
            unix_s: 1_800_000_200,
        };
        assert_eq!(mk_start(c, past), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, past.mono_ms, &mut ev);
        assert!(has_state(&ev, ha, id, OutboxState::Held), "{ev:?}");
        assert!(next_member_tx(c, past.mono_ms).is_none());
        (c, id)
    }
}

#[test]
fn restored_reflood_held_then_clock_corrected_before_window_start_floods_when_it_opens() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0016);
    let platform = role_platform(&mut seed, 1);
    let ha = hash_of(7);
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        let (c, id) = restarted_reflood_past_window(&platform, &mut recs, ha);
        let ser = MK_TRANSPORT_SERIAL;
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        let hello_now = mk_now {
            mono_ms: 2_000,
            unix_s: 0,
        };
        assert_eq!(ask_now(c, &mut recs, hello_now, 1, ser, &hello)[3], 0);
        // SET_CLOCK corrected to 100 s before the window start: Queued, no
        // transmit, and the firmware deadline is the window opening.
        let set = mk_now {
            mono_ms: 3_000,
            unix_s: 0,
        };
        let mut clk = alloc::vec![0xD0, 0x03, 0x61];
        clk.extend_from_slice(&1_799_999_900u32.to_le_bytes());
        assert_eq!(mk_proto_rx(c, set, ser, 1, clk.as_ptr(), clk.len()), 1);
        let mut ev = Vec::new();
        recs.drain_into(c, set.mono_ms, &mut ev);
        assert!(has_state(&ev, ha, id, OutboxState::Queued), "{ev:?}");
        let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        let r = mk_proto_poll(
            c,
            set,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        );
        assert_eq!((r, via, who, flags), (1, ser, 1, 0));
        assert_eq!(&buf[..len], &[0x50, 0x03, 0x61, 0]);
        assert!(next_member_tx(c, set.mono_ms).is_none());
        assert_eq!(mk_next_deadline(c), 3_000 + 100_000);
        // Just before the deadline nothing is sent; at the deadline the
        // second flood goes out.
        let before = mk_now {
            mono_ms: 102_999,
            unix_s: 0,
        };
        assert_eq!(mk_tick(c, before), MK_OK);
        assert!(next_member_tx(c, before.mono_ms).is_none());
        let open = mk_now {
            mono_ms: 103_000,
            unix_s: 0,
        };
        assert_eq!(mk_tick(c, open), MK_OK);
        assert_member_flood(c, &mut recs, open.mono_ms, ha);
    }
}

#[test]
fn try_again_restored_reflood_before_window_start_stays_queued_then_floods() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0017);
    let platform = role_platform(&mut seed, 1);
    let ha = hash_of(7);
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        let (c, id) = restarted_reflood_past_window(&platform, &mut recs, ha);
        let retry = mk_now {
            mono_ms: 3_000,
            unix_s: 1_799_999_900,
        };
        let cmd = ApiCommand::TryAgain {
            channel: Some(ha),
            id,
        }
        .encode(FORMAT_2)
        .unwrap();
        assert_eq!(mk_command(c, retry, cmd.as_ptr(), cmd.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, retry.mono_ms, &mut ev);
        assert!(has_state(&ev, ha, id, OutboxState::Queued), "{ev:?}");
        assert!(next_member_tx(c, retry.mono_ms).is_none());
        assert_eq!(mk_next_deadline(c), 3_000 + 100_000);
        let before = mk_now {
            mono_ms: 102_999,
            unix_s: 1_799_999_999,
        };
        assert_eq!(mk_tick(c, before), MK_OK);
        assert!(next_member_tx(c, before.mono_ms).is_none());
        let open = mk_now {
            mono_ms: 103_000,
            unix_s: 1_800_000_000,
        };
        assert_eq!(mk_tick(c, open), MK_OK);
        assert_member_flood(c, &mut recs, open.mono_ms, ha);
    }
}

#[test]
fn window_timer_past_window_end_holds_a_queued_message() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0010);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_window_for([7; 16], 1_800_000_000, 1_800_000_100);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let early = mk_now {
            mono_ms: 1_000,
            unix_s: 1_799_999_000,
        };
        assert_eq!(mk_start(c, early), MK_OK);
        recs.drain(c, early.mono_ms);
        let send = send_cmd(Some(ha), FORMAT_2, "waiting");
        assert_eq!(mk_command(c, early, send.as_ptr(), send.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, early.mono_ms, &mut ev);
        let id = ev
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        assert!(next_member_tx(c, early.mono_ms).is_none());

        // Without SET_CLOCK, the normal window timer fires with the wall clock
        // past valid_until: Held, not Queued forever and no transmit.
        let timer = mk_now {
            mono_ms: early.mono_ms + 1_000_000,
            unix_s: 1_800_000_200,
        };
        assert_eq!(mk_tick(c, timer), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, timer.mono_ms, &mut ev);
        assert!(
            ev.iter().any(|e| matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Held,
                } if ch == ha && got == id
            )),
            "{ev:?}"
        );
        assert!(next_member_tx(c, timer.mono_ms).is_none());
    }
}

#[test]
fn hello_clock_reads_0_1_2_and_ops_work_on_every_transport() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0315_0000_0004);
    let platform = role_platform(&mut seed, 1);
    let invite = invite_for([7; 16]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        let zero = mk_now {
            mono_ms: 100,
            unix_s: 0,
        };
        let rtc = mk_now {
            mono_ms: 100,
            unix_s: 1_800_000_000,
        };
        // 0: unset and unix_s 0.
        let r = ask_now(c, &mut recs, zero, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!(hello_clock(&r), 0);
        // 1: no SET_CLOCK yet and the last unix_s was not 0.
        let r = ask_now(c, &mut recs, rtc, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!(hello_clock(&r), 1);
        // Back to 0 when the last unix_s is 0 again.
        let r = ask_now(c, &mut recs, zero, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!(hello_clock(&r), 0);

        // Both ops answer NO_SESSION outside a session, on every transport,
        // and work inside one. A 3-byte SET_CLOCK body is BAD_FRAME.
        let trs = [
            MK_TRANSPORT_SERIAL,
            MK_TRANSPORT_BLE,
            MK_TRANSPORT_OWN_AP,
            MK_TRANSPORT_STATION,
        ];
        for (i, tr) in trs.into_iter().enumerate() {
            let client = 10 + i as u8;
            let status = [0xD0, 0x02, 0x30];
            assert_eq!(
                ask_now(c, &mut recs, zero, client, tr, &status)[3],
                6,
                "STATUS NO_SESSION on {tr}"
            );
            let mut clk = alloc::vec![0xD0, 0x03, 0x31];
            clk.extend_from_slice(&1_800_000_000u32.to_le_bytes());
            assert_eq!(
                ask_now(c, &mut recs, zero, client, tr, &clk)[3],
                6,
                "SET_CLOCK NO_SESSION on {tr}"
            );
            assert_eq!(ask_now(c, &mut recs, zero, client, tr, &hello)[3], 0);
            let r = ask_now(c, &mut recs, zero, client, tr, &status);
            assert_eq!((r[3], r.len()), (0, 4 + 40), "STATUS on {tr}");
            assert_eq!(
                ask_now(c, &mut recs, zero, client, tr, &clk),
                [0x50, 0x03, 0x31, 0],
                "SET_CLOCK on {tr}"
            );
            let short = [0xD0, 0x03, 0x32, 1, 2, 3];
            assert_eq!(
                ask_now(c, &mut recs, zero, client, tr, &short)[3],
                4,
                "3-byte SET_CLOCK is BAD_FRAME on {tr}"
            );
            let zero_time = [0xD0, 0x03, 0x33, 0, 0, 0, 0];
            assert_eq!(
                ask_now(c, &mut recs, zero, client, tr, &zero_time)[3],
                4,
                "SET_CLOCK 0 is BAD_FRAME on {tr}"
            );
        }
        // 2: after SET_CLOCK, whatever the last unix_s says.
        let r = ask_now(c, &mut recs, zero, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!(hello_clock(&r), 2);
        let r = ask_now(c, &mut recs, rtc, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!(hello_clock(&r), 2);
    }
}

#[test]
fn invite_record_lets_a_channel_and_outbox_survive_a_rebuild() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0312_0000_0001);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let items = recs.drain_items(c, 0);
        let pi = items
            .iter()
            .position(|it| {
                matches!(it, Item::Persist(k, v)
                    if k[0] == MK_CLASS_INVITE && k[16] == ha && v.first() == Some(&1))
            })
            .expect("the invite record");
        let ci = items
            .iter()
            .position(|it| {
                matches!(it, Item::Event(e)
                    if matches!(decode_event(e), ApiEvent::Channel { channel: Some(ch), invite_version: 1, .. } if ch == ha))
            })
            .expect("the Channel event");
        assert!(pi < ci, "the invite record is queued before Channel");
        match &items[pi] {
            Item::Persist(key, value) => {
                assert_eq!(key[0], MK_CLASS_INVITE);
                assert!(key[1..16].iter().all(|&b| b == 0));
                assert_eq!(key[16], ha);
                assert_eq!(value[0], 1);
                assert_eq!(&value[1..], invite.as_bytes());
            }
            _ => unreachable!(),
        }
        match &items[ci] {
            Item::Event(e) => match decode_event(e) {
                ApiEvent::Channel {
                    channel,
                    invite_version,
                    valid_from,
                    valid_until,
                    depots,
                    name,
                } => {
                    assert_eq!(channel, Some(ha));
                    assert_eq!((invite_version, valid_from, valid_until), (1, 0, u32::MAX));
                    assert_eq!(depots, alloc::vec![DEPOT]);
                    assert_eq!(name, "Test");
                }
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }

        let cmd = send_cmd(Some(ha), FORMAT_2, "kept");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        let id1 = events
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);

        // Rebuild from the persisted records alone, no configure call.
        let stored = recs.0.clone();
        assert!(stored.iter().any(|(k, _)| k[0] == 8 && k[16] == ha));
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(
                mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()),
                MK_OK,
                "restore key {k:02x?}"
            );
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        let mut ev2 = Vec::new();
        recs.drain_into(c, 0, &mut ev2);
        let mut st2 = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st2), MK_OK);
        assert_eq!(st2.outbox_messages, 1);
        assert!(ev2.iter().any(|e| matches!(
            decode_event(e),
            ApiEvent::State { channel: Some(ch), id, state: OutboxState::Queued } if ch == ha && id == id1
        )));

        // The channel is there and its stream continues.
        let cmd2 = send_cmd(Some(ha), FORMAT_2, "next");
        assert_eq!(mk_command(c, ms(5_000), cmd2.as_ptr(), cmd2.len()), MK_OK);
        let mut ev3 = Vec::new();
        recs.drain_into(c, 5_000, &mut ev3);
        let id2 = ev3
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued after rebuild");
        assert_eq!(id2.sender_epoch, id1.sender_epoch);
        assert_eq!(id2.sequence, id1.sequence + 1);
    }
}

#[test]
fn on_air_invite_update_rewrites_record_and_survives_rebuild() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0312_0000_0002);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let extra = DepotId([5, 6, 7, 8]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let upd = invite_update_packet([7; 16], 2, 1_900_000_000, &[DEPOT, extra], 1);
        assert_eq!(
            mk_rx(c, ms(100), upd.as_ptr(), upd.len(), 20, -90),
            MK_RX_TAKEN
        );
        let items = recs.drain_items(c, 100);
        let pi = items
            .iter()
            .position(
                |it| matches!(it, Item::Persist(k, _) if k[0] == MK_CLASS_INVITE && k[16] == ha),
            )
            .expect("rewritten invite record");
        match &items[pi] {
            Item::Persist(_, value) => {
                assert_eq!(value[0], 1);
                let text = core::str::from_utf8(&value[1..]).unwrap();
                let inv = Invite::from_text(text).unwrap();
                assert_eq!(inv.version, 2);
                assert_eq!(inv.valid_until, 1_900_000_000);
                assert_eq!(inv.depots.as_slice(), &[DEPOT, extra]);
            }
            _ => unreachable!(),
        }
        let ci = items
            .iter()
            .position(|it| {
                matches!(it, Item::Event(e)
                    if matches!(decode_event(e), ApiEvent::Channel { channel: Some(ch), invite_version: 2, .. } if ch == ha))
            })
            .expect("Channel after update");
        assert!(pi < ci);
        assert!(items.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::InviteUpdate { version: 2, .. })
        )));

        // Rebuild from the records alone: the new version is held.
        let stored = recs.0.clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);

        // The version already held on air changes nothing.
        let same = invite_update_packet([7; 16], 2, 1_900_000_000, &[DEPOT, extra], 2);
        assert_eq!(
            mk_rx(c, ms(200), same.as_ptr(), same.len(), 20, -90),
            MK_RX_TAKEN
        );
        let items2 = recs.drain_items(c, 200);
        assert!(
            !items2
                .iter()
                .any(|it| matches!(it, Item::Persist(k, _) if k[0] == MK_CLASS_INVITE))
        );
        assert!(!items2.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { .. })
        )));

        // A newer one is accepted and recorded.
        let next = invite_update_packet([7; 16], 3, 1_950_000_000, &[DEPOT], 3);
        assert_eq!(
            mk_rx(c, ms(300), next.as_ptr(), next.len(), 20, -90),
            MK_RX_TAKEN
        );
        let items3 = recs.drain_items(c, 300);
        assert!(items3.iter().any(|it| match it {
            Item::Persist(k, v) if k[0] == MK_CLASS_INVITE => {
                Invite::from_text(core::str::from_utf8(&v[1..]).unwrap())
                    .unwrap()
                    .version
                    == 3
            }
            _ => false,
        }));
        assert!(items3.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { invite_version: 3, .. })
        )));
    }
}

#[test]
fn leave_deletes_every_record_of_that_channel_and_none_of_other() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0312_0000_0003);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        for (inv, t) in [(&invite_a, 0u64), (&invite_b, 0u64)] {
            assert_eq!(
                mk_configure(c, ms(t), MK_CFG_INVITE, inv.as_ptr(), inv.len()),
                MK_OK
            );
        }
        recs.drain(c, 0);
        for (ch, text, t) in [(ha, "alpha", 1_000u64), (hb, "beta", 1_001)] {
            let cmd = send_cmd(Some(ch), FORMAT_2, text);
            assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
            recs.drain(c, t);
        }
        let stored_a = recs.keys_for(ha);
        let stored_b: Vec<([u8; MK_KEY_LEN], Vec<u8>)> = recs
            .0
            .iter()
            .filter(|(k, _)| matches!(k[0], 1..=3 | 8 | 9) && k[16] == hb)
            .cloned()
            .collect();
        assert!(stored_a.iter().any(|k| k[0] == 1));
        assert!(stored_a.iter().any(|k| k[0] == 2));
        assert!(stored_a.iter().any(|k| k[0] == 8));
        assert!(stored_b.iter().any(|(k, _)| k[0] == 8));

        assert_eq!(
            mk_configure(c, ms(2_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        let items = recs.drain_items(c, 2_000);
        let mut deletes = Vec::new();
        let mut removed_at = None;
        for (i, it) in items.iter().enumerate() {
            match it {
                Item::Persist(k, v) if v.is_empty() => deletes.push(*k),
                Item::Event(e) => {
                    if let ApiEvent::ChannelRemoved { channel: Some(ch) } = decode_event(e)
                        && ch == ha
                    {
                        removed_at = Some(i);
                    }
                }
                _ => {}
            }
        }
        let mut sorted_a = stored_a.clone();
        sorted_a.sort();
        let mut sorted_d = deletes.clone();
        sorted_d.sort();
        assert_eq!(sorted_d, sorted_a);
        assert!(deletes.iter().all(|k| k[16] == ha));
        let removed_at = removed_at.expect("ChannelRemoved");
        let last_delete = items
            .iter()
            .rposition(|it| matches!(it, Item::Persist(_, v) if v.is_empty()))
            .expect("deletes");
        assert!(last_delete < removed_at, "ChannelRemoved after the deletes");
        assert!(recs.keys_for(ha).is_empty());
        let after_b: Vec<([u8; MK_KEY_LEN], Vec<u8>)> = recs
            .0
            .iter()
            .filter(|(k, _)| matches!(k[0], 1..=3 | 8 | 9) && k[16] == hb)
            .cloned()
            .collect();
        assert_eq!(after_b, stored_b);

        let unknown = [0xEEu8];
        assert_eq!(
            mk_configure(c, ms(3_000), MK_CFG_REMOVE_CHANNEL, unknown.as_ptr(), 1),
            MK_OK
        );
        assert!(recs.drain_items(c, 3_000).is_empty());
        assert_eq!(
            mk_configure(c, ms(3_000), MK_CFG_REMOVE_CHANNEL, core::ptr::null(), 0),
            MK_ERR_INPUT
        );
        let long = [ha, 0u8];
        assert_eq!(
            mk_configure(c, ms(3_000), MK_CFG_REMOVE_CHANNEL, long.as_ptr(), 2),
            MK_ERR_INPUT
        );

        let left = send_cmd(Some(ha), FORMAT_2, "gone");
        assert_eq!(
            mk_command(c, ms(4_000), left.as_ptr(), left.len()),
            MK_ERR_INPUT
        );
        let right = send_cmd(Some(hb), FORMAT_2, "still");
        assert_eq!(mk_command(c, ms(4_000), right.as_ptr(), right.len()), MK_OK);
        let mut ev = Vec::new();
        recs.drain_into(c, 4_000, &mut ev);
        assert!(ev.iter().any(|e| matches!(
            decode_event(e),
            ApiEvent::Queued { channel: Some(ch), .. } if ch == hb
        )));
    }
}

#[test]
fn configure_before_start_persists_nothing_in_member_role() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0312_0000_0004);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert!(recs.drain_items(c, 0).is_empty());
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        let items = recs.drain_items(c, 0);
        assert!(
            !items
                .iter()
                .any(|it| matches!(it, Item::Persist(k, _) if k[0] == MK_CLASS_INVITE))
        );
        assert!(!items.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { .. })
        )));
        // The first accepted on-air update writes the record, as a join does.
        let ha = hash_of(7);
        let upd = invite_update_packet([7; 16], 2, 1_900_000_000, &[DEPOT], 1);
        assert_eq!(
            mk_rx(c, ms(100), upd.as_ptr(), upd.len(), 20, -90),
            MK_RX_TAKEN
        );
        let items = recs.drain_items(c, 100);
        assert!(items.iter().any(|it| matches!(it, Item::Persist(k, v)
            if k[0] == MK_CLASS_INVITE && k[16] == ha && v.first() == Some(&1))));
        assert!(items.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { channel: Some(ch), invite_version: 2, .. } if ch == ha)
        )));
    }
}

#[test]
fn newer_invite_record_is_refused_and_start_reports_it() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0312_0000_0005);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let stored = recs.0.clone();
        let (k8, v8) = stored
            .iter()
            .find(|(k, _)| k[0] == MK_CLASS_INVITE)
            .expect("invite record")
            .clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        let mut newer = v8.clone();
        newer[0] = 2;
        assert_eq!(
            mk_restore(c, k8.as_ptr(), newer.as_ptr(), newer.len()),
            MK_ERR_VERSION
        );
        for (k, v) in &stored {
            if *k != k8 {
                assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
            }
        }
        assert_eq!(mk_start(c, ms(0)), MK_ERR_VERSION);
    }
}

#[test]
fn log_hook_never_receives_the_invite_text() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    LOG_LINES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let mut seed = Xorshift(0x5eed_0312_0000_0006);
    let mut platform = role_platform(&mut seed, 2);
    platform.log = Some(c_log_lines);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let upd = invite_update_packet([7; 16], 2, 1_900_000_000, &[DEPOT], 1);
        assert_eq!(
            mk_rx(c, ms(100), upd.as_ptr(), upd.len(), 20, -90),
            MK_RX_TAKEN
        );
        recs.drain(c, 100);
        assert_eq!(
            mk_configure(c, ms(200), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        recs.drain(c, 200);
        // An error path logs a line too, still without any invite bytes.
        assert_eq!(
            mk_configure(c, ms(300), MK_CFG_INVITE, b"nope".as_ptr(), 4),
            MK_ERR_INPUT
        );
    }
    let lines = LOG_LINES.lock().unwrap_or_else(|e| e.into_inner());
    assert!(!lines.is_empty(), "the error path reached the log hook");
    let text = invite.as_bytes();
    let body = &text[9..];
    for line in lines.iter() {
        assert!(!line.windows(9).any(|w| w == b"MESHKEEP:"), "{line:?}");
        assert!(!line.windows(24).any(|w| w == &body[..24]), "{line:?}");
        assert!(!line.windows(text.len()).any(|w| w == text), "{line:?}");
    }
}

#[test]
fn failed_invite_write_retries_on_the_clock_then_faults_and_recovers() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0001);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(100), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let (kind, key, value) = poll_one(c).expect("invite persist");
        assert_eq!(
            (kind, key[0], key[16]),
            (MK_OUT_PERSIST, MK_CLASS_INVITE, ha)
        );
        assert_eq!(mk_persist_done(c, ms(100), false), MK_OK);
        // Other outputs are not held behind the failed record.
        let other = recs.drain_items(c, 100);
        assert!(other.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { channel: Some(ch), .. } if ch == ha)
        )));
        assert!(
            !other
                .iter()
                .any(|it| matches!(it, Item::Persist(k, _) if *k == key))
        );
        assert!(
            poll_one(c).is_none(),
            "the retry is not offered before its time"
        );
        assert_eq!(mk_next_deadline(c), 1_100);

        assert_eq!(mk_tick(c, ms(1_099)), MK_OK);
        assert!(poll_one(c).is_none());
        assert_eq!(mk_tick(c, ms(1_100)), MK_OK);
        let same = poll_one(c).expect("second attempt");
        assert_eq!((same.0, same.1, same.2.clone()), (kind, key, value.clone()));
        assert_eq!(mk_persist_done(c, ms(1_100), false), MK_OK);
        assert_eq!(mk_next_deadline(c), 11_100);

        assert_eq!(mk_tick(c, ms(11_100)), MK_OK);
        let same = poll_one(c).expect("third attempt");
        assert_eq!((same.0, same.1, same.2.clone()), (kind, key, value.clone()));
        assert_eq!(mk_persist_done(c, ms(11_100), false), MK_OK);
        assert_eq!(mk_next_deadline(c), 71_100);

        assert_eq!(mk_tick(c, ms(71_100)), MK_OK);
        let same = poll_one(c).expect("fourth attempt");
        assert_eq!((same.0, same.1, same.2.clone()), (kind, key, value.clone()));
        assert_eq!(mk_persist_done(c, ms(71_100), false), MK_OK);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.faults & 1, 1, "the fourth failure is a storage fault");
        assert_eq!(mk_next_deadline(c), 671_100);
        let (fk, _, fv) = poll_one(c).expect("StorageFault event");
        assert_eq!(fk, MK_OUT_EVENT);
        assert_eq!(decode_event(&fv), ApiEvent::StorageFault);
        assert!(poll_one(c).is_none());

        assert_eq!(mk_tick(c, ms(671_100)), MK_OK);
        let same = poll_one(c).expect("fault retry");
        assert_eq!((same.0, same.1, same.2.clone()), (kind, key, value.clone()));
        recs.0.push((key, value));
        assert_eq!(mk_persist_done(c, ms(671_100), true), MK_OK);
        let (rk, _, rv) = poll_one(c).expect("StorageRecovered event");
        assert_eq!(rk, MK_OUT_EVENT);
        assert_eq!(decode_event(&rv), ApiEvent::StorageRecovered);
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.faults & 1, 0);
        let _ = recs.drain_items(c, 671_100);
    }
}

#[test]
fn failed_leave_delete_is_retried_once() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0002);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(1_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        let (kind, key, value) = poll_one(c).expect("first delete");
        assert_eq!((kind, value.len()), (MK_OUT_PERSIST, 0));
        assert_eq!(key[16], ha);
        assert_ne!(key[0], MK_CLASS_INVITE, "the invite record is deleted last");
        assert_eq!(mk_persist_done(c, ms(1_000), false), MK_OK);
        let rest = recs.drain_items(c, 1_000);
        assert!(rest.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::ChannelRemoved { channel: Some(ch) } if ch == ha)
        )));
        assert!(
            !rest
                .iter()
                .any(|it| matches!(it, Item::Persist(k, _) if *k == key))
        );
        assert!(poll_one(c).is_none());
        assert_eq!(mk_next_deadline(c), 2_000);
        assert_eq!(mk_tick(c, ms(1_999)), MK_OK);
        assert!(poll_one(c).is_none());
        assert_eq!(mk_tick(c, ms(2_000)), MK_OK);
        let same = poll_one(c).expect("retried delete");
        assert_eq!((same.0, same.1, same.2), (MK_OUT_PERSIST, key, Vec::new()));
        recs.0.retain(|(k, _)| *k != key);
        assert_eq!(mk_persist_done(c, ms(2_000), true), MK_OK);
        let tail = recs.drain_items(c, 2_000);
        assert!(tail.iter().any(|it| matches!(
            it,
            Item::Persist(k, v) if k[0] == MK_CLASS_INVITE && k[16] == ha && v.is_empty()
        )));
        assert!(recs.keys_for(ha).is_empty());
    }
}

#[test]
fn failed_depot_delete_is_retried_on_the_clock() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!((o.kind, o.key[0]), (MK_OUT_PERSIST, CLASS_DEPOT));
    assert!(!o.value.is_empty());
    n.persist_done(at(0), true).unwrap();
    n.configure(at(1_000), MK_CFG_DEPOT_REMOVE, &DEPOT.0)
        .unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(
        (o.kind, o.key[0], o.value.len()),
        (MK_OUT_PERSIST, CLASS_DEPOT, 0)
    );
    let key = o.key;
    n.persist_done(at(1_000), false).unwrap();
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
    assert_eq!(n.next_deadline(), Some(2_000));
    n.tick(at(1_999)).unwrap();
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
    n.tick(at(2_000)).unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!((o.kind, o.key, o.value.len()), (MK_OUT_PERSIST, key, 0));
    n.persist_done(at(2_000), true).unwrap();
    assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
}

#[test]
fn power_cut_after_each_leave_delete_still_rebuilds_or_cleans_up() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0003);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        for inv in [&invite_a, &invite_b] {
            assert_eq!(
                mk_configure(c, ms(0), MK_CFG_INVITE, inv.as_ptr(), inv.len()),
                MK_OK
            );
        }
        recs.drain(c, 0);
        for (ch, text, t) in [(ha, "alpha", 1_000u64), (hb, "beta", 1_001)] {
            let cmd = send_cmd(Some(ch), FORMAT_2, text);
            assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
            recs.drain(c, t);
        }
        let initial = recs.0.clone();
        let b_keys_before: Vec<[u8; MK_KEY_LEN]> = initial
            .iter()
            .filter(|(k, _)| matches!(k[0], 1..=3 | 8 | 9) && k[16] == hb)
            .map(|(k, _)| *k)
            .collect();

        // Count the deletes and check the invite record goes last.
        let mut probe = Records(initial.clone());
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &probe.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        probe.drain(c, 0);
        assert_eq!(mk_configure(c, ms(0), MK_CFG_REMOVE_CHANNEL, &ha, 1), MK_OK);
        let items = probe.drain_items(c, 0);
        let deletes: Vec<[u8; MK_KEY_LEN]> = items
            .iter()
            .filter_map(|it| match it {
                Item::Persist(k, v) if v.is_empty() => Some(*k),
                _ => None,
            })
            .collect();
        assert!(deletes.len() >= 2);
        assert_eq!(
            deletes.last().unwrap()[0],
            MK_CLASS_INVITE,
            "invite record deleted last"
        );
        assert!(deletes.iter().all(|k| k[16] == ha));

        for k in 0..=deletes.len() {
            let mut store = Records(initial.clone());
            assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
            for (key, v) in &store.0 {
                assert_eq!(mk_restore(c, key.as_ptr(), v.as_ptr(), v.len()), MK_OK);
            }
            assert_eq!(mk_start(c, ms(0)), MK_OK);
            store.drain(c, 0);
            assert_eq!(
                mk_configure(c, ms(1_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
                MK_OK
            );
            for j in 0..k {
                let (kind, key, value) =
                    poll_one(c).unwrap_or_else(|| panic!("cut {k}: delete {j} missing"));
                assert_eq!((kind, value.len()), (MK_OUT_PERSIST, 0));
                assert_eq!(key[16], ha);
                store.0.retain(|(kk, _)| *kk != key);
                assert_eq!(mk_persist_done(c, ms(1_000), true), MK_OK);
            }

            // Reboot from the records alone after the cut.
            assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
            for (key, v) in &store.0 {
                assert_eq!(mk_restore(c, key.as_ptr(), v.as_ptr(), v.len()), MK_OK);
            }
            assert_eq!(mk_start(c, ms(0)), MK_OK, "reboot after cut {k}");
            store.drain(c, 0);
            let b_keys_after: Vec<[u8; MK_KEY_LEN]> = store
                .0
                .iter()
                .filter(|(key, _)| matches!(key[0], 1..=3 | 8 | 9) && key[16] == hb)
                .map(|(key, _)| *key)
                .collect();
            assert_eq!(b_keys_after.len(), b_keys_before.len(), "B after cut {k}");
            assert!(b_keys_after.iter().all(|k| b_keys_before.contains(k)));
            let invite_left = store
                .0
                .iter()
                .any(|(key, _)| key[0] == MK_CLASS_INVITE && key[16] == ha);
            if invite_left {
                assert_eq!(
                    mk_configure(c, ms(2_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
                    MK_OK
                );
                let again = store.drain_items(c, 2_000);
                assert!(
                    store.keys_for(ha).is_empty(),
                    "can leave again after cut {k}"
                );
                assert!(again.iter().any(|it| matches!(
                    it,
                    Item::Event(e) if matches!(decode_event(e), ApiEvent::ChannelRemoved { channel: Some(ch) } if ch == ha)
                )));
            } else {
                assert!(
                    store.keys_for(ha).is_empty(),
                    "orphan records after cut {k}: {:?}",
                    store.keys_for(ha)
                );
                let left = send_cmd(Some(ha), FORMAT_2, "gone");
                assert_eq!(
                    mk_command(c, ms(3_000), left.as_ptr(), left.len()),
                    MK_ERR_INPUT
                );
            }
        }
    }
}

#[test]
fn leave_of_hash_without_member_deletes_its_orphan_records() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0004);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        for inv in [&invite_a, &invite_b] {
            assert_eq!(
                mk_configure(c, ms(0), MK_CFG_INVITE, inv.as_ptr(), inv.len()),
                MK_OK
            );
        }
        recs.drain(c, 0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "orphan");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        recs.drain(c, 1_000);
        // The invite is lost; the class 1 to 3 records remain.
        recs.0
            .retain(|(k, _)| !(k[0] == MK_CLASS_INVITE && k[16] == ha));
        let orphan_keys = recs.keys_for(ha);
        assert!(!orphan_keys.is_empty());
        assert!(orphan_keys.iter().all(|k| k[0] != MK_CLASS_INVITE));
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(2_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        let items = recs.drain_items(c, 2_000);
        let mut deleted: Vec<[u8; MK_KEY_LEN]> = items
            .iter()
            .filter_map(|it| match it {
                Item::Persist(k, v) if v.is_empty() => Some(*k),
                _ => None,
            })
            .collect();
        let mut expected = orphan_keys.clone();
        deleted.sort();
        expected.sort();
        assert_eq!(deleted, expected);
        assert!(recs.keys_for(ha).is_empty());
        assert!(items.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(decode_event(e), ApiEvent::ChannelRemoved { channel: Some(ch) } if ch == ha)
        )));
        assert!(recs.keys_for(hb).iter().any(|k| k[0] == MK_CLASS_INVITE));
    }
}

#[test]
fn restored_invite_and_configured_invite_keep_the_higher_version() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0005);
    let platform = role_platform(&mut seed, 2);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        for (configured_ver, restored_ver, held_ver) in [(3u16, 1u16, 3u16), (1u16, 2u16, 2u16)] {
            assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
            let configured = invite_text_with([7; 16], configured_ver, 0, u32::MAX, &[DEPOT]);
            let restored = invite_text_with([7; 16], restored_ver, 0, u32::MAX, &[DEPOT]);
            assert_eq!(
                mk_configure(
                    c,
                    ms(0),
                    MK_CFG_INVITE,
                    configured.as_ptr(),
                    configured.len()
                ),
                MK_OK
            );
            let mut key = [0u8; MK_KEY_LEN];
            key[0] = MK_CLASS_INVITE;
            key[16] = ha;
            let mut value = alloc::vec![1u8];
            value.extend_from_slice(restored.as_bytes());
            assert_eq!(
                mk_restore(c, key.as_ptr(), value.as_ptr(), value.len()),
                MK_OK
            );
            assert_eq!(mk_start(c, ms(0)), MK_OK);
            recs.0.clear();
            recs.drain(c, 0);

            let same = invite_update_packet([7; 16], held_ver, 1_800_000_000, &[DEPOT], 1);
            assert_eq!(
                mk_rx(c, ms(100), same.as_ptr(), same.len(), 20, -90),
                MK_RX_TAKEN
            );
            let items = recs.drain_items(c, 100);
            assert!(
                !items
                    .iter()
                    .any(|it| matches!(it, Item::Persist(k, _) if k[0] == MK_CLASS_INVITE)),
                "held version {held_ver} rejects {held_ver}"
            );
            assert!(!items.iter().any(|it| matches!(
                it,
                Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { .. })
            )));

            let next = invite_update_packet([7; 16], held_ver + 1, 1_800_000_000, &[DEPOT], 2);
            assert_eq!(
                mk_rx(c, ms(200), next.as_ptr(), next.len(), 20, -90),
                MK_RX_TAKEN
            );
            let items = recs.drain_items(c, 200);
            assert!(items.iter().any(|it| match it {
                Item::Persist(k, v) if k[0] == MK_CLASS_INVITE => {
                    let inv = Invite::from_text(core::str::from_utf8(&v[1..]).unwrap()).unwrap();
                    inv.version == held_ver + 1
                }
                _ => false,
            }));
            assert!(items.iter().any(|it| matches!(
                it,
                Item::Event(e) if matches!(decode_event(e), ApiEvent::Channel { invite_version, .. } if invite_version == held_ver + 1)
            )));
        }
    }
}

#[test]
fn class8_restore_rejects_nonzero_id_bytes() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0006);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        let mut value = alloc::vec![1u8];
        value.extend_from_slice(invite.as_bytes());
        for pos in [1usize, 8, 15] {
            let mut key = [0u8; MK_KEY_LEN];
            key[0] = MK_CLASS_INVITE;
            key[pos] = 1;
            key[16] = ha;
            assert_eq!(
                mk_restore(c, key.as_ptr(), value.as_ptr(), value.len()),
                MK_ERR_INPUT,
                "id byte {} nonzero",
                pos - 1
            );
        }
    }
}

#[test]
fn failed_start_keeps_restored_invites_for_retry() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0007);
    let platform = role_platform(&mut seed, 1);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite_b.as_ptr(), invite_b.len()),
            MK_OK
        );
        let mut key = [0u8; MK_KEY_LEN];
        key[0] = MK_CLASS_INVITE;
        key[16] = ha;
        let mut value = alloc::vec![1u8];
        value.extend_from_slice(invite_a.as_bytes());
        assert_eq!(
            mk_restore(c, key.as_ptr(), value.as_ptr(), value.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_ERR_FULL);
        assert_eq!(mk_configure(c, ms(0), MK_CFG_REMOVE_CHANNEL, &hb, 1), MK_OK);
        let _ = recs.drain_items(c, 0);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "there");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let cmd_b = send_cmd(Some(hb), FORMAT_2, "gone");
        assert_eq!(
            mk_command(c, ms(1_000), cmd_b.as_ptr(), cmd_b.len()),
            MK_ERR_INPUT
        );
    }
}

#[test]
fn member_records_restored_before_the_invite_rebuild_the_channel() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0008);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "first");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        let id1 = events
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued");
        let stored = recs.0.clone();

        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in stored.iter().filter(|(k, _)| k[0] != MK_CLASS_INVITE) {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        for (k, v) in stored.iter().filter(|(k, _)| k[0] == MK_CLASS_INVITE) {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);

        let cmd2 = send_cmd(Some(ha), FORMAT_2, "second");
        assert_eq!(mk_command(c, ms(5_000), cmd2.as_ptr(), cmd2.len()), MK_OK);
        let mut events2 = Vec::new();
        recs.drain_into(c, 5_000, &mut events2);
        let id2 = events2
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    ..
                } if ch == ha => Some(id),
                _ => None,
            })
            .expect("queued after rebuild");
        assert_eq!(id2.sender_epoch, id1.sender_epoch);
        assert_eq!(id2.sequence, id1.sequence + 1);
    }
}

#[test]
fn retry_wait_does_not_block_other_channel_or_depot_transmits() {
    let mut n = Node::new(
        Xorshift(0x5eed_0313_0000_0009),
        PREFIX,
        Some((40, 4096)),
        None,
    );
    n.max_member_channels = 2;
    let invite_b = invite_text_with([8; 16], 1, 0, u32::MAX, &[DEPOT]);
    let invite_a = invite_text_with([9; 16], 1, 0, u32::MAX, &[DEPOT]);
    let hb = hash_of(8);
    let ha = hash_of(9);
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.configure(at(0), MK_CFG_INVITE, invite_b.as_bytes())
        .unwrap();
    n.start(at(0)).unwrap();
    drain(&mut n, at(0));
    assert!(n.on_rx(at(1_000), &sealed_grp(), 20, -90).unwrap());

    // The invite write on channel A fails once.
    n.configure(at(1_000), MK_CFG_INVITE, invite_a.as_bytes())
        .unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(o.kind, MK_OUT_PERSIST);
    assert_eq!((o.key[0], o.key[16]), (MK_CLASS_INVITE, ha));
    let invite_key = o.key;
    n.persist_done(at(1_000), false).unwrap();
    drain(&mut n, at(1_000));

    // Another channel's message transmits during the retry wait.
    let cmd_b = send_cmd(Some(hb), FORMAT_2, "beta");
    n.command(at(1_300), &cmd_b).unwrap();
    drain(&mut n, at(1_300));
    let tx_b = n
        .poll_transmit(at(1_300), MK_TX_MAX)
        .unwrap()
        .expect("channel B transmits during the retry wait");
    assert_eq!(tx_b.class, MK_TX_MEMBER);
    let pkt_b = RawPacket::decode(&tx_b.raw).unwrap();
    assert_eq!(pkt_b.payload[0], hb);

    // Run to the depot's announcement at 20 s; the invite retry due at 2 s
    // is offered and fails again, then the depot packet still goes out.
    let mut now = 21_000;
    n.tick(at(now)).unwrap();
    loop {
        match n.poll_output(MK_RECORD_MAX).unwrap() {
            None => break,
            Some(o) => {
                if o.kind == MK_OUT_PERSIST {
                    let ok = o.key != invite_key;
                    n.persist_done(at(now), ok).unwrap();
                }
            }
        }
    }
    let mut depot_tx = None;
    while now < 30_000 {
        if let Some(t) = n.poll_transmit(at(now), MK_TX_MAX).unwrap() {
            depot_tx = Some(t);
            break;
        }
        now += 1;
        n.tick(at(now)).unwrap();
        loop {
            match n.poll_output(MK_RECORD_MAX).unwrap() {
                None => break,
                Some(o) => {
                    if o.kind == MK_OUT_PERSIST {
                        let ok = o.key != invite_key;
                        n.persist_done(at(now), ok).unwrap();
                    }
                }
            }
        }
    }
    let tx = depot_tx.expect("the depot transmits during the retry wait");
    assert_eq!(tx.class, MK_TX_ANNOUNCE);
    assert_eq!(
        RawPacket::decode(&tx.raw).unwrap().payload_type,
        PT_RAW_CUSTOM
    );

    // A send on the channel whose invite is still unsaved does not transmit.
    let cmd_a = send_cmd(Some(ha), FORMAT_2, "alpha");
    n.command(at(now), &cmd_a).unwrap();
    drain(&mut n, at(now));
    assert!(n.poll_transmit(at(now), MK_TX_MAX).unwrap().is_none());
}

#[test]
fn depot_only_fault_events_stay_format_1() {
    let mut n = node();
    n.configure(at(0), MK_CFG_DEPOT_CHANNEL, &provisioning())
        .unwrap();
    n.start(at(0)).unwrap();
    drain(&mut n, at(0));
    n.configure(at(1_000), MK_CFG_DEPOT_REMOVE, &DEPOT.0)
        .unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(
        (o.kind, o.key[0], o.value.len()),
        (MK_OUT_PERSIST, CLASS_DEPOT, 0)
    );
    let key = o.key;
    n.persist_done(at(1_000), false).unwrap();
    for now in [2_000u64, 12_000, 72_000] {
        assert!(n.poll_output(MK_RECORD_MAX).unwrap().is_none());
        n.tick(at(now)).unwrap();
        let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
        assert_eq!((o.kind, o.key, o.value.len()), (MK_OUT_PERSIST, key, 0));
        n.persist_done(at(now), false).unwrap();
    }
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(o.kind, MK_OUT_EVENT);
    assert_eq!(o.value, alloc::vec![MK_FORMAT, MK_EV_STORAGE_FAULT]);
    n.tick(at(672_000)).unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!((o.kind, o.key, o.value.len()), (MK_OUT_PERSIST, key, 0));
    n.persist_done(at(672_000), true).unwrap();
    let o = n.poll_output(MK_RECORD_MAX).unwrap().unwrap();
    assert_eq!(o.kind, MK_OUT_EVENT);
    assert_eq!(o.value, alloc::vec![MK_FORMAT, MK_EV_STORAGE_RECOVERED]);
}

#[test]
fn leave_delete_does_not_overtake_a_failed_write_of_the_same_key() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0010);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(100), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        let (kind, key, value) = poll_one(c).expect("invite persist");
        assert_eq!(
            (kind, key[0], key[16]),
            (MK_OUT_PERSIST, MK_CLASS_INVITE, ha)
        );
        assert_eq!(mk_persist_done(c, ms(100), false), MK_OK);
        // Leave while the invite write is still pending.
        assert_eq!(
            mk_configure(c, ms(200), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        let during = recs.drain_items(c, 200);
        assert!(
            !during
                .iter()
                .any(|it| matches!(it, Item::Persist(k, v) if *k == key && v.is_empty())),
            "the delete must not overtake the pending invite write"
        );
        assert_eq!(mk_tick(c, ms(1_100)), MK_OK);
        let retried = poll_one(c).expect("invite retry");
        assert_eq!((retried.0, retried.1, retried.2), (kind, key, value));
        assert_eq!(mk_persist_done(c, ms(1_100), true), MK_OK);
        let after = recs.drain_items(c, 1_100);
        let deletes: Vec<[u8; MK_KEY_LEN]> = after
            .iter()
            .filter_map(|it| match it {
                Item::Persist(k, v) if v.is_empty() => Some(*k),
                _ => None,
            })
            .collect();
        assert!(
            deletes.contains(&key),
            "the invite delete follows its write"
        );
        assert!(recs.keys_for(ha).is_empty());
    }
}

#[test]
fn failed_member_delete_holds_the_invite_delete_and_reboot_is_not_stranded() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0313_0000_0011);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "held");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        recs.drain(c, 1_000);
        assert!(
            recs.0
                .iter()
                .any(|(k, _)| k[0] == MK_CLASS_INVITE && k[16] == ha)
        );

        assert_eq!(
            mk_configure(c, ms(2_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        let (kind, key, value) = poll_one(c).expect("first delete");
        assert_eq!((kind, value.len()), (MK_OUT_PERSIST, 0));
        assert_ne!(key[0], MK_CLASS_INVITE);
        assert_eq!(mk_persist_done(c, ms(2_000), false), MK_OK);

        // Other deletes may proceed, but the invite delete waits while a
        // record of this channel is failed.
        let during = recs.drain_items(c, 2_000);
        assert!(
            !during.iter().any(|it| matches!(it, Item::Persist(k, v)
                if k[0] == MK_CLASS_INVITE && k[16] == ha && v.is_empty())),
            "the invite delete must not overtake a failed delete of its channel"
        );
        assert!(
            recs.0
                .iter()
                .any(|(k, _)| k[0] == MK_CLASS_INVITE && k[16] == ha)
        );

        // Power cut before the retry. The invite is still there, so the
        // channel rebuilds and can be left again cleanly.
        let stored = recs.0.clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(
                mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()),
                MK_OK,
                "restore key {k:02x?}"
            );
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let next = send_cmd(Some(ha), FORMAT_2, "after");
        assert_eq!(mk_command(c, ms(3_000), next.as_ptr(), next.len()), MK_OK);
        recs.drain(c, 3_000);
        assert_eq!(
            mk_configure(c, ms(4_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        recs.drain(c, 4_000);
        assert!(recs.keys_for(ha).is_empty());
    }
}

// ---- client references and ReportState (S06) ----

#[test]
fn repeated_reference_queues_one_message_and_emits_queued_twice() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0001);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x0102_0304_0506_0708, 7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);

        let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, "same");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let items = recs.drain_items(c, 1_000);
        let mut queued = 0;
        let mut id = None;
        for it in &items {
            if let Item::Event(e) = it
                && let ApiEvent::Queued {
                    channel,
                    id: got,
                    reference: got_ref,
                    text,
                    ..
                } = decode_event(e)
                && channel == Some(ha)
            {
                queued += 1;
                id = Some(got);
                assert_eq!(got_ref, reference);
                assert_eq!(text, "same");
            }
        }
        assert_eq!(queued, 1);
        let id = id.expect("queued id");
        let refs = items
            .iter()
            .find_map(|it| match it {
                Item::Persist(k, v) if k[0] == MK_CLASS_REFS && k[16] == ha => {
                    assert!(k[1..16].iter().all(|&b| b == 0));
                    Some(v.clone())
                }
                _ => None,
            })
            .expect("class 9 record");
        assert_eq!(refs.len(), 2 + 30);
        assert_eq!((refs[0], refs[1]), (1, 1));
        assert_eq!(&refs[2..14], &reference);
        let msg_record_at = items
            .iter()
            .position(|it| matches!(it, Item::Persist(k, _) if k[0] == 2 && k[16] == ha))
            .expect("message record");
        let refs_at = items
            .iter()
            .position(|it| matches!(it, Item::Persist(k, _) if k[0] == MK_CLASS_REFS))
            .expect("refs record");
        assert!(msg_record_at < refs_at);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
        let (_, class, _) = next_member_tx(c, 1_000).expect("first flood");
        assert_eq!(class, MK_TX_MEMBER);

        // The same reference again queues nothing and emits Queued again.
        let again = send_ref_cmd(Some(ha), FORMAT_2, reference, "ignored text");
        assert_eq!(mk_command(c, ms(2_000), again.as_ptr(), again.len()), MK_OK);
        let items = recs.drain_items(c, 2_000);
        let queued: Vec<ApiEvent> = items
            .iter()
            .filter_map(|it| match it {
                Item::Event(e) => Some(decode_event(e)),
                _ => None,
            })
            .filter_map(|e| match e {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id: got,
                    reference: got_ref,
                    text,
                    ..
                } if ch == ha => Some(ApiEvent::Queued {
                    channel: Some(ch),
                    id: got,
                    reference: got_ref,
                    sender_ts: 0,
                    text,
                }),
                _ => None,
            })
            .collect();
        // Keep only the shape: one Queued event, same id, reference and text.
        assert_eq!(queued.len(), 1);
        assert!(items.iter().all(|it| !matches!(it, Item::Persist(_, _))));
        match &queued[0] {
            ApiEvent::Queued {
                id: got,
                reference: got_ref,
                text,
                ..
            } => {
                assert_eq!(*got, id);
                assert_eq!(*got_ref, reference);
                assert_eq!(text, "same");
            }
            _ => unreachable!(),
        }
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
        assert!(next_member_tx(c, 2_000).is_none());

        // Leaving deletes the class 9 record with the channel.
        assert_eq!(
            mk_configure(c, ms(3_000), MK_CFG_REMOVE_CHANNEL, &ha, 1),
            MK_OK
        );
        let items = recs.drain_items(c, 3_000);
        assert!(items.iter().any(|it| matches!(
            it,
            Item::Persist(k, v) if k[0] == MK_CLASS_REFS && k[16] == ha && v.is_empty()
        )));
        assert!(recs.keys_for(ha).is_empty());
    }
}

#[test]
fn repeated_reference_after_rebuild_queues_one_message() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0002);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x1111_2222_3333_4444, 1);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, "kept");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let items = recs.drain_items(c, 1_000);
        let id = items
            .iter()
            .find_map(|it| match it {
                Item::Event(e) => match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == ha => Some(id),
                    _ => None,
                },
                _ => None,
            })
            .expect("queued");
        let stored = recs.0.clone();
        assert!(
            stored
                .iter()
                .any(|(k, v)| k[0] == MK_CLASS_REFS && k[16] == ha && v.len() == 32)
        );

        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);

        let again = send_ref_cmd(Some(ha), FORMAT_2, reference, "other");
        assert_eq!(mk_command(c, ms(2_000), again.as_ptr(), again.len()), MK_OK);
        let items = recs.drain_items(c, 2_000);
        let queued: Vec<ApiEvent> = items
            .iter()
            .filter_map(|it| match it {
                Item::Event(e) => Some(decode_event(e)),
                _ => None,
            })
            .filter_map(|e| match e {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id: got,
                    reference: got_ref,
                    text,
                    ..
                } if ch == ha => Some(ApiEvent::Queued {
                    channel: Some(ch),
                    id: got,
                    reference: got_ref,
                    sender_ts: 0,
                    text,
                }),
                _ => None,
            })
            .collect();
        assert_eq!(queued.len(), 1);
        match &queued[0] {
            ApiEvent::Queued {
                id: got,
                reference: got_ref,
                text,
                ..
            } => {
                assert_eq!(*got, id);
                assert_eq!(*got_ref, reference);
                assert_eq!(text, "kept");
            }
            _ => unreachable!(),
        }
        assert!(items.iter().all(|it| !matches!(it, Item::Persist(_, _))));
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
    }
}

#[test]
fn rebuild_before_message_record_is_durable_accepts_the_resend() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0003);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x2222_3333_4444_5555, 9);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, "fresh");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        // Persist the stream record, then cut power when the message record
        // is offered and before it is answered. Neither class 2 nor class 9
        // reached the store.
        let mut saw_message = false;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_EVENT {
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            if key[0] == 1 && !value.is_empty() {
                recs.0.retain(|(k, _)| *k != key);
                recs.0.push((key, value));
                assert_eq!(mk_persist_done(c, ms(1_000), true), MK_OK);
                continue;
            }
            assert_eq!(key[0], 2);
            saw_message = true;
            break;
        }
        assert!(saw_message, "cut at the message record");
        let stored = recs.0.clone();
        assert!(
            stored
                .iter()
                .all(|(k, _)| k[0] != 2 && k[0] != MK_CLASS_REFS)
        );

        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 0);

        let resend = send_ref_cmd(Some(ha), FORMAT_2, reference, "fresh");
        assert_eq!(
            mk_command(c, ms(2_000), resend.as_ptr(), resend.len()),
            MK_OK
        );
        let items = recs.drain_items(c, 2_000);
        assert!(items.iter().any(|it| match it {
            Item::Event(e) => matches!(
                decode_event(e),
                ApiEvent::Queued { channel: Some(ch), reference: r, .. } if ch == ha && r == reference
            ),
            _ => false,
        }));
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
    }
}

#[test]
fn two_install_ids_never_match_each_other() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0004);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let r1 = client_ref(0x0101_0101_0101_0101, 5);
    let r2 = client_ref(0x0202_0202_0202_0202, 5);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        for (i, r) in [r1, r2].into_iter().enumerate() {
            let cmd = send_ref_cmd(Some(ha), FORMAT_2, r, "both");
            assert_eq!(
                mk_command(c, ms(1_000 + i as u64), cmd.as_ptr(), cmd.len()),
                MK_OK
            );
            recs.drain(c, 1_000 + i as u64);
        }
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 2);
        // Repeating the first reference still matches only its own message.
        let again = send_ref_cmd(Some(ha), FORMAT_2, r1, "both");
        assert_eq!(mk_command(c, ms(2_000), again.as_ptr(), again.len()), MK_OK);
        let items = recs.drain_items(c, 2_000);
        assert_eq!(
            items
                .iter()
                .filter(|it| match it {
                    Item::Event(e) => matches!(
                        decode_event(e),
                        ApiEvent::Queued { channel: Some(ch), reference, .. }
                            if ch == ha && reference == r1
                    ),
                    _ => false,
                })
                .count(),
            1
        );
        assert!(items.iter().all(|it| !matches!(it, Item::Persist(_, _))));
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 2);
    }
}

#[test]
fn thirty_third_reference_drops_the_oldest() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0005);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let install = 0x0102_0304_0506_0708;
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let mut t = 1_000u64;
        for i in 0..33u32 {
            let r = client_ref(install, i);
            let cmd = send_ref_cmd(Some(ha), FORMAT_2, r, "msg");
            assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
            let items = recs.drain_items(c, t);
            let id = items
                .iter()
                .find_map(|it| match it {
                    Item::Event(e) => match decode_event(e) {
                        ApiEvent::Queued {
                            channel: Some(ch),
                            id,
                            ..
                        } if ch == ha => Some(id),
                        _ => None,
                    },
                    _ => None,
                })
                .expect("queued");
            t += 10;
            let disc = ApiCommand::Discard {
                channel: Some(ha),
                id,
            }
            .encode(FORMAT_2)
            .unwrap();
            assert_eq!(mk_command(c, ms(t), disc.as_ptr(), disc.len()), MK_OK);
            recs.drain_items(c, t);
            t += 10;
        }
        let val = recs
            .0
            .iter()
            .find_map(|(k, v)| (k[0] == MK_CLASS_REFS && k[16] == ha).then_some(v))
            .expect("class 9 record");
        assert_eq!((val[0], val[1]), (1, 32));
        assert_eq!(val.len(), 2 + 32 * 30);
        for i in 0..32u32 {
            let at = 2 + i as usize * 30;
            assert_eq!(&val[at..at + 12], &client_ref(install, i + 1));
        }

        // A reference that was dropped is new again and queues a message.
        let dropped = client_ref(install, 0);
        let cmd = send_ref_cmd(Some(ha), FORMAT_2, dropped, "again");
        assert_eq!(mk_command(c, ms(t), cmd.as_ptr(), cmd.len()), MK_OK);
        let items = recs.drain_items(c, t);
        assert!(items.iter().any(|it| match it {
            Item::Event(e) => matches!(
                decode_event(e),
                ApiEvent::Queued { channel: Some(ch), reference, .. }
                    if ch == ha && reference == dropped
            ),
            _ => false,
        }));
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
    }
}

#[test]
fn report_state_after_rebuild_reproduces_states() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0006);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let r1 = client_ref(0xaaaa_bbbb_cccc_dddd, 1);
    let r2 = client_ref(0xaaaa_bbbb_cccc_dddd, 2);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let mut before: Vec<(meshkeep_core::MessageId, OutboxState)> = Vec::new();

        let cmd1 = send_ref_cmd(Some(ha), FORMAT_2, r1, "alpha");
        assert_eq!(mk_command(c, ms(1_000), cmd1.as_ptr(), cmd1.len()), MK_OK);
        let items = recs.drain_items(c, 1_000);
        let id1 = items
            .iter()
            .find_map(|it| match it {
                Item::Event(e) => match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == ha => Some(id),
                    _ => None,
                },
                _ => None,
            })
            .expect("id1");
        for it in &items {
            if let Item::Event(e) = it
                && let ApiEvent::State {
                    channel: Some(ch),
                    id,
                    state,
                } = decode_event(e)
                && ch == ha
            {
                remember_state(&mut before, id, state);
            }
        }
        let (_, _, handle) = next_member_tx(c, 1_000).expect("alpha flood");
        let handle = handle.expect("handle");
        let trans = transmitted_cmd(handle, FORMAT_2);
        assert_eq!(mk_command(c, ms(1_100), trans.as_ptr(), trans.len()), MK_OK);
        let items = recs.drain_items(c, 1_100);
        for it in &items {
            if let Item::Event(e) = it
                && let ApiEvent::State {
                    channel: Some(ch),
                    id,
                    state,
                } = decode_event(e)
                && ch == ha
            {
                remember_state(&mut before, id, state);
            }
        }

        let cmd2 = send_ref_cmd(Some(ha), FORMAT_2, r2, "beta");
        assert_eq!(mk_command(c, ms(2_000), cmd2.as_ptr(), cmd2.len()), MK_OK);
        let items = recs.drain_items(c, 2_000);
        let id2 = items
            .iter()
            .find_map(|it| match it {
                Item::Event(e) => match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == ha => Some(id),
                    _ => None,
                },
                _ => None,
            })
            .expect("id2");
        for it in &items {
            if let Item::Event(e) = it
                && let ApiEvent::State {
                    channel: Some(ch),
                    id,
                    state,
                } = decode_event(e)
                && ch == ha
            {
                remember_state(&mut before, id, state);
            }
        }
        assert_eq!(state_of(&before, id1), Some(OutboxState::Sent));
        assert_eq!(state_of(&before, id2), Some(OutboxState::Queued));

        // Rebuild from records alone, then ask for the state report.
        let stored = recs.0.clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let rep = report_cmd(false, Some(ha));
        assert_eq!(mk_command(c, ms(3_000), rep.as_ptr(), rep.len()), MK_OK);
        let items = recs.drain_items(c, 3_000);
        let events: Vec<ApiEvent> = items
            .iter()
            .filter_map(|it| match it {
                Item::Event(e) => Some(decode_event(e)),
                _ => None,
            })
            .collect();
        assert!(matches!(
            events.first(),
            Some(ApiEvent::Channel {
                channel: Some(ch),
                invite_version: 1,
                valid_from: 0,
                valid_until: u32::MAX,
                depots,
                name,
            }) if *ch == ha && depots == &alloc::vec![DEPOT] && name == "Test"
        ));
        let mut reported_states: Vec<(meshkeep_core::MessageId, OutboxState)> = Vec::new();
        let mut queued_ids = Vec::new();
        let mut i = 1;
        while let Some(ApiEvent::Queued {
            channel: Some(ch),
            id,
            reference,
            sender_ts: _,
            text,
        }) = events.get(i)
        {
            assert_eq!(*ch, ha);
            queued_ids.push((*id, *reference, text.clone()));
            let Some(ApiEvent::State {
                channel: Some(ch),
                id: state_id,
                state,
            }) = events.get(i + 1)
            else {
                panic!("Queued must be followed by State: {:?}", events);
            };
            assert_eq!((*ch, *state_id), (ha, *id));
            remember_state(&mut reported_states, *id, *state);
            i += 2;
        }
        assert_eq!(queued_ids.len(), 2);
        assert!(queued_ids.contains(&(id1, r1, "alpha".into())));
        assert!(queued_ids.contains(&(id2, r2, "beta".into())));
        assert_eq!(reported_states, before);
        let refs_at = events
            .iter()
            .position(|e| matches!(e, ApiEvent::References { .. }))
            .expect("References");
        assert!(matches!(
            &events[refs_at],
            ApiEvent::References { channel: Some(ch), references }
                if *ch == ha && references == &alloc::vec![(r1, id1), (r2, id2)]
        ));
        assert!(i <= refs_at);
        assert!(matches!(
            events.last(),
            Some(ApiEvent::ReportDone {
                all: false,
                channel: Some(ch),
            }) if *ch == ha
        ));
        assert!(!events.iter().any(|e| matches!(e, ApiEvent::StorageFault)));

        // ReportState all carries the same per-channel report and closes with
        // all = 1.
        let rep_all = report_cmd(true, None);
        assert_eq!(
            mk_command(c, ms(4_000), rep_all.as_ptr(), rep_all.len()),
            MK_OK
        );
        let items = recs.drain_items(c, 4_000);
        let events: Vec<ApiEvent> = items
            .iter()
            .filter_map(|it| match it {
                Item::Event(e) => Some(decode_event(e)),
                _ => None,
            })
            .collect();
        assert!(matches!(
            events.last(),
            Some(ApiEvent::ReportDone {
                all: true,
                channel: Some(0),
            })
        ));
    }
}

#[test]
fn reference_record_waits_for_its_own_message_record() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0008);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x4444_5555_6666_7777, 3);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd_a = send_ref_cmd(Some(ha), FORMAT_2, [0; 12], "alpha");
        assert_eq!(mk_command(c, ms(1_000), cmd_a.as_ptr(), cmd_a.len()), MK_OK);
        recs.drain(c, 1_000);
        let (_, _, handle_a) = next_member_tx(c, 1_000).expect("alpha flood");
        let handle_a = handle_a.expect("alpha handle");

        // Report A transmitted, then send B with its reference before any
        // output is flushed. The old message's class 2 update must not arm
        // the new reference record.
        let trans = transmitted_cmd(handle_a, FORMAT_2);
        assert_eq!(mk_command(c, ms(1_100), trans.as_ptr(), trans.len()), MK_OK);
        let cmd_b = send_ref_cmd(Some(ha), FORMAT_2, reference, "bravo");
        assert_eq!(mk_command(c, ms(1_101), cmd_b.as_ptr(), cmd_b.len()), MK_OK);

        let mut id_b = None;
        let mut saw_refs = false;
        let mut now = 1_101u64;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_EVENT {
                if let ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    reference: r,
                    ..
                } = decode_event(&value)
                    && ch == ha
                    && r == reference
                {
                    id_b = Some(id);
                }
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            recs.0.retain(|(k, _)| *k != key);
            if !value.is_empty() {
                recs.0.push((key, value));
            }
            assert_eq!(mk_persist_done(c, ms(now), true), MK_OK);
            if key[0] == MK_CLASS_REFS {
                saw_refs = true;
                let id = id_b.expect("B queued before the reference record");
                let mk = meshkeep_core::RecordKey::message(&id);
                let mut want = [0u8; MK_KEY_LEN];
                want[0] = 2;
                want[1..16].copy_from_slice(&mk.id[..15]);
                want[16] = ha;
                assert!(
                    recs.0.iter().any(|(k, _)| *k == want),
                    "B's own class 2 record was durable before class 9"
                );
                break;
            }
            now += 1;
        }
        assert!(saw_refs, "class 9 record offered");
        let id_b = id_b.expect("B id");

        // Power cut after the reference record. B must survive and a resend
        // of R must be answered Queued for B, not a made-up state.
        let stored = recs.0.clone();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 2);

        let resend = send_ref_cmd(Some(ha), FORMAT_2, reference, "bravo");
        assert_eq!(
            mk_command(c, ms(2_000), resend.as_ptr(), resend.len()),
            MK_OK
        );
        let items = recs.drain_items(c, 2_000);
        let mut queued_b = false;
        for it in &items {
            if let Item::Event(e) = it {
                match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        reference: r,
                        text,
                        ..
                    } if ch == ha && r == reference => {
                        assert_eq!(id, id_b);
                        assert_eq!(text, "bravo");
                        queued_b = true;
                    }
                    ApiEvent::State {
                        channel: Some(ch),
                        id,
                        state: OutboxState::Retired { .. },
                    } if ch == ha && id == id_b => {
                        panic!("B reported retired after reboot");
                    }
                    _ => {}
                }
            }
        }
        assert!(queued_b, "resend emits Queued for B");
        assert!(items.iter().all(|it| !matches!(it, Item::Persist(_, _))));
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 2);
    }
}

#[test]
fn discarded_referenced_message_clears_wait_and_next_send_transmits() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0011);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let r1 = client_ref(0x1010_2020_3030_4040, 1);
    let r2 = client_ref(0x1010_2020_3030_4040, 2);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd_b = send_ref_cmd(Some(ha), FORMAT_2, r1, "bee");
        assert_eq!(mk_command(c, ms(1_000), cmd_b.as_ptr(), cmd_b.len()), MK_OK);
        // Take only B's Queued event before its records are offered.
        let (kind, _, value) = poll_one(c).expect("B queued event");
        assert_eq!(kind, MK_OUT_EVENT);
        let id_b = match decode_event(&value) {
            ApiEvent::Queued {
                channel: Some(ch),
                id,
                reference,
                ..
            } if ch == ha && reference == r1 => id,
            _ => panic!("B queued"),
        };
        let disc = ApiCommand::Discard {
            channel: Some(ha),
            id: id_b,
        }
        .encode(FORMAT_2)
        .unwrap();
        assert_eq!(mk_command(c, ms(1_100), disc.as_ptr(), disc.len()), MK_OK);
        recs.drain_items(c, 1_100);
        assert!(recs.0.iter().all(|(k, _)| k[0] != 2 || k[16] != ha));
        let val = recs
            .0
            .iter()
            .find_map(|(k, v)| (k[0] == MK_CLASS_REFS && k[16] == ha).then_some(v))
            .expect("class 9 written with B's outcome");
        assert_eq!((val[0], val[1]), (1, 1));
        assert_eq!(&val[2..14], &r1);

        let cmd_c = send_ref_cmd(Some(ha), FORMAT_2, r2, "cee");
        assert_eq!(mk_command(c, ms(2_000), cmd_c.as_ptr(), cmd_c.len()), MK_OK);
        let items = recs.drain_items(c, 2_000);
        assert!(items.iter().any(|it| match it {
            Item::Event(e) => matches!(
                decode_event(e),
                ApiEvent::Queued { channel: Some(ch), reference, .. }
                    if ch == ha && reference == r2
            ),
            _ => false,
        }));
        let val = recs
            .0
            .iter()
            .find_map(|(k, v)| (k[0] == MK_CLASS_REFS && k[16] == ha).then_some(v))
            .expect("class 9 with B and C");
        assert_eq!((val[0], val[1]), (1, 2));
        assert_eq!(&val[2..14], &r1);
        assert_eq!(&val[32..44], &r2);

        let keys = MemberKeys::derive(&ChannelSecret([7; 16]));
        let mut c_transmits = false;
        while let Some((raw, class, _)) = next_member_tx(c, 2_000) {
            assert_eq!(class, MK_TX_MEMBER);
            let pkt = RawPacket::decode(&raw).unwrap();
            let rec = channel::open(&keys, &pkt.payload).unwrap();
            if let meshkeep_core::Opened::Known {
                content: meshkeep_core::Content::Text(text),
                ..
            } = meshkeep_core::record::open(&keys, &rec).unwrap()
                && text.as_str() == "cee"
            {
                c_transmits = true;
                break;
            }
        }
        assert!(c_transmits, "C transmits after B was discarded");
    }
}

#[test]
fn failed_referenced_message_write_retries_without_wedging() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0012);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x5050_6060_7070_8080, 5);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, "held");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut failed = false;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_EVENT {
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            if key[0] == 1 && !value.is_empty() {
                recs.0.retain(|(k, _)| *k != key);
                recs.0.push((key, value));
                assert_eq!(mk_persist_done(c, ms(1_000), true), MK_OK);
                continue;
            }
            assert_eq!(key[0], 2);
            assert!(!value.is_empty());
            assert_eq!(mk_persist_done(c, ms(1_000), false), MK_OK);
            failed = true;
            break;
        }
        assert!(failed, "class 2 write attempted and failed");
        assert!(poll_one(c).is_none(), "class 9 waits for class 2");
        assert!(next_member_tx(c, 1_000).is_none(), "nothing transmits");

        let due = mk_next_deadline(c);
        assert_ne!(due, MK_NO_DEADLINE);
        assert!(due > 1_000);
        assert_eq!(mk_tick(c, ms(due)), MK_OK);
        let mut retried = None;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_EVENT {
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            if key[0] == 2 {
                retried = Some((key, value));
                break;
            }
            recs.0.retain(|(k, _)| *k != key);
            recs.0.push((key, value));
            assert_eq!(mk_persist_done(c, ms(due), true), MK_OK);
        }
        let (key, value) = retried.expect("class 2 retried");
        assert!(!value.is_empty());
        recs.0.retain(|(k, _)| *k != key);
        recs.0.push((key, value));
        assert_eq!(mk_persist_done(c, ms(due), true), MK_OK);
        let (kind, key, value) = poll_one(c).expect("class 9 after retry");
        assert_eq!(kind, MK_OUT_PERSIST);
        assert_eq!(key[0], MK_CLASS_REFS);
        recs.0.retain(|(k, _)| *k != key);
        recs.0.push((key, value));
        assert_eq!(mk_persist_done(c, ms(due), true), MK_OK);
        assert!(poll_one(c).is_none());
        assert!(
            next_member_tx(c, due).is_some(),
            "channel transmits after retry"
        );
    }
}

#[test]
fn listed_reference_absent_after_reboot_answers_discarded() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0010);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x7777_8888_9999_aaaa, 4);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, "gone");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let items = recs.drain_items(c, 1_000);
        let id = items
            .iter()
            .find_map(|it| match it {
                Item::Event(e) => match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == ha => Some(id),
                    _ => None,
                },
                _ => None,
            })
            .expect("queued");
        let disc = ApiCommand::Discard {
            channel: Some(ha),
            id,
        }
        .encode(FORMAT_2)
        .unwrap();
        assert_eq!(mk_command(c, ms(2_000), disc.as_ptr(), disc.len()), MK_OK);
        recs.drain_items(c, 2_000);
        let stored = recs.0.clone();
        assert!(
            stored
                .iter()
                .any(|(k, _)| k[0] == MK_CLASS_REFS && k[16] == ha)
        );
        assert!(stored.iter().all(|(k, _)| k[0] != 2 || k[16] != ha));

        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &stored {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        recs.0 = stored;
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let again = send_ref_cmd(Some(ha), FORMAT_2, reference, "gone");
        assert_eq!(mk_command(c, ms(3_000), again.as_ptr(), again.len()), MK_OK);
        let items = recs.drain_items(c, 3_000);
        assert!(items.iter().any(|it| matches!(
            it,
            Item::Event(e) if matches!(
                decode_event(e),
                ApiEvent::State {
                    channel: Some(ch),
                    id: got,
                    state: OutboxState::Discarded,
                } if ch == ha && got == id
            )
        )));
        assert!(items.iter().all(|it| !matches!(it, Item::Persist(_, _))));
    }
}

#[test]
fn report_state_all_covers_two_channels_in_order() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0009);
    let platform = role_platform(&mut seed, 2);
    let invite_a = invite_for([7; 16]);
    let invite_b = invite_for([8; 16]);
    let ha = hash_of(7);
    let hb = hash_of(8);
    let ra = client_ref(0xaaaa_0000_0000_0001, 1);
    let rb = client_ref(0xbbbb_0000_0000_0002, 2);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        for inv in [&invite_a, &invite_b] {
            assert_eq!(
                mk_configure(c, ms(0), MK_CFG_INVITE, inv.as_ptr(), inv.len()),
                MK_OK
            );
        }
        recs.drain(c, 0);
        let cmd_a = send_ref_cmd(Some(ha), FORMAT_2, ra, "alpha");
        assert_eq!(mk_command(c, ms(1_000), cmd_a.as_ptr(), cmd_a.len()), MK_OK);
        let items = recs.drain_items(c, 1_000);
        let id_a = items
            .iter()
            .find_map(|it| match it {
                Item::Event(e) => match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == ha => Some(id),
                    _ => None,
                },
                _ => None,
            })
            .expect("A id");
        let cmd_b = send_ref_cmd(Some(hb), FORMAT_2, rb, "beta");
        assert_eq!(mk_command(c, ms(1_001), cmd_b.as_ptr(), cmd_b.len()), MK_OK);
        let items = recs.drain_items(c, 1_001);
        let id_b = items
            .iter()
            .find_map(|it| match it {
                Item::Event(e) => match decode_event(e) {
                    ApiEvent::Queued {
                        channel: Some(ch),
                        id,
                        ..
                    } if ch == hb => Some(id),
                    _ => None,
                },
                _ => None,
            })
            .expect("B id");

        let rep = report_cmd(true, None);
        assert_eq!(mk_command(c, ms(2_000), rep.as_ptr(), rep.len()), MK_OK);
        let items = recs.drain_items(c, 2_000);
        let events: Vec<ApiEvent> = items
            .iter()
            .filter_map(|it| match it {
                Item::Event(e) => Some(decode_event(e)),
                _ => None,
            })
            .collect();
        assert!(matches!(
            events.first(),
            Some(ApiEvent::Channel { channel: Some(ch), .. }) if *ch == ha
        ));
        let ch_b = events
            .iter()
            .position(|e| matches!(e, ApiEvent::Channel { channel: Some(ch), .. } if *ch == hb))
            .expect("channel B follows channel A");
        let refs_a = events
            .iter()
            .position(|e| matches!(e, ApiEvent::References { channel: Some(ch), .. } if *ch == ha))
            .expect("A references");
        assert!(matches!(
            events.get(1),
            Some(ApiEvent::Queued { channel: Some(ch), id, reference, text, .. })
                if *ch == ha && *id == id_a && *reference == ra && text == "alpha"
        ));
        assert!(matches!(
            events.get(2),
            Some(ApiEvent::State { channel: Some(ch), id, .. }) if *ch == ha && *id == id_a
        ));
        assert_eq!(refs_a, 3);
        assert!(matches!(
            &events[refs_a],
            ApiEvent::References { channel: Some(ch), references }
                if *ch == ha && references == &alloc::vec![(ra, id_a)]
        ));
        assert_eq!(ch_b, 4);
        assert!(matches!(
            events.get(5),
            Some(ApiEvent::Queued { channel: Some(ch), id, reference, text, .. })
                if *ch == hb && *id == id_b && *reference == rb && text == "beta"
        ));
        assert!(matches!(
            events.get(6),
            Some(ApiEvent::State { channel: Some(ch), id, .. }) if *ch == hb && *id == id_b
        ));
        assert!(matches!(
            &events[7],
            ApiEvent::References { channel: Some(ch), references }
                if *ch == hb && references == &alloc::vec![(rb, id_b)]
        ));
        assert!(matches!(
            events.last(),
            Some(ApiEvent::ReportDone {
                all: true,
                channel: Some(0),
            })
        ));
        assert_eq!(events.len(), 9);

        // One channel only reports just that channel.
        let rep_b = report_cmd(false, Some(hb));
        assert_eq!(mk_command(c, ms(3_000), rep_b.as_ptr(), rep_b.len()), MK_OK);
        let items = recs.drain_items(c, 3_000);
        let events: Vec<ApiEvent> = items
            .iter()
            .filter_map(|it| match it {
                Item::Event(e) => Some(decode_event(e)),
                _ => None,
            })
            .collect();
        assert!(matches!(
            events.first(),
            Some(ApiEvent::Channel { channel: Some(ch), .. }) if *ch == hb
        ));
        assert!(events.iter().all(|e| !matches!(
            e,
            ApiEvent::Channel { channel: Some(ch), .. } if *ch == ha
        )));
        assert!(matches!(
            events.last(),
            Some(ApiEvent::ReportDone {
                all: false,
                channel: Some(ch),
            }) if *ch == hb
        ));
    }
}

#[test]
fn refused_send_carries_the_reference() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0316_0000_0007);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let reference = client_ref(0x3333_4444_5555_6666, 12);
    let text = "x".repeat(400);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, &text);
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let items = recs.drain_items(c, 1_000);
        assert!(items.iter().any(|it| match it {
            Item::Event(e) => matches!(
                decode_event(e),
                ApiEvent::Refused { channel: Some(ch), reference: r, .. }
                    if ch == ha && r == reference
            ),
            _ => false,
        }));
        assert!(items.iter().all(|it| !matches!(it, Item::Persist(_, _))));
    }
}

/// The node lives in a static built on the stack by `mk_init`, and every
/// depot is built on the stack before it moves into the node: both stay
/// small (issue 296). Host sizes, which are larger than on the 32-bit
/// targets. `tools/stack-report.py` checks the frames themselves.
#[test]
fn node_and_depot_stay_small() {
    use core::mem::size_of;
    let node = size_of::<Node<crate::rt::PlatformRng>>();
    let depot = size_of::<meshkeep_core::depot::Depot<crate::store::Shared>>();
    assert!(node <= 1024, "Node is {node} bytes");
    assert!(depot <= 1024, "Depot is {depot} bytes");
}

// ---- companion protocol: CONFIGURE kinds 2 and 3 and COMMAND (S09) ----

/// Polls one proto reply, if ready.
unsafe fn poll_proto(c: *mut mk_core, now: mk_now) -> Option<(u8, u8, Vec<u8>)> {
    let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
    let mut buf = [0u8; MK_PROTO_FRAME_MAX];
    // SAFETY: `c` is the node; the buffers are valid.
    let r = unsafe {
        mk_proto_poll(
            c,
            now,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        )
    };
    assert!(r >= 0);
    (r == 1).then(|| {
        assert_eq!(flags, 0);
        (via, who, buf[..len].to_vec())
    })
}

fn cfg_parts(kind: u8, bytes: &[u8], tag: u8, f: usize) -> Vec<Vec<u8>> {
    let mut data = Vec::new();
    data.push(kind);
    data.extend_from_slice(bytes);
    let parts = data.len().div_ceil(f - 5);
    data.chunks(f - 5)
        .enumerate()
        .map(|(i, d)| {
            let mut v = Vec::new();
            v.extend_from_slice(&[0xD0, 0x04, tag, i as u8, parts as u8]);
            v.extend_from_slice(d);
            v
        })
        .collect()
}

fn cmd_parts(cmd: &[u8], tag: u8, f: usize) -> Vec<Vec<u8>> {
    let parts = cmd.len().div_ceil(f - 5);
    cmd.chunks(f - 5)
        .enumerate()
        .map(|(i, d)| {
            let mut v = Vec::new();
            v.extend_from_slice(&[0xD0, 0x05, tag, i as u8, parts as u8]);
            v.extend_from_slice(d);
            v
        })
        .collect()
}

fn long_invite() -> alloc::string::String {
    let mut depots = heapless::Vec::new();
    for i in 0..8u8 {
        depots.push(DepotId([0x20 + i, 0x11, 0x22, 0x33])).unwrap();
    }
    let r = alloc::format!("#{}", "a".repeat(29));
    let region = heapless::String::try_from(r.as_str()).unwrap();
    let name = heapless::String::try_from("abcdefghijklmnopqrstuvwxyz012345").unwrap();
    Invite {
        version: 1,
        secret: ChannelSecret([7; 16]),
        valid_from: 0,
        valid_until: u32::MAX,
        depots,
        region,
        event_name: name,
        espnow_channel: None,
    }
    .to_text()
}

#[test]
fn configure_member_two_part_invite_joins_and_ok_waits_for_persist_done() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0001);
    let platform = role_platform(&mut seed, 2);
    let invite = long_invite();
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello)[3], 0);
        let parts = cfg_parts(MK_CFG_INVITE, invite.as_bytes(), 0x21, 173);
        assert_eq!(parts.len(), 2);
        assert_eq!(
            ask(c, &mut recs, 10, 1, ser, &parts[0]),
            [0x50, 0x04, 0x21, 1, 0]
        );
        assert_eq!(
            mk_proto_rx(c, ms(10), ser, 1, parts[1].as_ptr(), parts[1].len()),
            1
        );
        // The reply waits for the record.
        assert!(poll_proto(c, ms(10)).is_none());
        let (kind, key, value) = poll_one(c).expect("invite record");
        assert_eq!(kind, MK_OUT_PERSIST);
        assert_eq!(key[0], MK_CLASS_INVITE);
        assert_eq!(key[16], ha);
        assert_eq!(value[0], 1);
        assert_eq!(&value[1..], invite.as_bytes());
        // In flight is not durable yet.
        assert!(poll_proto(c, ms(10)).is_none());
        recs.0.retain(|(k, _)| *k != key);
        recs.0.push((key, value));
        assert_eq!(mk_persist_done(c, ms(10), true), MK_OK);
        // The join also queued the member's start record: finish every
        // record the call queued before the OK is due.
        let mut events = Vec::new();
        while let Some((k, key, value)) = poll_one(c) {
            if k == MK_OUT_PERSIST {
                recs.0.retain(|(rk, _)| *rk != key);
                if !value.is_empty() {
                    recs.0.push((key, value));
                }
                assert_eq!(mk_persist_done(c, ms(10), true), MK_OK);
            } else {
                assert_eq!(k, MK_OUT_EVENT);
                events.push(value);
            }
        }
        let (via, who, frame) = poll_proto(c, ms(10)).expect("OK after persist_done");
        assert_eq!((via, who), (ser, 1));
        assert_eq!(frame, [0x50, 0x04, 0x21, 0x00]);
        // The channel joined: the Channel event follows the durable record.
        assert!(events.iter().any(|e| matches!(
            decode_event(e),
            ApiEvent::Channel { channel: Some(ch), invite_version: 1, .. } if ch == ha
        )));
        assert!(
            recs.0
                .iter()
                .any(|(k, v)| k[0] == MK_CLASS_INVITE && k[16] == ha && v[0] == 1)
        );
    }
}

#[test]
fn configure_member_failed_persist_delays_ok_until_a_later_success() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0002);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([8; 16], 1, 0, u32::MAX, &[DEPOT]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello)[3], 0);
        let parts = cfg_parts(MK_CFG_INVITE, invite.as_bytes(), 0x22, 173);
        assert_eq!(parts.len(), 1);
        assert_eq!(
            mk_proto_rx(c, ms(100), ser, 1, parts[0].as_ptr(), parts[0].len()),
            1
        );
        assert!(poll_proto(c, ms(100)).is_none());
        let (kind, key, value) = poll_one(c).expect("invite record");
        assert_eq!((kind, key[0]), (MK_OUT_PERSIST, MK_CLASS_INVITE));
        assert_eq!(mk_persist_done(c, ms(100), false), MK_OK);
        assert!(poll_proto(c, ms(100)).is_none());
        // Other outputs are not held behind the failed record.
        let mut saw_channel = false;
        while let Some((k, kk, v)) = poll_one(c) {
            if k == MK_OUT_PERSIST {
                recs.0.retain(|(rk, _)| *rk != kk);
                if !v.is_empty() {
                    recs.0.push((kk, v));
                }
                assert_eq!(mk_persist_done(c, ms(100), true), MK_OK);
            } else {
                assert_eq!(k, MK_OUT_EVENT);
                if matches!(
                    decode_event(&v),
                    ApiEvent::Channel { channel: Some(ch), .. } if ch == hash_of(8)
                ) {
                    saw_channel = true;
                }
            }
        }
        assert!(saw_channel);
        assert!(poll_proto(c, ms(100)).is_none());
        assert_eq!(mk_next_deadline(c), 1_100);
        assert!(poll_proto(c, ms(1_099)).is_none());
        assert_eq!(mk_tick(c, ms(1_099)), MK_OK);
        assert!(poll_one(c).is_none());
        assert!(poll_proto(c, ms(1_099)).is_none());
        assert_eq!(mk_tick(c, ms(1_100)), MK_OK);
        assert!(poll_proto(c, ms(1_100)).is_none());
        let (kind2, key2, value2) = poll_one(c).expect("retry");
        assert_eq!((kind2, key2, value2.clone()), (kind, key, value.clone()));
        assert!(poll_proto(c, ms(1_100)).is_none());
        recs.0.retain(|(k, _)| *k != key2);
        recs.0.push((key2, value2));
        assert_eq!(mk_persist_done(c, ms(1_100), true), MK_OK);
        let (_, _, frame) = poll_proto(c, ms(1_100)).expect("OK after success");
        assert_eq!(frame, [0x50, 0x04, 0x22, 0x00]);
    }
}

#[test]
fn configure_member_full_and_invalid_invite_errors() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0003);
    let platform = role_platform(&mut seed, 2);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello)[3], 0);
        for (i, secret) in [[1u8; 16], [2u8; 16]].into_iter().enumerate() {
            let inv = invite_text_with(secret, 1, 0, u32::MAX, &[DEPOT]);
            let part = &cfg_parts(MK_CFG_INVITE, inv.as_bytes(), 0x30 + i as u8, 173)[0];
            assert_eq!(ask(c, &mut recs, 10, 1, ser, part)[3], 0);
        }
        let third = invite_text_with([3; 16], 1, 0, u32::MAX, &[DEPOT]);
        let part = &cfg_parts(MK_CFG_INVITE, third.as_bytes(), 0x32, 173)[0];
        let r = ask(c, &mut recs, 20, 1, ser, part);
        assert_eq!(r[3], 0x88);
        let bad = b"not an invite";
        let part = &cfg_parts(MK_CFG_INVITE, bad, 0x33, 173)[0];
        let r = ask(c, &mut recs, 30, 1, ser, part);
        assert_eq!(r[3], 0x85);
    }
}

#[test]
fn command_send_one_part_and_seven_parts_at_f64() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0004);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 64];
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello)[3], 0);

        let one = send_cmd(Some(ha), FORMAT_2, "one");
        let part = &cmd_parts(&one, 0x40, 64)[0];
        assert_eq!(mk_proto_rx(c, ms(10), ser, 1, part.as_ptr(), part.len()), 1);
        assert!(poll_proto(c, ms(10)).is_none());
        let mut saw_persist = false;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_PERSIST {
                assert!(poll_proto(c, ms(10)).is_none());
                recs.0.retain(|(k, _)| *k != key);
                if !value.is_empty() {
                    recs.0.push((key, value));
                }
                assert_eq!(mk_persist_done(c, ms(10), true), MK_OK);
                saw_persist = true;
            } else {
                assert_eq!(kind, MK_OUT_EVENT);
            }
        }
        assert!(saw_persist, "the send queued a record");
        let (_, _, r) = poll_proto(c, ms(10)).expect("OK after the send's records");
        assert_eq!(r, [0x50, 0x05, 0x40, 0x00]);

        // Longest text a long message carries: with the format 2 header
        // the command is 374 bytes, seven parts at F = 64. With RaptorQ it
        // queues; without it the outbox answers OK and emits Refused TooLong.
        let text = "x".repeat(359);
        let cmd = send_cmd(Some(ha), FORMAT_2, &text);
        assert_eq!(cmd.len(), 374);
        let parts = cmd_parts(&cmd, 0x41, 64);
        assert_eq!(parts.len(), 7);
        assert!(parts.iter().all(|p| p.len() <= 64));
        let mut events = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            if i + 1 < parts.len() {
                let r = ask(c, &mut recs, 20 + i as u64, 1, ser, part);
                assert_eq!(r, [0x50, 0x05, 0x41, 1, i as u8]);
            } else {
                assert_eq!(mk_proto_rx(c, ms(26), ser, 1, part.as_ptr(), part.len()), 1);
                recs.drain_into(c, 26, &mut events);
                let (_, _, r) = poll_proto(c, ms(26)).expect("long send reply");
                assert_eq!(r, [0x50, 0x05, 0x41, 0x00]);
            }
        }
        let queued = events.iter().any(|e| {
            matches!(
                decode_event(e),
                ApiEvent::Queued { channel: Some(ch), .. } if ch == ha
            )
        });
        let refused = events.iter().any(|e| {
            matches!(
                decode_event(e),
                ApiEvent::Refused {
                    channel: Some(ch),
                    reason: Refusal::TooLong,
                    ..
                } if ch == ha
            )
        });
        assert!(queued || refused);
        assert!(!(queued && refused));
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, if queued { 2 } else { 1 });
        assert_eq!(st.last_error, 0);
    }
}

#[test]
fn command_part_out_of_order_and_kind_5_refused() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0005);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask(c, &mut recs, 0, 1, ser, &hello)[3], 0);
        let text = "y".repeat(300);
        let cmd = send_cmd(Some(ha), FORMAT_2, &text);
        let parts = cmd_parts(&cmd, 0x50, 173);
        assert_eq!(parts.len(), 2);
        // Part out of order: BAD_SEQUENCE and nothing reaches the node.
        let r = ask(c, &mut recs, 10, 1, ser, &parts[1]);
        assert_eq!(r, [0x50, 0x05, 0x50, 3]);
        assert_eq!(poll_one(c), None);
        // Then a changed tag mid-transfer.
        assert_eq!(
            ask(c, &mut recs, 20, 1, ser, &parts[0]),
            [0x50, 0x05, 0x50, 1, 0]
        );
        let mut other = parts[1].clone();
        other[2] = 0x51;
        assert_eq!(ask(c, &mut recs, 21, 1, ser, &other), [0x50, 0x05, 0x51, 3]);
        assert_eq!(
            ask(c, &mut recs, 22, 1, ser, &parts[1]),
            [0x50, 0x05, 0x50, 3]
        );
        // Kind 5 (Transmitted) is refused without reaching the node.
        for (i, format) in [FORMAT_2, FORMAT_1].into_iter().enumerate() {
            let tx = transmitted_cmd(0x1234, format);
            let part = &cmd_parts(&tx, 0x52 + i as u8, 173)[0];
            let r = ask(c, &mut recs, 30, 1, ser, part);
            assert_eq!(r, [0x50, 0x05, 0x52 + i as u8, 0x85]);
        }
        assert_eq!(poll_one(c), None);
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 0);
        assert_eq!(st.last_error, 0);
    }
}

#[test]
fn member_ops_no_session_before_hello() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0006);
    let platform = role_platform(&mut seed, 2);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let inv = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
        let cfg = &cfg_parts(MK_CFG_INVITE, inv.as_bytes(), 0x60, 173)[0];
        assert_eq!(mk_proto_rx(c, ms(10), ser, 1, cfg.as_ptr(), cfg.len()), 1);
        let (_, _, r) = poll_proto(c, ms(10)).expect("configure reply");
        assert_eq!(r, [0x50, 0x04, 0x60, 6]);
        let cmd = send_cmd(Some(hash_of(7)), FORMAT_2, "hi");
        let part = &cmd_parts(&cmd, 0x61, 173)[0];
        assert_eq!(mk_proto_rx(c, ms(20), ser, 1, part.as_ptr(), part.len()), 1);
        let (_, _, r) = poll_proto(c, ms(20)).expect("command reply");
        assert_eq!(r, [0x50, 0x05, 0x61, 6]);
        assert_eq!(poll_one(c), None);
    }
}

#[test]
fn depot_node_without_member_role_refuses_member_ops() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let seeds = [0x5eed_0916_0000_0007u64, 0x5eed_0916_0000_0008];
    let transports = [MK_TRANSPORT_SERIAL, MK_TRANSPORT_OWN_AP];
    for (seed0, tr) in seeds.into_iter().zip(transports) {
        let mut seed = Xorshift(seed0);
        let platform = depot_platform(&mut seed, &OPS);
        let mut c: *mut mk_core = core::ptr::null_mut();
        let mut recs = Records::default();
        let inv = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
        let ha = hash_of(7);
        let cmd = send_cmd(Some(ha), FORMAT_2, "hi");
        // SAFETY: valid platform, node and buffers throughout.
        unsafe {
            assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
            assert_eq!(mk_start(c, ms(0)), MK_OK);
            recs.drain(c, 0);
            let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_1, 173];
            assert_eq!(ask(c, &mut recs, 0, 1, tr, &hello)[3], 0);
            let accept = |c: *mut mk_core, recs: &mut Records, t, tag: u8| {
                let k2 = cfg_parts(MK_CFG_INVITE, inv.as_bytes(), tag, 173);
                let k3 = cfg_parts(MK_CFG_REMOVE_CHANNEL, &[ha], tag + 1, 173);
                let cm = cmd_parts(&cmd, tag + 2, 173);
                assert_eq!(ask(c, recs, t, 1, tr, &k2[0])[3], 5);
                assert_eq!(ask(c, recs, t, 1, tr, &k3[0])[3], 5);
                assert_eq!(ask(c, recs, t, 1, tr, &cm[0])[3], 5);
            };
            // Locked.
            accept(c, &mut recs, 10, 0x70);
            // Unlocked: SET_PASSWORD claims the depot and unlocks this session.
            let mut pw = Vec::new();
            pw.extend_from_slice(&[0xD0, 0x09, 0x73, 0, 1]);
            pw.extend_from_slice(PASSWORD);
            assert_eq!(ask(c, &mut recs, 20, 1, tr, &pw)[3], 0);
            let info = ask(c, &mut recs, 21, 1, tr, &[0xD0, 0x07, 0x74]);
            assert_eq!((info[3], info[4], info[5]), (0, 1, 1));
            accept(c, &mut recs, 30, 0x75);
            // No member was built and nothing was written.
            let mut st = mk_status {
                size: core::mem::size_of::<mk_status>() as u32,
                ..Default::default()
            };
            assert_eq!(mk_status_read(c, &mut st), MK_OK);
            assert_eq!(st.roles & 1, 0);
            assert_eq!(st.capabilities & (MK_CAP_OUTBOX | MK_CAP_MEMBER_SYNC), 0);
            assert_eq!(st.outbox_messages, 0);
            assert!(recs.0.iter().all(|(k, _)| !matches!(k[0], 1..=3 | 8 | 9)));
        }
    }
}

#[test]
fn command_referenced_send_twice_queues_once_and_writes_references() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0916_0000_0009);
    let platform = role_platform(&mut seed, 2);
    let invite = invite_text_with([7; 16], 1, 0, u32::MAX, &[DEPOT]);
    let ha = hash_of(7);
    let reference = client_ref(0x5555_6666_7777_8888, 7);
    let cmd = send_ref_cmd(Some(ha), FORMAT_2, reference, "twice");
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    let ser = MK_TRANSPORT_SERIAL;
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = [0xD0, 0x01, 0x10, b'M', b'K', 1, FORMAT_2, 173];
        assert_eq!(ask(c, &mut recs, 10, 1, ser, &hello)[3], 0);

        let part = &cmd_parts(&cmd, 0x80, 173)[0];
        assert_eq!(
            mk_proto_rx(c, ms(100), ser, 1, part.as_ptr(), part.len()),
            1
        );
        let mut events1 = Vec::new();
        recs.drain_into(c, 100, &mut events1);
        let (_, _, r) = poll_proto(c, ms(100)).expect("first OK");
        assert_eq!(r, [0x50, 0x05, 0x80, 0x00]);
        let first_id = events1
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    reference: got,
                    ..
                } if ch == ha && got == reference => Some(id),
                _ => None,
            })
            .expect("first Queued with the reference");
        let refs: Vec<&Vec<u8>> = recs
            .0
            .iter()
            .filter(|(k, _)| k[0] == MK_CLASS_REFS && k[16] == ha)
            .map(|(_, v)| v)
            .collect();
        assert_eq!(refs.len(), 1, "references record written");
        assert_eq!(refs[0].len(), 32);
        assert_eq!(&refs[0][2..14], &reference);

        let part = &cmd_parts(&cmd, 0x81, 173)[0];
        assert_eq!(
            mk_proto_rx(c, ms(200), ser, 1, part.as_ptr(), part.len()),
            1
        );
        let mut events2 = Vec::new();
        recs.drain_into(c, 200, &mut events2);
        let (_, _, r) = poll_proto(c, ms(200)).expect("second OK");
        assert_eq!(r, [0x50, 0x05, 0x81, 0x00]);
        let second_id = events2
            .iter()
            .find_map(|e| match decode_event(e) {
                ApiEvent::Queued {
                    channel: Some(ch),
                    id,
                    reference: got,
                    ..
                } if ch == ha && got == reference => Some(id),
                _ => None,
            })
            .expect("second Queued with the reference");
        assert_eq!(first_id, second_id);

        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.outbox_messages, 1);
        assert_eq!(
            recs.0
                .iter()
                .filter(|(k, _)| k[0] == MK_CLASS_REFS && k[16] == ha)
                .count(),
            1
        );
    }
}

// ---- event journal on the ABI, READ_EVENTS and EVENT pushes (S10) ----

#[derive(Default)]
struct JStore {
    files: [Vec<u8>; 2],
    fail_append: bool,
    count_read: bool,
    count_append: bool,
    count_reset: bool,
}

unsafe extern "C" fn j_len(ctx: *mut c_void, file: u8) -> i32 {
    // SAFETY: the test passes a valid RefCell<JStore> pointer.
    let s = unsafe { &*(ctx as *const RefCell<JStore>) }.borrow();
    let f = usize::from(file);
    if f > 1 {
        return -1;
    }
    s.files[f].len() as i32
}

unsafe extern "C" fn j_read(ctx: *mut c_void, file: u8, off: u32, buf: *mut u8, len: usize) -> i32 {
    // SAFETY: the test passes a valid RefCell<JStore> pointer and buffers.
    let cell = unsafe { &*(ctx as *const RefCell<JStore>) };
    let s = cell.borrow();
    let f = usize::from(file);
    if f > 1 {
        return -1;
    }
    let start = off as usize;
    let Some(src) = s.files[f].get(start..start + len) else {
        return -1;
    };
    // SAFETY: `buf` has `len` writable bytes.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), buf, len) };
    if s.count_read { len as i32 } else { 0 }
}

unsafe extern "C" fn j_append(ctx: *mut c_void, file: u8, buf: *const u8, len: usize) -> i32 {
    // SAFETY: the test passes a valid RefCell<JStore> pointer and buffers.
    let cell = unsafe { &*(ctx as *const RefCell<JStore>) };
    let mut s = cell.borrow_mut();
    if s.fail_append {
        return -1;
    }
    let f = usize::from(file);
    if f > 1 {
        return -1;
    }
    // SAFETY: `buf` has `len` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(buf, len) };
    if s.count_append {
        let half = len / 2;
        s.files[f].extend_from_slice(&bytes[..half]);
        return (half.max(1)) as i32;
    }
    s.files[f].extend_from_slice(bytes);
    0
}

unsafe extern "C" fn j_reset(ctx: *mut c_void, file: u8) -> i32 {
    // SAFETY: the test passes a valid RefCell<JStore> pointer.
    let cell = unsafe { &*(ctx as *const RefCell<JStore>) };
    let mut s = cell.borrow_mut();
    let f = usize::from(file);
    if f > 1 {
        return -1;
    }
    s.files[f].clear();
    if s.count_reset { 1 } else { 0 }
}

fn j_ops(store: &RefCell<JStore>, size_bytes: u32) -> mk_journal_ops {
    mk_journal_ops {
        ctx: (store as *const RefCell<JStore> as *mut c_void),
        size_bytes,
        len: Some(j_len),
        read: Some(j_read),
        append: Some(j_append),
        reset: Some(j_reset),
    }
}

/// Records and events in the journal's on-flash format, ordered by sequence.
fn journal_events(store: &RefCell<JStore>) -> Vec<(u32, Vec<u8>)> {
    let store = store.borrow();
    let mut out = Vec::new();
    for file in &store.files {
        if file.len() < 16 {
            continue;
        }
        let mut off = 16usize;
        while off + 6 <= file.len() {
            let l = u16::from_le_bytes([file[off], file[off + 1]]) as usize;
            if l < 10 || off + l > file.len() {
                break;
            }
            let seq =
                u32::from_le_bytes([file[off + 2], file[off + 3], file[off + 4], file[off + 5]]);
            let ev = file[off + 6..off + l - 4].to_vec();
            out.push((seq, ev));
            off += l;
        }
    }
    out.sort_by_key(|(seq, _)| *seq);
    out
}

fn hello_journal(r: &[u8]) -> (u32, u32, u32) {
    assert_eq!((r[0], r[1], r[3], r.len()), (0x50, 0x01, 0, 44));
    (
        u32::from_le_bytes([r[32], r[33], r[34], r[35]]),
        u32::from_le_bytes([r[36], r[37], r[38], r[39]]),
        u32::from_le_bytes([r[40], r[41], r[42], r[43]]),
    )
}

unsafe fn proto_hello(f: u8) -> Vec<u8> {
    alloc::vec![0xD0, 0x01, 0x20, b'M', b'K', 1, FORMAT_2, f]
}

unsafe fn proto_read_events(id: u32, cursor: u32) -> Vec<u8> {
    let mut v = alloc::vec![0xD0, 0x06, 0x21];
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&cursor.to_le_bytes());
    v
}

unsafe fn proto_poll_one(c: *mut mk_core, n: mk_now) -> Option<(u8, u8, Vec<u8>)> {
    let (mut via, mut who, mut len, mut flags) = (9u8, 0u8, 0usize, 0u8);
    let mut buf = [0u8; MK_PROTO_FRAME_MAX];
    // SAFETY: `c` is the node and the buffers are valid.
    let r = unsafe {
        mk_proto_poll(
            c,
            n,
            &mut via,
            &mut who,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut flags,
        )
    };
    assert!(r >= 0);
    if r == 0 {
        return None;
    }
    assert_eq!(flags, 0);
    Some((via, who, buf[..len].to_vec()))
}

fn push_parts_abi(frame: &[u8]) -> (u32, u8, u8, Vec<u8>) {
    assert_eq!((frame[0], frame[1]), (0xD0, 0x01));
    let seq = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
    (seq, frame[6], frame[7], frame[8..].to_vec())
}

#[test]
fn journal_events_before_later_records_and_order_matches() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0318_0000_0001);
    let jstore = RefCell::new(JStore::default());
    let ops = j_ops(&jstore, 64 * 1024);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal = &ops;
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let before = journal_events(&jstore);
        let cmd = send_cmd(Some(ha), FORMAT_2, "journaled");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);

        let mut seen_events = Vec::new();
        let mut saw_event_before_persist = false;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_EVENT {
                let evs = journal_events(&jstore);
                assert_eq!(
                    evs.last().map(|(_, e)| e),
                    Some(&value),
                    "the event is durable in the journal before it is returned"
                );
                seen_events.push(value);
            } else {
                assert_eq!(kind, MK_OUT_PERSIST);
                let evs = journal_events(&jstore);
                for e in &seen_events {
                    assert!(
                        evs.iter().any(|(_, x)| x == e),
                        "every earlier event is in the journal before this record"
                    );
                }
                saw_event_before_persist |= !seen_events.is_empty();
                recs.0.retain(|(k, _)| *k != key);
                if !value.is_empty() {
                    recs.0.push((key, value));
                }
                assert_eq!(mk_persist_done(c, ms(1_000), true), MK_OK);
            }
        }
        assert!(!seen_events.is_empty());
        assert!(saw_event_before_persist);
        let after = journal_events(&jstore);
        assert_eq!(&after[..before.len()], &before[..]);
        let appended: Vec<&Vec<u8>> = after[before.len()..].iter().map(|(_, e)| e).collect();
        let seen: Vec<&Vec<u8>> = seen_events.iter().collect();
        assert_eq!(appended, seen, "events are journaled in output order");
        // A future event and record appear only after the journal has them.
        let cmd = send_cmd(Some(ha), FORMAT_2, "second");
        assert_eq!(mk_command(c, ms(2_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 2_000, &mut events);
        let final_events = journal_events(&jstore);
        assert!(final_events.len() > after.len());
        for e in &events {
            assert!(final_events.iter().any(|(_, x)| x == e));
        }
    }
}

#[test]
fn journal_failure_blocks_output_and_transmits_then_fault_shows_and_clears() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0318_0000_0002);
    let jstore = RefCell::new(JStore::default());
    let ops = j_ops(&jstore, 64 * 1024);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal = &ops;
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        jstore.borrow_mut().fail_append = true;
        let cmd = send_cmd(Some(ha), FORMAT_2, "blocked");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);

        // First append fails: no event returned, nothing transmits.
        assert!(poll_one(c).is_none());
        assert!(next_member_tx(c, 1_000).is_none());
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.faults & 2, 0, "fault bit only after four failures");

        // Retries at 1 s, 10 s, 60 s; the fourth failure sets bit 1.
        for (t, want_fault) in [
            (1_999u64, false),
            (2_000, false),
            (11_999, false),
            (12_000, false),
            (71_999, false),
            (72_000, true),
        ] {
            assert_eq!(mk_tick(c, ms(t)), MK_OK);
            assert!(poll_one(c).is_none());
            assert!(next_member_tx(c, t).is_none(), "nothing transmits at {t}");
            let mut st = mk_status {
                size: core::mem::size_of::<mk_status>() as u32,
                ..Default::default()
            };
            assert_eq!(mk_status_read(c, &mut st), MK_OK);
            assert_eq!(st.faults & 2 != 0, want_fault, "fault bit at {t}");
        }
        // The fault bit shows in HELLO and STATUS.
        let h = ask(
            c,
            &mut recs,
            72_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        assert_ne!(h[30] & 2, 0, "HELLO journal fault bit");
        let st_frame = ask(
            c,
            &mut recs,
            72_000,
            1,
            MK_TRANSPORT_SERIAL,
            &[0xD0, 0x02, 0x22],
        );
        assert_ne!(st_frame[43] & 2, 0, "STATUS journal fault bit");
        assert!(next_member_tx(c, 72_000).is_none());

        // The store recovers; the next due retry succeeds and clears the bit.
        jstore.borrow_mut().fail_append = false;
        assert_eq!(mk_tick(c, ms(671_999)), MK_OK);
        assert!(poll_one(c).is_none(), "not due before 10 minutes");
        assert_eq!(mk_tick(c, ms(672_000)), MK_OK);
        let first = poll_one(c).expect("the held event after recovery");
        assert_eq!(first.0, MK_OUT_EVENT);
        assert_eq!(mk_status_read(c, &mut st), MK_OK);
        assert_eq!(st.faults & 2, 0, "fault clears on success");
        let h = ask(
            c,
            &mut recs,
            672_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        assert_eq!(h[30] & 2, 0, "HELLO fault clears");
        let st_frame = ask(
            c,
            &mut recs,
            672_000,
            1,
            MK_TRANSPORT_SERIAL,
            &[0xD0, 0x02, 0x23],
        );
        assert_eq!(st_frame[43] & 2, 0, "STATUS fault clears");
        recs.drain(c, 672_000);
        assert!(
            next_member_tx(c, 672_000).is_some(),
            "transmit now released"
        );
    }
}

#[test]
fn journal_rebuild_keeps_sequences_and_damage_changes_id_with_gap() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0318_0000_0003);
    let jstore = RefCell::new(JStore::default());
    let ops = j_ops(&jstore, 64 * 1024);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal = &ops;
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "before");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        let first = journal_events(&jstore);
        let old_next = first.last().map_or(0, |(s, _)| s + 1);
        let hello = ask(
            c,
            &mut recs,
            1_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (old_id, old_first, hello_next) = hello_journal(&hello);
        assert_eq!((old_first, hello_next), (0, old_next));

        // Rebuild from the same journal and records: sequences carry on.
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(
                mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()),
                MK_OK,
                "restore"
            );
        }
        assert_eq!(mk_start(c, ms(2_000)), MK_OK);
        let mut new_events = Vec::new();
        recs.drain_into(c, 2_000, &mut new_events);
        let cmd = send_cmd(Some(ha), FORMAT_2, "after");
        assert_eq!(mk_command(c, ms(2_100), cmd.as_ptr(), cmd.len()), MK_OK);
        recs.drain_into(c, 2_100, &mut new_events);
        assert!(!new_events.is_empty());
        let second = journal_events(&jstore);
        assert_eq!(&second[..first.len()], &first[..]);
        for (i, (seq, _)) in second.iter().enumerate() {
            assert_eq!(*seq, i as u32, "sequences stay consecutive across rebuild");
        }
        assert!(second.len() > first.len());
        let hello = ask(
            c,
            &mut recs,
            2_100,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (id2, first2, next2) = hello_journal(&hello);
        assert_eq!(id2, old_id);
        assert_eq!(first2, 0);
        assert_eq!(next2, second.len() as u32);

        // READ_EVENTS at ID 0 cursor 0 is GAP and replays from first; the
        // right ID and cursor is OK and replays from the cursor.
        let gap = ask(
            c,
            &mut recs,
            2_100,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_read_events(0, 0),
        );
        assert_eq!(gap[3], 2, "GAP");
        assert_eq!(&gap[4..8], &0u32.to_le_bytes());
        assert_eq!(&gap[8..12], &(second.len() as u32).to_le_bytes());
        // Client 2 has not asked for events: it gets no push.
        let _h2 = ask(c, &mut recs, 2_100, 2, MK_TRANSPORT_BLE, &proto_hello(173));
        let mut got = Vec::new();
        while let Some((via, who, frame)) = proto_poll_one(c, ms(2_100)) {
            assert_eq!(
                (via, who),
                (MK_TRANSPORT_SERIAL, 1),
                "only client 1 streams"
            );
            got.push(frame);
        }
        let mut reassembled: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut idx = 0;
        while idx < got.len() {
            let (seq, _, parts, _) = push_parts_abi(&got[idx]);
            let mut data = Vec::new();
            for p in 0..parts {
                let fr = &got[idx];
                let (s, part, n, d) = push_parts_abi(fr);
                assert_eq!((s, part, n), (seq, p, parts));
                assert!(fr.len() <= 173);
                data.extend_from_slice(&d);
                idx += 1;
            }
            reassembled.push((seq, data));
        }
        let expected: Vec<(u32, Vec<u8>)> = (0..second.len() as u32)
            .map(|i| (i, second[i as usize].1.clone()))
            .collect();
        assert_eq!(reassembled, expected);
        assert!(proto_poll_one(c, ms(2_100)).is_none());

        // Right ID and cursor replays from the cursor.
        let ok = ask(
            c,
            &mut recs,
            2_100,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_read_events(old_id, 1),
        );
        assert_eq!(ok[3], 0, "OK");
        let (seq, _, _, _) = push_parts_abi(&proto_poll_one(c, ms(2_100)).unwrap().2);
        assert_eq!(seq, 1);
        // Drain the rest of the replay.
        while proto_poll_one(c, ms(2_100)).is_some() {}

        // A cursor above next is GAP.
        let gap = ask(
            c,
            &mut recs,
            2_100,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_read_events(old_id, next2 + 1),
        );
        assert_eq!(gap[3], 2, "GAP above next");
        while proto_poll_one(c, ms(2_100)).is_some() {}

        // Damage one event byte in a valid record: the next open starts a
        // new journal with a different ID, and the old cursor gives GAP.
        let mut damaged = false;
        {
            let mut s = jstore.borrow_mut();
            for file in &mut s.files {
                if file.len() > 22 {
                    file[22] ^= 0x55;
                    damaged = true;
                    break;
                }
            }
        }
        assert!(damaged);
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(3_000)), MK_OK);
        let hello = ask(
            c,
            &mut recs,
            3_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (new_id, new_first, new_next) = hello_journal(&hello);
        assert_ne!(new_id, old_id, "a damaged journal gets a new ID");
        assert_eq!((new_first, new_next), (0, 0));
        let gap = ask(
            c,
            &mut recs,
            3_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_read_events(old_id, next2),
        );
        assert_eq!(gap[3], 2, "old cursor gives GAP");
        assert_eq!(&gap[4..8], &0u32.to_le_bytes());
        assert_eq!(&gap[8..12], &0u32.to_le_bytes());
    }
}

#[test]
fn journal_adapter_treats_nonzero_callback_returns_as_failure() {
    use crate::journal::CJournal;
    use meshkeep_core::proto::journal::JournalStore;

    let jstore = RefCell::new(JStore::default());
    jstore.borrow_mut().files[0] = b"abcd".to_vec();
    let mut cj = CJournal {
        ctx: &jstore as *const RefCell<JStore> as *mut c_void,
        len: j_len,
        read: j_read,
        append: j_append,
        reset: j_reset,
    };

    jstore.borrow_mut().count_read = true;
    let mut buf = [0u8; 4];
    assert_eq!(JournalStore::read(&mut cj, 0, 0, &mut buf), Err(()));
    jstore.borrow_mut().count_read = false;
    assert_eq!(JournalStore::read(&mut cj, 0, 0, &mut buf), Ok(()));

    // A short write that returns a byte count is a failure, not success.
    jstore.borrow_mut().count_append = true;
    assert_eq!(JournalStore::append(&mut cj, 0, b"wxyz"), Err(()));
    jstore.borrow_mut().count_append = false;
    assert_eq!(JournalStore::append(&mut cj, 0, b"wxyz"), Ok(()));

    jstore.borrow_mut().count_reset = true;
    assert_eq!(JournalStore::reset(&mut cj, 0), Err(()));
    jstore.borrow_mut().count_reset = false;
    assert_eq!(JournalStore::reset(&mut cj, 0), Ok(()));
}

#[test]
fn journal_refused_without_member_role_or_with_bad_size() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0319_0000_0001);
    let jstore = RefCell::new(JStore::default());
    let ops = j_ops(&jstore, 64 * 1024);
    let mut platform = role_platform(&mut seed, 0);
    platform.journal = &ops;
    let mut c: *mut mk_core = core::ptr::null_mut();
    // SAFETY: valid platform and pointer.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_ERR_ARG);
    }
    // Too small for two headers and one largest record is MK_ERR_ARG too.
    let small = j_ops(&jstore, 16);
    let mut platform2 = role_platform(&mut seed, 1);
    platform2.journal = &small;
    // SAFETY: valid platform and pointer.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform2, &mut c), MK_ERR_ARG);
    }
}

#[test]
fn server_persist_is_held_while_an_event_waits_on_the_journal() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0319_0000_0002);
    let jstore = RefCell::new(JStore::default());
    let ops = j_ops(&jstore, 64 * 1024);
    let mut platform = depot_platform(&mut seed, &OPS);
    platform.max_member_channels = 1;
    platform.journal = &ops;
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let hello = proto_hello(173);
        let reply = ask(c, &mut recs, 0, 1, MK_TRANSPORT_SERIAL, &hello);
        assert_eq!((reply[0], reply[1], reply[3]), (0x50, 0x01, 0));

        jstore.borrow_mut().fail_append = true;
        let cmd = send_cmd(Some(ha), FORMAT_2, "held");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        assert!(poll_one(c).is_none(), "the event waits on the journal");

        // SET_PASSWORD queues a server class 5 record and a reply that waits
        // on it; the server persist must not overtake the held event.
        let mut frame = alloc::vec![0xD0, 0x09, 0x31, 0, 1];
        frame.extend_from_slice(PASSWORD);
        assert_eq!(
            mk_proto_rx(
                c,
                ms(1_000),
                MK_TRANSPORT_SERIAL,
                1,
                frame.as_ptr(),
                frame.len()
            ),
            1
        );
        assert!(
            poll_one(c).is_none(),
            "server persist held while the event waits on the journal"
        );

        // Recovery releases the event first, then the server persist.
        jstore.borrow_mut().fail_append = false;
        assert_eq!(mk_tick(c, ms(2_000)), MK_OK);
        let first = poll_one(c).expect("the held event");
        assert_eq!(first.0, MK_OUT_EVENT);
        let mut saw_password_record = false;
        while let Some((kind, key, value)) = poll_one(c) {
            if kind == MK_OUT_EVENT {
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            if key[0] == MK_CLASS_PASSWORD {
                saw_password_record = true;
            }
            recs.0.retain(|(k, _)| *k != key);
            if !value.is_empty() {
                recs.0.push((key, value));
            }
            assert_eq!(mk_persist_done(c, ms(2_000), true), MK_OK);
        }
        assert!(saw_password_record, "the server record is offered later");
    }
}

#[test]
fn init_refuses_a_member_role_the_heap_budget_cannot_hold() {
    // Spec #343: a full member table must never exhaust the heap, so each
    // member channel needs its profile's worst case within the budget.
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0343_0000_0001);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let worst = crate::node::MEMBER_WORST_HEAP;
    // SAFETY: valid platform and out pointer.
    unsafe {
        let mut p = role_platform(&mut seed, 2);
        p.heap_budget = 2 * worst - 1;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_ERR_ARG);
        p.max_member_channels = 1;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_OK);
        p.max_member_channels = 2;
        p.heap_budget = 2 * worst;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_OK);
        // No budget is no check; no member role needs none.
        p.heap_budget = 0;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &p, &mut c), MK_OK);
        let mut d = role_platform(&mut seed, 0);
        d.heap_budget = 1024;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &d, &mut c), MK_OK);
    }
}

#[test]
fn the_arm_build_uses_the_small_profile_and_its_worst_case() {
    // The nRF52840 companions (thumbv7em) get radio_small; the host and the
    // ESP32 get radio. Both constants come from member_heap.rs.
    let small = meshkeep_core::member::MemberLimits::radio_small();
    assert!(small.outbox <= 4 && small.paths <= 2 && small.known <= 64);
    const { assert!(meshkeep_core::member::RADIO_SMALL_WORST_HEAP <= 31_000) };
    #[cfg(not(target_arch = "arm"))]
    assert_eq!(
        crate::node::MEMBER_LIMITS,
        meshkeep_core::member::MemberLimits::radio()
    );
}

// ---- event journal on raw NOR flash through the C path (ABI 0.10) ----

/// A NOR device for the journal tests. A program takes effect when it
/// returns and only clears bits. `cut_in` counts programs: the one that
/// reaches 0 lands half written and fails, and every write after it fails
/// (the process is dead) until `reboot`.
struct NorDev {
    cur: Vec<u8>,
    block: usize,
    cut_in: Option<u32>,
    dead: bool,
    fail_reads: bool,
    syncs: u32,
    erases: u32,
    /// The reset-pending flag and how its callbacks fail.
    #[cfg(feature = "journal-nor")]
    pending: bool,
    #[cfg(feature = "journal-nor")]
    fail_get: bool,
    #[cfg(feature = "journal-nor")]
    fail_set: bool,
    #[cfg(feature = "journal-nor")]
    fail_clear: bool,
}

impl NorDev {
    fn new(blocks: usize, block: usize) -> Self {
        Self {
            cur: alloc::vec![0xff; blocks * block],
            block,
            cut_in: None,
            dead: false,
            fail_reads: false,
            syncs: 0,
            erases: 0,
            #[cfg(feature = "journal-nor")]
            pending: false,
            #[cfg(feature = "journal-nor")]
            fail_get: false,
            #[cfg(feature = "journal-nor")]
            fail_set: false,
            #[cfg(feature = "journal-nor")]
            fail_clear: false,
        }
    }

    /// The ops with the reset-pending flag callbacks.
    #[cfg(feature = "journal-nor")]
    fn marked_ops(&mut self, first_block: u32, blocks: u32, prog_size: u32) -> mk_journal_nor_ops {
        let mut o = self.ops(first_block, blocks, prog_size);
        o.reset_pending = Some(nor_pending);
        o.set_reset_pending = Some(nor_set_pending);
        o
    }

    #[cfg(feature = "journal-nor")]
    fn reboot(&mut self) {
        self.cut_in = None;
        self.dead = false;
    }

    fn ops(&mut self, first_block: u32, blocks: u32, prog_size: u32) -> mk_journal_nor_ops {
        mk_journal_nor_ops {
            ctx: (self as *mut NorDev).cast(),
            block_size: self.block as u32,
            prog_size,
            first_block,
            blocks,
            read: Some(nor_read),
            prog: Some(nor_prog),
            erase: Some(nor_erase),
            sync: Some(nor_sync),
            blank: None,
            reset_pending: None,
            set_reset_pending: None,
        }
    }
}

#[cfg(feature = "journal-nor")]
unsafe extern "C" fn nor_pending(ctx: *mut c_void) -> i32 {
    // SAFETY: the test passes a NorDev.
    let d = unsafe { &mut *(ctx as *mut NorDev) };
    if d.fail_get { -1 } else { i32::from(d.pending) }
}

#[cfg(feature = "journal-nor")]
unsafe extern "C" fn nor_set_pending(ctx: *mut c_void, on: u8) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut NorDev) };
    if (on != 0 && d.fail_set) || (on == 0 && d.fail_clear) {
        return -1;
    }
    d.pending = on != 0;
    0
}

unsafe extern "C" fn nor_read(ctx: *mut c_void, b: u32, off: u32, buf: *mut u8, len: usize) -> i32 {
    // SAFETY: the test passes a NorDev; the library gives `len` writable bytes.
    let d = unsafe { &mut *(ctx as *mut NorDev) };
    if d.fail_reads {
        return -1;
    }
    let at = b as usize * d.block + off as usize;
    unsafe { core::slice::from_raw_parts_mut(buf, len) }.copy_from_slice(&d.cur[at..at + len]);
    0
}

unsafe extern "C" fn nor_prog(
    ctx: *mut c_void,
    b: u32,
    off: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut NorDev) };
    if d.dead {
        return -1;
    }
    let mut n = len;
    if let Some(left) = d.cut_in {
        if left == 0 {
            d.dead = true;
            n = len / 2;
        } else {
            d.cut_in = Some(left - 1);
        }
    }
    let at = b as usize * d.block + off as usize;
    let src = unsafe { core::slice::from_raw_parts(data, len) };
    for (o, s) in d.cur[at..at + n].iter_mut().zip(src) {
        *o &= *s;
    }
    if d.dead { -1 } else { 0 }
}

unsafe extern "C" fn nor_erase(ctx: *mut c_void, b: u32) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut NorDev) };
    if d.dead {
        return -1;
    }
    let at = b as usize * d.block;
    let n = d.block;
    d.cur[at..at + n].fill(0xff);
    d.erases += 1;
    0
}

unsafe extern "C" fn nor_sync(ctx: *mut c_void) -> i32 {
    // SAFETY: as above.
    let d = unsafe { &mut *(ctx as *mut NorDev) };
    if d.dead {
        return -1;
    }
    d.syncs += 1;
    0
}

#[test]
#[cfg(feature = "journal-nor")]
fn nor_journal_round_trips_and_recovers_a_cut_append() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0355_0000_0001);
    let mut dev = NorDev::new(8, 4096);
    // The journal owns blocks 2 to 5; the rest of the device stays blank.
    let ops = dev.ops(2, 4, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &ops;
    let invite = invite_for([7; 16]);
    let ha = hash_of(7);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let hello = ask(c, &mut recs, 900, 1, MK_TRANSPORT_SERIAL, &proto_hello(173));
        let (_, _, next_a) = hello_journal(&hello);
        let syncs_a = dev.syncs;
        let cmd = send_cmd(Some(ha), FORMAT_2, "one");
        assert_eq!(mk_command(c, ms(1_000), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut events = Vec::new();
        recs.drain_into(c, 1_000, &mut events);
        assert!(!events.is_empty());
        let hello = ask(
            c,
            &mut recs,
            1_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (id, first, next) = hello_journal(&hello);
        assert_eq!(first, 0);
        assert!(next > next_a);
        assert_eq!(
            dev.syncs - syncs_a,
            next - next_a,
            "one sync per appended event"
        );
        assert!(
            dev.cur[..2 * 4096].iter().all(|&b| b == 0xff)
                && dev.cur[6 * 4096..].iter().all(|&b| b == 0xff),
            "blocks outside the region are untouched"
        );

        // A clean restart keeps the ID and the sequences; the restart may
        // add events of its own.
        let next_before = next;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(mk_start(c, ms(2_000)), MK_OK);
        recs.drain(c, 2_000);
        let hello = ask(
            c,
            &mut recs,
            2_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (id_b, first_b, next) = hello_journal(&hello);
        assert_eq!((id_b, first_b), (id, 0));
        let start_events = next - next_before;

        // Power fails in the middle of the next event's record: the append
        // never returns it, and the reopened journal is the same journal at
        // the same `next`.
        dev.cut_in = Some(0);
        let cmd = send_cmd(Some(ha), FORMAT_2, "two");
        assert_eq!(mk_command(c, ms(2_100), cmd.as_ptr(), cmd.len()), MK_OK);
        let mut lost = Vec::new();
        recs.drain_into(c, 2_100, &mut lost);
        assert!(dev.dead, "the cut landed");
        dev.reboot();
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(mk_start(c, ms(3_000)), MK_OK);
        recs.drain(c, 3_000);
        let hello = ask(
            c,
            &mut recs,
            3_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (id2, first2, next2) = hello_journal(&hello);
        assert_eq!((id2, first2), (id, 0), "a cut append keeps the journal");
        assert_eq!(
            next2,
            next + start_events,
            "only the restart's own events were added, not the cut one"
        );
        let gap = ask(
            c,
            &mut recs,
            3_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_read_events(id, next2),
        );
        assert_eq!(gap[3], 0, "the phone's cursor is still good");

        // The journal carries on appending after the cut.
        let cmd = send_cmd(Some(ha), FORMAT_2, "three");
        assert_eq!(mk_command(c, ms(3_100), cmd.as_ptr(), cmd.len()), MK_OK);
        recs.drain_into(c, 3_100, &mut Vec::new());
        let hello = ask(
            c,
            &mut recs,
            3_100,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (id3, _, next3) = hello_journal(&hello);
        assert_eq!(id3, id);
        assert!(next3 > next2);
    }
}

#[test]
#[cfg(feature = "journal-nor")]
fn nor_journal_open_errors_and_exclusivity() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0355_0000_0002);
    let mut dev = NorDev::new(8, 4096);
    let jstore = RefCell::new(JStore::default());
    let files = j_ops(&jstore, 64 * 1024);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let init = |platform: &mk_platform, c: &mut *mut mk_core| {
        // SAFETY: valid platform and pointer.
        unsafe { mk_init(0, MK_ABI_MINOR, platform, c) }
    };

    // Both journals at once is refused.
    let nor = dev.ops(0, 8, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal = &files;
    platform.journal_nor = &nor;
    assert_eq!(init(&platform, &mut c), MK_ERR_ARG);

    // The NOR journal needs the member role.
    let mut platform = role_platform(&mut seed, 0);
    platform.journal_nor = &nor;
    assert_eq!(init(&platform, &mut c), MK_ERR_ARG);

    // Each callback but `blank` is required; fewer than 2 blocks, a zero
    // size or a region that wraps are refused.
    for broken in 0..10 {
        let mut bad = dev.ops(0, 8, 1);
        match broken {
            0 => bad.read = None,
            1 => bad.prog = None,
            2 => bad.erase = None,
            3 => bad.sync = None,
            4 => bad.blocks = 1,
            5 => bad.prog_size = 0,
            6 => bad.block_size = 0,
            7 => bad.prog_size = 3,
            8 => bad.prog_size = 8192,
            _ => {
                bad.first_block = u32::MAX;
                bad.blocks = 2;
            }
        }
        let mut platform = role_platform(&mut seed, 2);
        platform.journal_nor = &bad;
        assert_eq!(init(&platform, &mut c), MK_ERR_ARG, "case {broken}");
    }

    // A block too small for a record and a failing read are store
    // failures, not argument errors.
    let mut small = NorDev::new(8, 512);
    let tiny = small.ops(0, 8, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &tiny;
    assert_eq!(init(&platform, &mut c), MK_ERR_STORAGE);
    dev.fail_reads = true;
    let ok = dev.ops(0, 8, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &ok;
    assert_eq!(init(&platform, &mut c), MK_ERR_STORAGE);

    // Healthy again, and a failed init left no node behind to trip over.
    dev.fail_reads = false;
    assert_eq!(init(&platform, &mut c), MK_OK);
}

#[test]
#[cfg(not(feature = "journal-nor"))]
fn nor_journal_is_refused_when_the_library_is_built_without_it() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0355_0000_0003);
    let mut dev = NorDev::new(8, 4096);
    let nor = dev.ops(0, 8, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &nor;
    let mut c: *mut mk_core = core::ptr::null_mut();
    // SAFETY: valid platform and pointer.
    assert_eq!(
        unsafe { mk_init(0, MK_ABI_MINOR, &platform, &mut c) },
        MK_ERR_ARG
    );
}

#[test]
#[cfg(feature = "journal-nor")]
fn nor_journal_reset_starts_a_new_journal_and_survives_unreadable_flash() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0355_0000_0004);
    let mut dev = NorDev::new(8, 4096);
    let ops = dev.ops(2, 4, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &ops;
    let invite = invite_for([7; 16]);
    let mut c: *mut mk_core = core::ptr::null_mut();
    let mut recs = Records::default();
    // SAFETY: valid platform, node and buffers throughout.
    unsafe {
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        assert_eq!(
            mk_configure(c, ms(0), MK_CFG_INVITE, invite.as_ptr(), invite.len()),
            MK_OK
        );
        recs.drain(c, 0);
        let hello = ask(c, &mut recs, 1, 1, MK_TRANSPORT_SERIAL, &proto_hello(173));
        let (old_id, _, old_next) = hello_journal(&hello);
        assert!(old_next >= 1);

        // Reads fail, so mk_init cannot open the journal: the reset still
        // goes through, since it needs only the headers it can read.
        dev.fail_reads = true;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_ERR_STORAGE);
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &platform), MK_OK);
        dev.fail_reads = false;
        assert_eq!(mk_init(0, MK_ABI_MINOR, &platform, &mut c), MK_OK);
        for (k, v) in &recs.0 {
            assert_eq!(mk_restore(c, k.as_ptr(), v.as_ptr(), v.len()), MK_OK);
        }
        assert_eq!(mk_start(c, ms(2_000)), MK_OK);
        recs.drain(c, 2_000);
        let hello = ask(
            c,
            &mut recs,
            2_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_hello(173),
        );
        let (id, first, _) = hello_journal(&hello);
        assert_ne!(id, old_id, "a reset journal has a new ID");
        assert_eq!(first, 0);
        let gap = ask(
            c,
            &mut recs,
            2_000,
            1,
            MK_TRANSPORT_SERIAL,
            &proto_read_events(old_id, old_next),
        );
        assert_eq!(gap[3], 2, "the old cursor gets GAP");

        // A device that fails writes is a storage error.
        dev.dead = true;
        assert_eq!(
            mk_journal_nor_reset(0, MK_ABI_MINOR, &platform),
            MK_ERR_STORAGE
        );
        dev.dead = false;
        // Not without a NOR journal, with both journals, or a bad ABI.
        let mut none = role_platform(&mut seed, 2);
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &none), MK_ERR_ARG);
        let jstore = RefCell::new(JStore::default());
        let files = j_ops(&jstore, 64 * 1024);
        none.journal_nor = &ops;
        none.journal = &files;
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &none), MK_ERR_ARG);
        assert_eq!(
            mk_journal_nor_reset(0, MK_ABI_MINOR + 1, &platform),
            MK_ERR_ABI
        );
        assert_eq!(
            mk_journal_nor_reset(0, MK_ABI_MINOR, core::ptr::null()),
            MK_ERR_ARG
        );
    }
}

#[test]
#[cfg(not(feature = "journal-nor"))]
fn nor_journal_reset_is_refused_without_the_feature() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0355_0000_0005);
    let mut dev = NorDev::new(8, 4096);
    let nor = dev.ops(0, 8, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &nor;
    // SAFETY: valid platform.
    assert_eq!(
        unsafe { mk_journal_nor_reset(0, MK_ABI_MINOR, &platform) },
        MK_ERR_ARG
    );
}

/// Starts a node on `platform` and returns its journal (ID, first, next).
#[cfg(feature = "journal-nor")]
unsafe fn nor_journal_of(platform: &mk_platform) -> (i32, Option<(u32, u32, u32)>) {
    let mut c: *mut mk_core = core::ptr::null_mut();
    // SAFETY: valid platform and out pointer; the node is replaced by the next init.
    let r = unsafe { mk_init(0, MK_ABI_MINOR, platform, &mut c) };
    if r != MK_OK {
        return (r, None);
    }
    let mut recs = Records::default();
    // SAFETY: as above.
    unsafe {
        assert_eq!(mk_start(c, ms(0)), MK_OK);
        recs.drain(c, 0);
        let hello = ask(c, &mut recs, 1, 1, MK_TRANSPORT_SERIAL, &proto_hello(173));
        (r, Some(hello_journal(&hello)))
    }
}

/// The reset-pending flag (ABI 0.11): a reset sets it before the erases and
/// clears it after; a flag found set at `mk_init` is finished first, even
/// with every read failing during the cut reset; the callbacks failing are
/// handled as documented.
#[test]
#[cfg(feature = "journal-nor")]
fn nor_journal_reset_pending_flag() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seed = Xorshift(0x5eed_0358_0000_0001);
    let mut dev = NorDev::new(8, 4096);
    let ops = dev.marked_ops(2, 4, 1);
    let mut platform = role_platform(&mut seed, 2);
    platform.journal_nor = &ops;
    // SAFETY: valid platform and buffers throughout.
    unsafe {
        // A first start makes a journal; a plain restart keeps it.
        let (r, j0) = nor_journal_of(&platform);
        assert_eq!(r, MK_OK);
        let (id0, _, _) = j0.unwrap();
        assert_eq!(nor_journal_of(&platform).1.unwrap().0, id0);

        // A reset clears the flag and gives a new journal.
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &platform), MK_OK);
        assert!(!dev.pending);
        let (_, j1) = nor_journal_of(&platform);
        let (id1, first1, next1) = j1.unwrap();
        assert_ne!(id1, id0);
        assert_eq!((first1, next1), (0, 0));

        // A flag left set is finished at mk_init, before the journal is read.
        dev.pending = true;
        let (r, j2) = nor_journal_of(&platform);
        assert_eq!(r, MK_OK);
        assert!(!dev.pending);
        assert_ne!(j2.unwrap().0, id1);

        // All reads fail, the reset is cut at its header program, reads come
        // back: the flag is still set, so the boot repeats the reset and the
        // old journal does not return.
        let (_, j3) = nor_journal_of(&platform);
        let id3 = j3.unwrap().0;
        dev.fail_reads = true;
        dev.cut_in = Some(0);
        assert_eq!(
            mk_journal_nor_reset(0, MK_ABI_MINOR, &platform),
            MK_ERR_STORAGE
        );
        assert!(dev.pending);
        dev.reboot();
        dev.fail_reads = false;
        let (r, j4) = nor_journal_of(&platform);
        assert_eq!(r, MK_OK);
        assert!(!dev.pending);
        assert_ne!(j4.unwrap().0, id3);

        // A flag that cannot be set: the reset runs without it (ABI 0.10
        // behaviour) and succeeds.
        let id4 = nor_journal_of(&platform).1.unwrap().0;
        dev.fail_set = true;
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &platform), MK_OK);
        assert!(!dev.pending);
        dev.fail_set = false;
        let id4b = nor_journal_of(&platform).1.unwrap().0;
        assert_ne!(id4b, id4);

        // A flag that cannot be cleared: the reset stands (MK_OK) and the
        // next mk_init repeats it.
        dev.fail_clear = true;
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &platform), MK_OK);
        assert!(dev.pending);
        let (r, j5) = nor_journal_of(&platform);
        assert_eq!(r, MK_OK);
        let id5 = j5.unwrap().0;
        assert_ne!(id5, id4);
        assert!(dev.pending, "still not cleared");
        dev.fail_clear = false;
        let (_, j6) = nor_journal_of(&platform);
        assert_ne!(j6.unwrap().0, id5);
        assert!(!dev.pending);
        assert_eq!(
            nor_journal_of(&platform).1.unwrap().0,
            nor_journal_of(&platform).1.unwrap().0
        );

        // A flag that cannot be read counts as set: mk_init resets the
        // journal and starts, it does not fail.
        let id7 = nor_journal_of(&platform).1.unwrap().0;
        dev.fail_get = true;
        let (r, j8) = nor_journal_of(&platform);
        assert_eq!(r, MK_OK);
        assert_ne!(j8.unwrap().0, id7);
        dev.fail_get = false;
        assert!(!dev.pending);

        // One of the two callbacks alone is refused.
        let mut half = dev.marked_ops(2, 4, 1);
        half.set_reset_pending = None;
        platform.journal_nor = &half;
        assert_eq!(nor_journal_of(&platform).0, MK_ERR_ARG);
        assert_eq!(mk_journal_nor_reset(0, MK_ABI_MINOR, &platform), MK_ERR_ARG);
    }
}

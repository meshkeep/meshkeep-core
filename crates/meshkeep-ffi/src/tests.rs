//! Tests on a fake clock with fixed seeds: the node in Rust, then the C ABI
//! entry points with Rust callbacks. The C program under `tests/c` covers the
//! same two flows through the linked library.

use alloc::vec::Vec;
use core::ffi::c_void;

use meshkeep_core::depot::Provisioning;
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
static ONE_NODE: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    };
    let mut c: *mut mk_core = core::ptr::null_mut();
    unsafe {
        assert_eq!(mk_init(0, 9, &platform, &mut c), MK_ERR_ABI);
        assert_eq!(mk_init(1, 2, &platform, &mut c), MK_ERR_ABI);
        assert_eq!(mk_init(0, 2, core::ptr::null(), &mut c), MK_ERR_ARG);
        // The panic hook is required.
        let no_panic = mk_platform {
            panic: None,
            ..platform_copy(&platform)
        };
        assert_eq!(mk_init(0, 2, &no_panic, &mut c), MK_ERR_ARG);
        assert_eq!(mk_init(0, 2, &platform, &mut c), MK_OK);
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
        assert_eq!(st.abi_version, 2);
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
        assert_eq!(mk_abi_version(), 2);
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
    };
    let t = mk_now {
        mono_ms: 0,
        unix_s: 0,
    };
    let invite = invite_text();
    // SAFETY: valid platform and buffers. Starting a member draws random
    // bytes, and the hook ticks the node from inside the call.
    unsafe {
        assert_eq!(mk_init(0, 2, &platform, &mut core_ptr), MK_OK);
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

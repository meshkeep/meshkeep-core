//! A depot that goes back (restored from an old snapshot, or wiped and given
//! its old epoch again) is heard again by members that had accepted its newer
//! announcements (meshkeep-spec#344). The real Member and Depot machines, a
//! file store on an in-memory device, a fake clock, one fixed seed.

use meshkeep_core::depot::DepotPersist;
use meshkeep_core::link::{Op, Request};
use meshkeep_core::message::MessageId;
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::raw::{PT_RAW_CUSTOM, RawPacket, Route};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, MemberConfig, MemberEvent, MemberKeys, MemberTerms,
    Millis, Path, StoreEpoch,
};
use meshkeep_host::filestore::{Config, FileStore, MemDevice};
use meshkeep_sim::{
    DepotNode, LinkCfg, MemberNode, NodeId, NodeOpts, Rx, Sim, SimConfig, SimNode, SimRng, Tx,
};

const SEED: u64 = 0x4d4b_5349_4d30_0344;
const DEPOT: DepotId = DepotId([0xd1, 0x22, 0x33, 0x44]);
const WALL0: u32 = 1_800_000_000;
const SECRET: [u8; 16] = [7; 16];
const HOUR: Millis = 3_600_000;
const OPTS: NodeOpts = NodeOpts {
    airtime_factor: 1.0,
    pool: 32,
    latency_ms: 10,
    sense_delay_ms: 20,
};
const CFG: Config = Config {
    block_size: 4096,
    block_count: 40,
    prog_size: 256,
};

type Node = DepotNode<FileStore<MemDevice>>;

fn keys() -> DepotChannelKeys {
    DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT)
}

/// A depot over a device image, with the keyed record that went with it.
fn depot_node(image: Option<Vec<u8>>, record: Option<DepotPersist>) -> Node {
    let mut n = 0x1234_5678u32;
    let ids = Box::new(move || {
        n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        n
    });
    let dev = match image {
        Some(i) => MemDevice::from_image(i),
        None => MemDevice::new((CFG.block_size * CFG.block_count) as usize),
    };
    let (store, _) = FileStore::open_device(dev, CFG, ids).unwrap();
    DepotNode::new(keys(), vec![], store, record)
}

/// Sends nothing of its own; a scenario hands it recorded packets to put on
/// air, as an attacker with a radio would.
struct Replayer;

impl SimNode for Replayer {
    fn on_receive(&mut self, _: Millis, _: &Rx<'_>, _: &mut SimRng) -> Vec<Tx> {
        Vec::new()
    }
    fn on_timer(&mut self, _: Millis, _: &mut SimRng) -> Vec<Tx> {
        Vec::new()
    }
    fn next_deadline(&self) -> Option<Millis> {
        None
    }
}

struct World {
    sim: Sim,
    alice: NodeId,
    depot: NodeId,
    mallory: NodeId,
}

fn world() -> World {
    let mut sim = Sim::new(SimConfig::new(SEED));
    let keys = MemberKeys::derive(&ChannelSecret(SECRET));
    let cfg = MemberConfig::new(keys, [0xa1, 1, 1, 1], MemberTerms::open(&[DEPOT]));
    let alice = sim.add_node_with("alice", MemberNode::new(cfg, WALL0), OPTS);
    let depot = sim.add_node_with("depot", depot_node(None, None), OPTS);
    let mallory = sim.add_node("mallory", Replayer);
    sim.link_both(alice, depot, LinkCfg::perfect());
    sim.link_both(alice, mallory, LinkCfg::perfect());
    sim.with_node::<MemberNode, _>(alice, |m, now, rng| ((), m.start(now, rng)));
    sim.run_until(5_000).unwrap();
    World {
        sim,
        alice,
        depot,
        mallory,
    }
}

fn say(w: &mut World, text: &str) -> MessageId {
    w.sim
        .with_node::<MemberNode, _>(w.alice, |m, now, rng| m.send_text(now, text, rng))
        .expect("the outbox takes it")
}

fn state_of(w: &World, id: MessageId) -> Option<OutboxState> {
    w.sim
        .node::<MemberNode>(w.alice)
        .events
        .iter()
        .rev()
        .find_map(|(_, e)| match e {
            MemberEvent::State { message, state } if *message == id => Some(*state),
            _ => None,
        })
}

fn stored(w: &World, id: MessageId) -> bool {
    matches!(
        state_of(w, id),
        Some(OutboxState::Stored(_) | OutboxState::Retired { .. })
    )
}

fn epoch_of(w: &World) -> Option<StoreEpoch> {
    w.sim.node::<Node>(w.depot).depot.epoch()
}

/// Alice's messages one and two, each Stored, an hour apart.
fn history(w: &mut World) {
    let a = say(w, "one");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(w, a), "first message Stored before the rollback");
    let b = say(w, "two");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(w, b), "second message Stored before the rollback");
}

/// The device image and keyed record of the depot now.
fn snapshot(w: &World) -> (Vec<u8>, Option<DepotPersist>) {
    let d = w.sim.node::<Node>(w.depot);
    (d.depot.store().device().data.clone(), d.record.clone())
}

fn replace_depot(w: &mut World, node: Node) {
    w.sim.with_node::<Node, _>(w.depot, |n, now, rng| {
        *n = node;
        ((), n.on_timer(now, rng))
    });
}

/// Alice sends one more message; it must reach Stored within the hour.
fn reaches_stored(w: &mut World, text: &str) {
    let id = say(w, text);
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(w, id), "{text}: not Stored: {:?}", state_of(w, id));
}

#[test]
fn restored_from_an_old_snapshot_the_depot_takes_a_new_epoch_and_stores_again() {
    let mut w = world();
    let a = say(&mut w, "one");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, a));
    let (image, record) = snapshot(&w);
    let before = epoch_of(&w).unwrap();
    let b = say(&mut w, "two");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, b));
    let c = say(&mut w, "three");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, c));

    // Back to the snapshot: its epoch, its counters, one message.
    replace_depot(&mut w, depot_node(Some(image), record));
    reaches_stored(&mut w, "after the restore");
    let after = epoch_of(&w).unwrap();
    assert_ne!(after, before, "a rolled back depot draws a new epoch");
    let m = w.sim.node::<MemberNode>(w.alice);
    assert_eq!(m.member.epochs(DEPOT).last(), Some(&after));
}

#[test]
fn wiped_with_a_new_epoch_the_depot_stores_again() {
    let mut w = world();
    history(&mut w);
    replace_depot(&mut w, depot_node(None, None));
    reaches_stored(&mut w, "after the wipe");
}

#[test]
fn wiped_and_given_its_old_epoch_again_the_depot_takes_another_and_stores_again() {
    let mut w = world();
    history(&mut w);
    let old = epoch_of(&w).unwrap();
    let (_, record) = snapshot(&w);
    // The 1 in 65536 draw: a blank store given the epoch members know.
    let mut blank = DepotPersist {
        epoch: old,
        ..record.unwrap()
    };
    blank.earlier.clear();
    let mut ids = 7u32;
    let (mut store, _) = FileStore::open_device(
        MemDevice::new((CFG.block_size * CFG.block_count) as usize),
        CFG,
        Box::new(move || {
            ids = ids.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ids
        }),
    )
    .unwrap();
    meshkeep_core::depot::store::Store::add_channel(&mut store, blank.slot, old).unwrap();
    let n = DepotNode::new(keys(), vec![], store, Some(blank));
    replace_depot(&mut w, n);
    reaches_stored(&mut w, "after the wipe");
    assert_ne!(epoch_of(&w), Some(old));
}

#[test]
fn recorded_announcements_do_not_move_a_member_after_the_depot_went_back() {
    let mut w = world();
    let a = say(&mut w, "one");
    w.sim.run_for(HOUR).unwrap();
    let (image, record) = snapshot(&w);
    let b = say(&mut w, "two");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, a) && stored(&w, b));
    let old = epoch_of(&w).unwrap();

    // Everything the depot sent so far is on the attacker's tape.
    let depot = w.depot;
    let tape: Vec<Vec<u8>> = w
        .sim
        .trace()
        .iter()
        .filter_map(|e| match e {
            meshkeep_sim::TraceEvent::Tx { node, raw, .. } if *node == depot => Some(raw.to_vec()),
            _ => None,
        })
        .collect();
    assert!(!tape.is_empty());

    replace_depot(&mut w, depot_node(Some(image), record));
    reaches_stored(&mut w, "after the restore");
    let new = epoch_of(&w).unwrap();
    assert_ne!(new, old);
    let epochs = w.sim.node::<MemberNode>(w.alice).member.epochs(DEPOT);
    let events = w.sim.node::<MemberNode>(w.alice).events.len();

    // The honest depot goes quiet; the tape is played to Alice.
    let mallory = w.mallory;
    w.sim.link_both(w.alice, w.depot, LinkCfg::lossy(1.0));
    for raw in tape {
        w.sim
            .with_node::<Replayer, _>(mallory, |_, _, _| ((), vec![Tx::new(raw, 0)]));
        w.sim.run_for(30_000).unwrap();
    }
    let m = w.sim.node::<MemberNode>(w.alice);
    assert_eq!(
        m.member.epochs(DEPOT),
        epochs,
        "no epoch change from a replay"
    );
    assert_eq!(m.member.epochs(DEPOT).last(), Some(&new));
    // Nothing recorded is news: no message changes state.
    let news = m.events[events..]
        .iter()
        .filter(|(_, e)| matches!(e, MemberEvent::State { .. }))
        .count();
    assert_eq!(news, 0, "recorded announcements changed a message");
    assert_eq!(epoch_of(&w), Some(new), "and the depot is not moved");
}

#[test]
fn restored_after_a_three_hour_outage_the_depot_still_takes_a_new_epoch() {
    // Members held the depot's time for hours; the stamp is the held value
    // while it is under 24 h old, so a restore after a long outage is seen.
    let mut w = world();
    let a = say(&mut w, "one");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, a));
    let (image, record) = snapshot(&w);
    let before = epoch_of(&w).unwrap();
    let b = say(&mut w, "two");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, b));

    // The depot is off the air for 3 hours, then comes back from the snapshot.
    w.sim.link_both(w.alice, w.depot, LinkCfg::lossy(1.0));
    w.sim.run_for(3 * HOUR).unwrap();
    w.sim.link_both(w.alice, w.depot, LinkCfg::perfect());
    replace_depot(&mut w, depot_node(Some(image), record));
    reaches_stored(&mut w, "after the outage and restore");
    assert_ne!(epoch_of(&w).unwrap(), before);
}

#[test]
fn rebooting_a_live_depot_never_changes_its_epoch() {
    // No wall clock anywhere: only the store's ceilings carry time across a
    // restart.
    let mut w = world();
    history(&mut w);
    let epoch = epoch_of(&w).unwrap();
    for k in 0..5 {
        let (image, record) = snapshot(&w);
        replace_depot(&mut w, depot_node(Some(image), record));
        reaches_stored(&mut w, &format!("after reboot {k}"));
        assert_eq!(epoch_of(&w), Some(epoch), "reboot {k}");
    }
}

/// Power-cycles the live depot from its image and keyed record, then puts a
/// stamped-0 request to it so this start raises its ceiling. Each quick
/// reboot gains `TIME_RESERVE_S + START_SKIP_S`, 32 minutes.
fn quick_reboot(w: &mut World, epoch: StoreEpoch) {
    let (image, record) = snapshot(w);
    replace_depot(w, depot_node(Some(image), record));
    let req = Request {
        tag: [0x35, 0x33, 0x01, 0x00],
        depot_time: 0,
        reply_path: Path::empty(2),
        op: Op::List { since: 0, max: 4 },
    };
    let sealed = req.seal(&keys().link, DEPOT, epoch).unwrap();
    let pkt = RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: Path::empty(2),
        payload: heapless::Vec::from_slice(&sealed).unwrap(),
    };
    w.sim.with_node::<Node, _>(w.depot, |n, now, rng| {
        let _ = n.depot.on_raw(now, &pkt, rng);
        ((), Vec::new())
    });
}

#[test]
fn a_stamp_over_24_hours_old_to_a_quickly_rebooted_depot_is_dropped_once_then_zero_is_answered() {
    let mut w = world();
    let a = say(&mut w, "one");
    w.sim.run_for(HOUR).unwrap();
    assert!(stored(&w, a));
    let epoch = epoch_of(&w).unwrap();
    let before = w.sim.node::<Node>(w.depot).depot.running_secs();
    for _ in 0..48 {
        quick_reboot(&mut w, epoch);
    }
    let ahead = w.sim.node::<Node>(w.depot).depot.running_secs();
    assert!(
        ahead >= before + 24 * 3600,
        "depot only {} s ahead of the held time",
        ahead - before
    );
    assert_eq!(epoch_of(&w), Some(epoch));

    // Requests reach the depot while its announcements and statuses do not,
    // so Alice's held time ages past 2 h locally and stays under 23 h.
    w.sim.link(w.alice, w.depot, LinkCfg::perfect());
    w.sim.link(w.depot, w.alice, LinkCfg::lossy(1.0));
    let since = w.sim.now();
    let id = say(&mut w, "over 24 h");
    w.sim.run_for(3 * HOUR).unwrap();

    let mut held = None;
    let mut zero_at = None;
    let mut held_tags = Vec::new();
    let mut zero_tags = Vec::new();
    let mut held_stamp_answered = false;
    let mut zero_stamp_answered = false;
    for e in w.sim.trace() {
        let meshkeep_sim::TraceEvent::Tx { at, node, raw, .. } = e else {
            continue;
        };
        if *at <= since {
            continue;
        }
        let Ok(pkt) = RawPacket::decode(raw) else {
            continue;
        };
        if pkt.payload_type != PT_RAW_CUSTOM {
            continue;
        }
        let Ok(hdr) = meshkeep_core::link::peek(&pkt.payload) else {
            continue;
        };
        if hdr.depot != DEPOT {
            continue;
        }
        if *node == w.alice && hdr.kind == meshkeep_core::link::LinkKind::Request {
            let (_, req) = Request::open(&keys().link, &pkt.payload).unwrap();
            if req.depot_time != 0 {
                held = Some(req.depot_time);
                held_tags.push(hdr.n);
            } else {
                zero_tags.push(hdr.n);
                if held.is_some() {
                    zero_at = Some(*at);
                }
            }
        }
        if *node == w.depot && hdr.kind == meshkeep_core::link::LinkKind::Status {
            if held_tags.contains(&hdr.n) {
                held_stamp_answered = true;
            }
            if zero_tags.contains(&hdr.n) {
                zero_stamp_answered = true;
            }
        }
    }
    let held = held.expect("Alice stamped the held time");
    assert!(held <= before, "held {held} above {before}");
    assert!(
        zero_at.is_some(),
        "Alice never stamped 0 after the dropped held stamp"
    );
    assert!(!held_stamp_answered, "the depot answered the held stamp");
    assert!(zero_stamp_answered, "the depot did not answer a stamp of 0");

    w.sim.link(w.depot, w.alice, LinkCfg::perfect());
    w.sim.run_for(3 * HOUR).unwrap();
    assert!(
        stored(&w, id),
        "over 24 h: not Stored: {:?}",
        state_of(&w, id)
    );
}

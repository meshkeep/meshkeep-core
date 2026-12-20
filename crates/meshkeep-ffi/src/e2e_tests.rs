//! S13: host end to end, a radio with no app reaches Stored.
//!
//! Every radio call goes through the C ABI as firmware makes it, on a fake
//! clock, with the journal on a two-file memory store and records in a map.
//! The depot is the core `DepotNode<MemStore>` on the simulator, joined to
//! the radio by a lossless and a lossy in-memory link with fixed seeds.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use meshkeep_core::api::{Command as ApiCommand, Event as ApiEvent, FORMAT_2};
use meshkeep_core::depot::store::{MemStore, Store};
use meshkeep_core::link::{self, LinkKind};
use meshkeep_core::member::CLASS_MESSAGE;
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::proto::journal::{Journal, JournalStore};
use meshkeep_core::raw::{PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, Route};
use meshkeep_core::record::{Content, Opened, RecordHeader};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, Invite, MemberKeys, MessageId, channel,
};
use meshkeep_sim::{
    DepotNode, LinkCfg, NodeOpts, RadioParams, RepeaterConfig, Sim, SimConfig, SimNode, SimRng,
    StockRepeater, TraceEvent, Tx,
};
use rand_core::RngCore;

use crate::tests::ONE_NODE;
use crate::*;

const SECRET: [u8; 16] = [7; 16];
const DEPOT: DepotId = DepotId([0x11, 0x22, 0x33, 0x44]);
const PREFIX: [u8; 4] = [0xA1, 0xB2, 0xC3, 0xD4];
const SERIAL: u8 = MK_TRANSPORT_SERIAL;
const CLIENT: u8 = 1;
const F: usize = MK_PROTO_FRAME_MAX;

type Frame = (u8, u8, Vec<u8>);
type RecordKeyBytes = [u8; MK_KEY_LEN];

#[derive(Default)]
struct JStore {
    files: [Vec<u8>; 2],
    fail_append: bool,
}

unsafe extern "C" fn j_len(ctx: *mut core::ffi::c_void, file: u8) -> i32 {
    // SAFETY: the platform passes a pointer to the Rc<RefCell<JStore>>.
    let s = unsafe { &*(ctx as *const RefCell<JStore>) }.borrow();
    let f = usize::from(file);
    if f > 1 {
        return -1;
    }
    s.files[f].len() as i32
}

unsafe extern "C" fn j_read(
    ctx: *mut core::ffi::c_void,
    file: u8,
    off: u32,
    buf: *mut u8,
    len: usize,
) -> i32 {
    // SAFETY: the platform passes a pointer to the Rc<RefCell<JStore>> and a
    // buffer of `len` writable bytes.
    let s = unsafe { &*(ctx as *const RefCell<JStore>) }.borrow();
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
    0
}

unsafe extern "C" fn j_append(
    ctx: *mut core::ffi::c_void,
    file: u8,
    buf: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: the platform passes a pointer to the Rc<RefCell<JStore>> and
    // `len` bytes at `buf`.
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
    s.files[f].extend_from_slice(bytes);
    0
}

unsafe extern "C" fn j_reset(ctx: *mut core::ffi::c_void, file: u8) -> i32 {
    // SAFETY: the platform passes a pointer to the Rc<RefCell<JStore>>.
    let cell = unsafe { &*(ctx as *const RefCell<JStore>) };
    let mut s = cell.borrow_mut();
    let f = usize::from(file);
    if f > 1 {
        return -1;
    }
    s.files[f].clear();
    0
}

/// The two journal files behind the core's own journal reader.
struct JRead(Rc<RefCell<JStore>>);

impl JournalStore for JRead {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        let s = self.0.borrow();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        Ok(s.files[f].len() as u32)
    }

    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        let s = self.0.borrow();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        let start = off as usize;
        let Some(src) = s.files[f].get(start..start + buf.len()) else {
            return Err(());
        };
        buf.copy_from_slice(src);
        Ok(())
    }

    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        let mut s = self.0.borrow_mut();
        if s.fail_append {
            return Err(());
        }
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        s.files[f].extend_from_slice(bytes);
        Ok(())
    }

    fn reset(&mut self, file: u8) -> Result<(), ()> {
        let mut s = self.0.borrow_mut();
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        s.files[f].clear();
        Ok(())
    }
}

fn journal_events(store: &Rc<RefCell<JStore>>) -> Vec<(u32, Vec<u8>)> {
    let mut jread = JRead(store.clone());
    let mut rng = SimRng::derive(0x5130_0000_0000_0055, 0x55);
    let mut journal = Journal::open(&mut jread, 64 * 1024, &mut rng).expect("journal opens");
    let (first, next) = (journal.first(), journal.next());
    let mut out = Vec::new();
    let mut buf = vec![0u8; meshkeep_core::proto::journal::MAX_EVENT];
    for seq in first..next {
        let len = journal
            .read(&mut jread, seq, &mut buf)
            .expect("journal read")
            .expect("journal holds the sequence");
        out.push((seq, buf[..len].to_vec()));
    }
    out
}

unsafe extern "C" fn c_random(ctx: *mut core::ffi::c_void, dest: *mut u8, len: usize) {
    // SAFETY: the platform passes a pointer to the Rc<RefCell<SimRng>> and a
    // buffer of `len` writable bytes.
    let r = unsafe { &*(ctx as *const RefCell<SimRng>) };
    let mut rng = r.borrow_mut();
    // SAFETY: the library gives `len` writable bytes.
    rng.fill_bytes(unsafe { core::slice::from_raw_parts_mut(dest, len) });
}

unsafe extern "C" fn c_alloc(
    _: *mut core::ffi::c_void,
    _: usize,
    _: usize,
) -> *mut core::ffi::c_void {
    core::ptr::null_mut()
}

unsafe extern "C" fn c_free(
    _: *mut core::ffi::c_void,
    _: *mut core::ffi::c_void,
    _: usize,
    _: usize,
) {
}

unsafe extern "C" fn c_panic(_: *mut core::ffi::c_void, _: *const core::ffi::c_char, _: usize) {}

struct RadioNode {
    platform: mk_platform,
    core: *mut mk_core,
    jstore: Rc<RefCell<JStore>>,
    records: Rc<RefCell<BTreeMap<RecordKeyBytes, Vec<u8>>>>,
    rng: Rc<RefCell<SimRng>>,
    rtc_unix: u32,
    frames: Vec<Frame>,
    pending_tx: Vec<Tx>,
    emitted: Vec<(u64, Vec<u8>)>,
    rx_log: Vec<(u64, Vec<u8>)>,
    hold_persist_class: Option<u8>,
    held_persist: Option<(RecordKeyBytes, Vec<u8>)>,
    clock_taken: Option<u32>,
}

impl RadioNode {
    fn unbooted(
        jstore: Rc<RefCell<JStore>>,
        records: Rc<RefCell<BTreeMap<RecordKeyBytes, Vec<u8>>>>,
        rng: Rc<RefCell<SimRng>>,
        rtc_unix: u32,
    ) -> Self {
        let mut node = Self {
            platform: mk_platform {
                size: core::mem::size_of::<mk_platform>() as u32,
                ctx: core::ptr::null_mut(),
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
                max_member_channels: 2,
                journal: core::ptr::null(),
                journal_nor: core::ptr::null(),
            },
            core: core::ptr::null_mut(),
            jstore,
            records,
            rng,
            rtc_unix,
            frames: Vec::new(),
            pending_tx: Vec::new(),
            emitted: Vec::new(),
            rx_log: Vec::new(),
            hold_persist_class: None,
            held_persist: None,
            clock_taken: None,
        };
        node.platform.ctx = Rc::as_ptr(&node.rng) as *mut RefCell<SimRng> as *mut core::ffi::c_void;
        node
    }

    fn new(
        jstore: Rc<RefCell<JStore>>,
        records: Rc<RefCell<BTreeMap<RecordKeyBytes, Vec<u8>>>>,
        rng: Rc<RefCell<SimRng>>,
        rtc_unix: u32,
    ) -> Self {
        let mut node = Self::unbooted(jstore, records, rng, rtc_unix);
        node.boot(0);
        node
    }

    fn now(&self, mono_ms: u64) -> mk_now {
        mk_now {
            mono_ms,
            unix_s: self.rtc_unix,
        }
    }

    fn journal_ops(&self) -> mk_journal_ops {
        mk_journal_ops {
            ctx: Rc::as_ptr(&self.jstore) as *mut RefCell<JStore> as *mut core::ffi::c_void,
            size_bytes: 64 * 1024,
            len: Some(j_len),
            read: Some(j_read),
            append: Some(j_append),
            reset: Some(j_reset),
        }
    }

    fn try_boot(&mut self, now: u64) -> i32 {
        self.frames.clear();
        self.pending_tx.clear();
        self.hold_persist_class = None;
        self.held_persist = None;
        let ops = self.journal_ops();
        self.platform.journal = &ops as *const mk_journal_ops;
        let mut c: *mut mk_core = core::ptr::null_mut();
        // SAFETY: the platform points at live backing stores.
        let r = unsafe { mk_init(0, MK_ABI_MINOR, &self.platform, &mut c) };
        self.platform.journal = core::ptr::null();
        if r != MK_OK {
            self.core = core::ptr::null_mut();
            return r;
        }
        self.core = c;
        let stored: Vec<(RecordKeyBytes, Vec<u8>)> = self
            .records
            .borrow()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (k, v) in &stored {
            // SAFETY: `c` is the node and the buffers are valid.
            let r = unsafe { mk_restore(self.core, k.as_ptr(), v.as_ptr(), v.len()) };
            assert_eq!(r, MK_OK, "mk_restore {:02x?}", k);
        }
        // SAFETY: `c` is the node.
        let r = unsafe { mk_start(self.core, self.now(now)) };
        assert_eq!(r, MK_OK, "mk_start");
        self.pump(now);
        MK_OK
    }

    fn boot(&mut self, now: u64) {
        assert_eq!(self.try_boot(now), MK_OK, "mk_init");
        assert!(
            self.pending_tx.is_empty(),
            "no transmits at boot before the app joins"
        );
    }

    fn drain_outputs(&mut self, now: u64) -> bool {
        let mut any = false;
        loop {
            let (mut kind, mut key, mut len) = (0u8, [0u8; MK_KEY_LEN], 0usize);
            let mut buf = [0u8; MK_RECORD_MAX];
            // SAFETY: `c` is the node and the buffers are valid.
            let r = unsafe {
                mk_poll_output(
                    self.core,
                    &mut kind,
                    key.as_mut_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut len,
                )
            };
            assert!(r >= 0, "mk_poll_output error {r}");
            if r == 0 {
                return any;
            }
            any = true;
            if kind == MK_OUT_EVENT {
                self.emitted.push((now, buf[..len].to_vec()));
                continue;
            }
            assert_eq!(kind, MK_OUT_PERSIST);
            if self.hold_persist_class == Some(key[0]) && len > 0 && self.held_persist.is_none() {
                self.hold_persist_class = None;
                self.held_persist = Some((key, buf[..len].to_vec()));
                return any;
            }
            {
                let mut recs = self.records.borrow_mut();
                recs.remove(&key);
                if len > 0 {
                    recs.insert(key, buf[..len].to_vec());
                }
            }
            // SAFETY: `c` is the node.
            let r = unsafe { mk_persist_done(self.core, self.now(now), true) };
            assert_eq!(r, MK_OK, "mk_persist_done");
        }
    }

    fn drain_tx(&mut self, now: u64) -> bool {
        let mut any = false;
        loop {
            let mut buf = [0u8; MK_TX_MAX];
            let (mut len, mut class) = (0usize, 0u8);
            // SAFETY: `c` is the node and the buffers are valid.
            let r = unsafe {
                mk_poll_tx(
                    self.core,
                    self.now(now),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut len,
                    &mut class,
                )
            };
            if r == 0 {
                return any;
            }
            assert_eq!(r, 1, "mk_poll_tx error {r}");
            let raw = buf[..len].to_vec();
            let mut handle = 0u32;
            // SAFETY: `c` is the node.
            let has = unsafe { mk_last_tx_handle(self.core, &mut handle) };
            let token = if has == 1 { u64::from(handle) + 1 } else { 0 };
            let mut t = Tx::new(raw, 0);
            if token != 0 {
                t = t.with_token(token);
            }
            self.pending_tx.push(t);
            any = true;
        }
    }

    fn poll_proto_once(&mut self, now: u64) -> Option<Frame> {
        let (mut via, mut who, mut len, mut flags) = (0u8, 0u8, 0usize, 0u8);
        let mut buf = [0u8; MK_PROTO_FRAME_MAX];
        // SAFETY: `c` is the node and the buffers are valid.
        let r = unsafe {
            mk_proto_poll(
                self.core,
                self.now(now),
                &mut via,
                &mut who,
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
                &mut flags,
            )
        };
        assert!(r >= 0, "mk_proto_poll error {r}");
        if r == 0 {
            return None;
        }
        assert_eq!(flags, 0);
        Some((via, who, buf[..len].to_vec()))
    }

    fn poll_proto_frames(&mut self, now: u64) -> bool {
        let mut any = false;
        while let Some(f) = self.poll_proto_once(now) {
            self.frames.push(f);
            any = true;
        }
        any
    }

    fn take_clock(&mut self) {
        let mut u = 0u32;
        // SAFETY: `c` is the node.
        let r = unsafe { mk_clock_take(self.core, &mut u) };
        assert!(r >= 0);
        if r == 1 {
            self.clock_taken = Some(u);
        }
    }

    fn pump(&mut self, now: u64) {
        loop {
            self.take_clock();
            let a = self.drain_outputs(now);
            let b = self.drain_tx(now);
            let c = self.poll_proto_frames(now);
            if !(a || b || c) {
                break;
            }
        }
    }

    fn take_tx(&mut self) -> Vec<Tx> {
        core::mem::take(&mut self.pending_tx)
    }

    fn take_frames(&mut self) -> Vec<Frame> {
        core::mem::take(&mut self.frames)
    }

    fn raw_send(&mut self, now: u64, transport: u8, client: u8, frame: &[u8]) -> Vec<Frame> {
        // SAFETY: `c` is the node and the frame is valid for its length.
        let r = unsafe {
            mk_proto_rx(
                self.core,
                self.now(now),
                transport,
                client,
                frame.as_ptr(),
                frame.len(),
            )
        };
        assert_eq!(r, 1, "Meshkeep frame");
        self.pump(now);
        self.take_frames()
    }

    fn session_end_abi(&mut self, transport: u8, client: u8) {
        // SAFETY: `c` is the node.
        let r = unsafe { mk_proto_session_end(self.core, transport, client) };
        assert_eq!(r, MK_OK);
    }

    fn status(&self) -> mk_status {
        let mut st = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            ..Default::default()
        };
        // SAFETY: `c` is the node and `st` is writable.
        let r = unsafe { mk_status_read(self.core, &mut st) };
        assert_eq!(r, MK_OK);
        st
    }
}

impl SimNode for RadioNode {
    fn on_receive(&mut self, now: u64, rx: &meshkeep_sim::Rx<'_>, _rng: &mut SimRng) -> Vec<Tx> {
        if self.core.is_null() {
            return Vec::new();
        }
        self.rx_log.push((now, rx.raw.to_vec()));
        // SAFETY: `c` is the node and the raw packet is valid for its length.
        let r = unsafe {
            mk_rx(
                self.core,
                self.now(now),
                rx.raw.as_ptr(),
                rx.raw.len(),
                rx.snr_x4,
                i16::from(rx.rssi),
            )
        };
        assert!(r >= 0, "mk_rx error {r}");
        self.pump(now);
        self.take_tx()
    }

    fn on_timer(&mut self, now: u64, _rng: &mut SimRng) -> Vec<Tx> {
        if self.core.is_null() {
            return Vec::new();
        }
        // SAFETY: `c` is the node.
        let r = unsafe { mk_tick(self.core, self.now(now)) };
        assert_eq!(r, MK_OK, "mk_tick");
        self.pump(now);
        self.take_tx()
    }

    fn next_deadline(&self) -> Option<u64> {
        if self.core.is_null() {
            return None;
        }
        // SAFETY: `c` is the node.
        let d = unsafe { mk_next_deadline(self.core) };
        (d != MK_NO_DEADLINE).then_some(d)
    }

    fn on_transmitted(&mut self, now: u64, token: u64, _rng: &mut SimRng) -> Vec<Tx> {
        if self.core.is_null() {
            return Vec::new();
        }
        if token != 0 {
            let handle = (token - 1) as u32;
            let cmd = ApiCommand::Transmitted { handle }.encode(FORMAT_2).unwrap();
            // SAFETY: `c` is the node and the command is valid.
            let r = unsafe { mk_command(self.core, self.now(now), cmd.as_ptr(), cmd.len()) };
            assert_eq!(r, MK_OK, "mk_command Transmitted");
        }
        self.pump(now);
        self.take_tx()
    }
}

struct Rig {
    sim: Sim,
    radio: usize,
    depot: usize,
    jstore: Rc<RefCell<JStore>>,
    records: Rc<RefCell<BTreeMap<RecordKeyBytes, Vec<u8>>>>,
}

impl Rig {
    fn new(seed: u64, rtc_unix: u32) -> Self {
        let mut sim = Sim::new(SimConfig::new(seed));
        let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
        let store = MemStore::new(40, 4096).unwrap();
        let depot = sim.add_node_with(
            "depot",
            DepotNode::new(keys, Vec::new(), store, None),
            NodeOpts::default(),
        );
        let jstore = Rc::new(RefCell::new(JStore::default()));
        let records = Rc::new(RefCell::new(BTreeMap::new()));
        let rng = Rc::new(RefCell::new(SimRng::derive(seed, 0x101)));
        let radio_node = RadioNode::new(jstore.clone(), records.clone(), rng, rtc_unix);
        let radio = sim.add_node_with("radio", radio_node, NodeOpts::default());
        sim.link_both(radio, depot, LinkCfg::perfect());
        // Start the depot at time 0 and let its epoch record become durable.
        sim.run_until(1_000).unwrap();
        Self {
            sim,
            radio,
            depot,
            jstore,
            records,
        }
    }

    /// A rig whose radio reaches the depot only through a stock repeater:
    /// the depot is out of earshot, so zero-hop packets never reach it.
    fn via_repeater(seed: u64, rtc_unix: u32) -> Self {
        let mut rig = Self::new(seed, rtc_unix);
        let rep = rig.sim.add_node(
            "rep",
            StockRepeater::new(RepeaterConfig::new(
                [0x51, 0x52, 0x53],
                RadioParams::UK_NARROW,
            )),
        );
        rig.link_loss(1.0);
        rig.sim.link_both(rig.radio, rep, LinkCfg::perfect());
        rig.sim.link_both(rig.depot, rep, LinkCfg::perfect());
        rig
    }

    /// A rig whose radio has not called `mk_init` yet, at simulated time 0.
    fn unbooted(seed: u64, rtc_unix: u32) -> Self {
        let mut sim = Sim::new(SimConfig::new(seed));
        let keys = DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret(SECRET)), DEPOT);
        let store = MemStore::new(40, 4096).unwrap();
        let depot = sim.add_node_with(
            "depot",
            DepotNode::new(keys, Vec::new(), store, None),
            NodeOpts::default(),
        );
        let jstore = Rc::new(RefCell::new(JStore::default()));
        let records = Rc::new(RefCell::new(BTreeMap::new()));
        let rng = Rc::new(RefCell::new(SimRng::derive(seed, 0x101)));
        let radio_node = RadioNode::unbooted(jstore.clone(), records.clone(), rng, rtc_unix);
        let radio = sim.add_node_with("radio", radio_node, NodeOpts::default());
        sim.link_both(radio, depot, LinkCfg::perfect());
        Self {
            sim,
            radio,
            depot,
            jstore,
            records,
        }
    }

    fn now(&self) -> u64 {
        self.sim.now()
    }

    fn link(&mut self, cfg: LinkCfg) {
        self.sim.link_both(self.radio, self.depot, cfg);
    }

    fn link_loss(&mut self, loss: f64) {
        self.link(LinkCfg::lossy(loss));
    }

    fn run_for(&mut self, ms: u64) {
        self.sim.run_for(ms).unwrap();
    }

    fn with_radio<R>(&mut self, f: impl FnOnce(&mut RadioNode, u64) -> R) -> R {
        let radio = self.radio;
        self.sim.with_node::<RadioNode, _>(radio, |r, now, _rng| {
            let ret = f(r, now);
            let tx = r.take_tx();
            (ret, tx)
        })
    }

    fn radio(&self) -> &RadioNode {
        self.sim.node::<RadioNode>(self.radio)
    }

    fn send_frame(&mut self, frame: &[u8]) -> Vec<Frame> {
        self.with_radio(|r, now| r.raw_send(now, SERIAL, CLIENT, frame))
    }

    fn journal_events(&self) -> Vec<(u32, Vec<u8>)> {
        journal_events(&self.jstore)
    }

    fn depot_held(&self) -> u32 {
        let d = self.sim.node::<DepotNode<MemStore>>(self.depot);
        d.depot.store().held(d.depot.slot())
    }

    fn radio_tx(&self) -> Vec<(u64, Vec<u8>)> {
        self.sim
            .trace()
            .iter()
            .filter_map(|e| match e {
                TraceEvent::Tx { at, node, raw, .. } if *node == self.radio => {
                    Some((*at, raw.to_vec()))
                }
                _ => None,
            })
            .collect()
    }

    fn radio_tx_count(&self) -> usize {
        self.radio_tx().len()
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn response(frames: &[Frame], op: u8, tag: u8) -> Option<(u8, Vec<u8>)> {
    frames.iter().find_map(|(via, who, f)| {
        if *via == SERIAL
            && *who == CLIENT
            && f.len() >= 4
            && f[0] == 0x50
            && f[1] == op
            && f[2] == tag
        {
            Some((f[3], f[4..].to_vec()))
        } else {
            None
        }
    })
}

fn hello_frame(tag: u8) -> Vec<u8> {
    vec![0xD0, 0x01, tag, b'M', b'K', 1, FORMAT_2, F as u8]
}

fn set_clock_frame(tag: u8, unix: u32) -> Vec<u8> {
    let mut v = vec![0xD0, 0x03, tag];
    v.extend_from_slice(&unix.to_le_bytes());
    v
}

fn read_events_frame(tag: u8, id: u32, cursor: u32) -> Vec<u8> {
    let mut v = vec![0xD0, 0x06, tag];
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&cursor.to_le_bytes());
    v
}

fn chunk_frames(op: u8, tag: u8, data: &[u8]) -> Vec<Vec<u8>> {
    let parts = data.len().div_ceil(F - 5).max(1);
    data.chunks(F - 5)
        .enumerate()
        .map(|(i, d)| {
            let mut v = vec![0xD0, op, tag, i as u8, parts as u8];
            v.extend_from_slice(d);
            v
        })
        .collect()
}

fn client_ref(install: u64, counter: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[..8].copy_from_slice(&install.to_be_bytes());
    r[8..].copy_from_slice(&counter.to_le_bytes());
    r
}

fn hash_of(secret: u8) -> u8 {
    meshkeep_core::channel_hash(&ChannelSecret([secret; 16]))
}

fn invite_text(valid_from: u32, valid_until: u32) -> String {
    Invite {
        version: 1,
        secret: ChannelSecret(SECRET),
        valid_from,
        valid_until,
        depots: heapless::Vec::from_slice(&[DEPOT]).unwrap(),
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Test").unwrap(),
        espnow_channel: None,
    }
    .to_text()
}

#[derive(Clone, Copy, Debug)]
struct Hello {
    id: u32,
    first: u32,
    next: u32,
    clock: u8,
}

fn app_hello(rig: &mut Rig, tag: u8) -> Hello {
    let frames = rig.send_frame(&hello_frame(tag));
    let (status, body) = response(&frames, 0x01, tag).expect("HELLO reply");
    assert_eq!(status, 0, "HELLO OK");
    assert_eq!(&body[0..2], b"MK");
    assert_eq!(body.len(), 40);
    Hello {
        id: le32(&body[28..32]),
        first: le32(&body[32..36]),
        next: le32(&body[36..40]),
        clock: body[27],
    }
}

fn app_set_clock(rig: &mut Rig, tag: u8, unix: u32) {
    let frames = rig.send_frame(&set_clock_frame(tag, unix));
    let (status, _) = response(&frames, 0x03, tag).expect("SET_CLOCK reply");
    assert_eq!(status, 0);
}

fn app_chunked(rig: &mut Rig, op: u8, tag: u8, data: &[u8]) -> Vec<Frame> {
    let parts = chunk_frames(op, tag, data);
    let mut all = Vec::new();
    for (i, frame) in parts.iter().enumerate() {
        let frames = rig.send_frame(frame);
        let (status, body) = response(&frames, op, tag)
            .unwrap_or_else(|| panic!("no response to op {op:#x} part {i}"));
        if i + 1 < parts.len() {
            assert_eq!(status, 1, "CONTINUE");
            assert_eq!(body, vec![i as u8]);
        } else {
            assert_eq!(status, 0, "final OK");
        }
        all.extend(frames);
    }
    all
}

fn app_configure_invite(rig: &mut Rig, tag: u8, invite: &str) {
    let mut data = vec![MK_CFG_INVITE];
    data.extend_from_slice(invite.as_bytes());
    app_chunked(rig, 0x04, tag, &data);
}

fn app_command(rig: &mut Rig, tag: u8, cmd: &[u8]) -> Vec<Frame> {
    app_chunked(rig, 0x05, tag, cmd)
}

fn send_ref_cmd(channel: u8, reference: [u8; 12], text: &str) -> Vec<u8> {
    ApiCommand::Send {
        channel: Some(channel),
        reference,
        text,
    }
    .encode(FORMAT_2)
    .unwrap()
}

/// Sends a one-part COMMAND, drains its records and sends, takes the OK reply
/// without starting the event stream, then ends the session.
fn app_command_and_end(rig: &mut Rig, tag: u8, cmd: &[u8]) -> Frame {
    let parts = chunk_frames(0x05, tag, cmd);
    assert_eq!(parts.len(), 1);
    rig.with_radio(|r, now| {
        // SAFETY: `c` is the node and the frame is valid.
        let rc = unsafe {
            mk_proto_rx(
                r.core,
                r.now(now),
                SERIAL,
                CLIENT,
                parts[0].as_ptr(),
                parts[0].len(),
            )
        };
        assert_eq!(rc, 1);
        loop {
            let a = r.drain_outputs(now);
            let b = r.drain_tx(now);
            if !(a || b) {
                break;
            }
        }
        let reply = r.poll_proto_once(now).expect("COMMAND OK");
        r.session_end_abi(SERIAL, CLIENT);
        reply
    })
}

fn app_read_events(rig: &mut Rig, tag: u8, id: u32, cursor: u32) -> (u8, u32, u32, Vec<Frame>) {
    let frames = rig.send_frame(&read_events_frame(tag, id, cursor));
    let (status, body) = response(&frames, 0x06, tag).expect("READ_EVENTS reply");
    let first = le32(&body[0..4]);
    let next = le32(&body[4..8]);
    let pushes = frames
        .into_iter()
        .filter(|(_, _, f)| f.len() >= 8 && f[0] == 0xD0 && f[1] == 0x01)
        .collect();
    (status, first, next, pushes)
}

fn reassemble_pushes(frames: &[Frame]) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut cur: Option<(u32, u8, Vec<u8>)> = None;
    for (_, _, f) in frames {
        if f.len() < 8 || f[0] != 0xD0 || f[1] != 0x01 {
            continue;
        }
        let seq = le32(&f[2..6]);
        let part = f[6];
        let parts = f[7];
        let data = &f[8..];
        match &mut cur {
            Some((s, next, buf)) if *s == seq => {
                assert_eq!(*next, part, "parts in order");
                buf.extend_from_slice(data);
                *next += 1;
                if *next == parts {
                    out.push((seq, core::mem::take(buf)));
                    cur = None;
                }
            }
            Some(_) => panic!("parts of an event are consecutive"),
            None => {
                assert_eq!(part, 0, "first part is 0");
                if parts == 1 {
                    out.push((seq, data.to_vec()));
                } else {
                    cur = Some((seq, 1, data.to_vec()));
                }
            }
        }
    }
    assert!(cur.is_none(), "complete event pushes only");
    out
}

fn decode_event(bytes: &[u8]) -> ApiEvent {
    ApiEvent::decode(bytes)
        .unwrap()
        .unwrap_or_else(|| panic!("unknown event: {bytes:02x?}"))
}

fn message_for_ref(events: &[(u32, Vec<u8>)], reference: [u8; 12]) -> MessageId {
    events
        .iter()
        .find_map(|(_, ev)| match decode_event(ev) {
            ApiEvent::Queued {
                id, reference: r, ..
            } if r == reference => Some(id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no Queued event for the reference"))
}

fn journal_has_stored(rig: &Rig, id: MessageId) -> Option<u8> {
    for (_, ev) in rig.journal_events() {
        if let ApiEvent::State { id: got, state, .. } = decode_event(&ev)
            && got == id
            && let OutboxState::Stored(n) = state
        {
            return Some(n);
        }
    }
    None
}

fn journal_has_state(rig: &Rig, id: MessageId, want: OutboxState) -> bool {
    rig.journal_events().iter().any(|(_, ev)| {
        matches!(decode_event(ev), ApiEvent::State { id: got, state, .. } if got == id && state == want)
    })
}

fn run_until_stored(rig: &mut Rig, id: MessageId, limit: u64) -> u8 {
    loop {
        if let Some(n) = journal_has_stored(rig, id) {
            return n;
        }
        assert!(rig.now() < limit, "Stored by {limit} ms, now {}", rig.now());
        rig.run_for(1_000);
    }
}

fn member_keys() -> MemberKeys {
    MemberKeys::derive(&ChannelSecret(SECRET))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OnAir {
    at: u64,
    route: Route,
    hops: usize,
    attempt: u8,
    sender_prefix: [u8; 4],
    sender_epoch: u16,
    sequence: u32,
    text: String,
}

fn radio_on_air(rig: &Rig) -> Vec<OnAir> {
    let keys = member_keys();
    let mut out = Vec::new();
    for (at, raw) in rig.radio_tx() {
        let Ok(pkt) = RawPacket::decode(&raw) else {
            continue;
        };
        if pkt.payload_type != PT_GRP_DATA {
            continue;
        }
        let Ok(rec) = channel::open(&keys, &pkt.payload) else {
            continue;
        };
        let Ok(hdr) = RecordHeader::parse(&rec) else {
            continue;
        };
        let text = match meshkeep_core::record::open(&keys, &rec) {
            Ok(Opened::Known {
                content: Content::Text(t),
                ..
            }) => t.to_string(),
            _ => String::new(),
        };
        out.push(OnAir {
            at,
            route: pkt.route,
            hops: pkt.path.hops(),
            attempt: hdr.attempt,
            sender_prefix: hdr.sender_prefix,
            sender_epoch: hdr.sender_epoch,
            sequence: hdr.sequence,
            text,
        });
    }
    out
}

fn first_announcement_time(rig: &Rig, since: u64) -> Option<u64> {
    rig.radio().rx_log.iter().find_map(|(t, raw)| {
        if *t < since {
            return None;
        }
        let Ok(pkt) = RawPacket::decode(raw) else {
            return None;
        };
        if pkt.payload_type != PT_RAW_CUSTOM {
            return None;
        }
        match link::peek(&pkt.payload) {
            Ok(h) if h.kind == LinkKind::Announce => Some(*t),
            _ => None,
        }
    })
}

fn emitted_stored_time(rig: &Rig, id: MessageId) -> Option<(u64, u8)> {
    rig.radio()
        .emitted
        .iter()
        .find_map(|(t, ev)| match decode_event(ev) {
            ApiEvent::State {
                id: got,
                state: OutboxState::Stored(n),
                ..
            } if got == id => Some((*t, n)),
            _ => None,
        })
}

#[test]
fn s13_1_join_send_end_then_reconnect_replays_sent_and_stored() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::new(0x5130_0000_0000_0001, 1_800_000_000);
    let ha = hash_of(7);

    let hello = app_hello(&mut rig, 0x10);
    assert_eq!((hello.first, hello.next), (0, 0));
    assert_eq!(hello.clock, 1, "rtc unix_s was non-zero");
    app_set_clock(&mut rig, 0x11, 1_800_000_010);
    let invite = invite_text(0, u32::MAX);
    app_configure_invite(&mut rig, 0x12, &invite);
    let (status, first, next, pushes) = app_read_events(&mut rig, 0x13, hello.id, 0);
    assert_eq!(status, 0);
    assert_eq!((first, next), (0, 1));
    let got = reassemble_pushes(&pushes);
    assert_eq!(got.len(), 1, "Channel event");
    assert!(matches!(
        decode_event(&got[0].1),
        ApiEvent::Channel { channel: Some(ch), .. } if ch == ha
    ));
    let old_cursor = next;

    let reference = client_ref(0x5130_0000_0000_0001, 1);
    let cmd = send_ref_cmd(ha, reference, "from the radio with no app");
    let reply = app_command_and_end(&mut rig, 0x14, &cmd);
    assert_eq!((reply.0, reply.1), (SERIAL, CLIENT));
    assert_eq!(&reply.2[..4], &[0x50, 0x05, 0x14, 0x00]);
    let id = message_for_ref(&rig.journal_events(), reference);
    assert_eq!(id.sequence, 0);

    let before = rig.radio().frames.len();
    assert_eq!(before, 0, "no pushes before the session ended");
    let stored_n = run_until_stored(&mut rig, id, 600_000);
    assert_eq!(stored_n, 1, "Stored (1)");
    assert_eq!(
        rig.radio().frames.len(),
        0,
        "no client read anything while the clock ran"
    );
    let events = rig.journal_events();
    assert_eq!(
        events.last().map(|(_, ev)| decode_event(ev)),
        Some(ApiEvent::State {
            channel: Some(ha),
            id,
            state: OutboxState::Stored(1),
        }),
        "the journal ends with Stored (1)"
    );

    let hello2 = app_hello(&mut rig, 0x20);
    assert_eq!(hello2.id, hello.id);
    assert_eq!(hello2.first, 0);
    assert_eq!(hello2.next, events.len() as u32);
    let (status, first, next, pushes) = app_read_events(&mut rig, 0x21, hello2.id, old_cursor);
    assert_eq!(status, 0, "OLD cursor is OK");
    assert_eq!((first, next), (0, events.len() as u32));
    let replay = reassemble_pushes(&pushes);
    let seqs: Vec<u32> = replay.iter().map(|(s, _)| *s).collect();
    let want: Vec<u32> = (old_cursor..events.len() as u32).collect();
    assert_eq!(seqs, want, "replay from the old cursor, in order");
    let sent = replay.iter().find_map(|(s, ev)| match decode_event(ev) {
        ApiEvent::State {
            id: got,
            state: OutboxState::Sent,
            ..
        } if got == id => Some(*s),
        _ => None,
    });
    let stored = replay.iter().find_map(|(s, ev)| match decode_event(ev) {
        ApiEvent::State {
            id: got,
            state: OutboxState::Stored(1),
            ..
        } if got == id => Some(*s),
        _ => None,
    });
    assert!(sent.is_some(), "Sent replayed");
    assert!(stored.is_some(), "Stored (1) replayed");
    assert!(sent < stored, "Sent before Stored");
}

#[test]
fn s13_2_rebuild_after_seeking_resend_continues_sequences_and_attempts() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::new(0x5130_0000_0000_0002, 1_800_000_000);
    let ha = hash_of(7);
    let hello = app_hello(&mut rig, 0x10);
    app_configure_invite(&mut rig, 0x11, &invite_text(0, u32::MAX));
    let reference = client_ref(0x5130_0000_0000_0002, 1);
    let _ = app_command_and_end(&mut rig, 0x12, &send_ref_cmd(ha, reference, "first"));
    let id = message_for_ref(&rig.journal_events(), reference);
    let old_events = rig.journal_events();
    let old_id = hello.id;

    // Run until the depot holds the flood, then lose the link before its
    // HOLD announcement so the radio never hears it.
    loop {
        if rig.depot_held() == 1 {
            break;
        }
        assert!(rig.now() < 30_000, "depot stored the flood");
        rig.run_for(100);
    }
    rig.link_loss(1.0);
    assert!(journal_has_state(&rig, id, OutboxState::Sent));
    assert_eq!(
        first_announcement_time(&rig, 0),
        None,
        "no announcement heard yet"
    );

    // Run until at least one seeking resend has gone out, still before any
    // announcement is heard, then rebuild the radio.
    let first_seek_at = loop {
        rig.run_for(100);
        if let Some(p) = radio_on_air(&rig)
            .into_iter()
            .find(|p| p.text == "first" && p.attempt > 0)
        {
            break p.at;
        }
        assert!(rig.now() < 400_000, "a seeking resend before the rebuild");
    };
    assert!(first_seek_at >= 180_000, "CHECK0 before seeking");
    assert_eq!(
        first_announcement_time(&rig, 0),
        None,
        "still no announcement heard"
    );
    let pre_attempts: Vec<u8> = radio_on_air(&rig)
        .into_iter()
        .filter(|p| p.text == "first")
        .map(|p| p.attempt)
        .collect();
    assert_eq!(pre_attempts, vec![0, 1], "flood then one seeking resend");
    let max_before = *pre_attempts.iter().max().unwrap();

    // Rebuild from the records map and the journal after the seeking resend.
    let before_reboot_events = rig.journal_events();
    let now = rig.now();
    let reboot_at = now;
    rig.with_radio(|r, now| r.boot(now));
    assert_eq!(rig.now(), now);
    let after_reboot_events = rig.journal_events();
    assert_eq!(
        &after_reboot_events[..before_reboot_events.len()],
        &before_reboot_events[..]
    );
    assert_eq!(&after_reboot_events[..old_events.len()], &old_events[..]);
    assert_eq!(
        rig.journal_events()
            .iter()
            .map(|(s, _)| *s)
            .collect::<Vec<_>>(),
        (0..rig.journal_events().len() as u32).collect::<Vec<_>>(),
        "journal sequences are consecutive across the rebuild"
    );

    // New session: same journal ID, sequences carried on.
    let hello2 = app_hello(&mut rig, 0x20);
    assert_eq!(hello2.id, old_id);
    assert_eq!(hello2.first, 0);
    assert_eq!(hello2.next, rig.journal_events().len() as u32);
    assert_eq!(rig.radio().status().outbox_messages, 1);

    // The link is still lost. The first resend after the rebuild must use an
    // attempt value above every one sent before the rebuild.
    let after_seek = loop {
        rig.run_for(100);
        if let Some(p) = radio_on_air(&rig)
            .into_iter()
            .find(|p| p.text == "first" && p.at >= reboot_at && p.attempt > 0)
        {
            break p;
        }
        assert!(
            rig.now() < reboot_at + 400_000,
            "a seeking resend after the rebuild"
        );
    };
    assert!(
        after_seek.attempt > max_before,
        "next attempt {} is above every attempt sent before the rebuild ({max_before})",
        after_seek.attempt
    );
    assert_eq!(after_seek.route, Route::Direct);
    assert_eq!(after_seek.hops, 0);
    assert_eq!(after_seek.sequence, id.sequence);
    assert_eq!(after_seek.sender_epoch, id.sender_epoch);
    rig.link_loss(0.2);

    // Announcement and confirmation get through on the lossy link.
    let n = run_until_stored(&mut rig, id, 3_000_000);
    assert_eq!(n, 1);

    // Send a second message after the rebuild: its sequence carries on.
    let ref2 = client_ref(0x5130_0000_0000_0002, 2);
    app_command(&mut rig, 0x21, &send_ref_cmd(ha, ref2, "second"));
    rig.run_for(5_000);
    let id2 = message_for_ref(&rig.journal_events(), ref2);
    assert_eq!(id2.sender_prefix, id.sender_prefix);
    assert_eq!(id2.sender_epoch, id.sender_epoch);
    assert_eq!(id2.sequence, id.sequence + 1, "sender sequence carries on");

    let air = radio_on_air(&rig);
    let first: Vec<&OnAir> = air.iter().filter(|p| p.text == "first").collect();
    assert!(!first.is_empty());
    assert_eq!(first[0].attempt, 0);
    assert_eq!(first[0].route, Route::Flood);
    assert_eq!(first[0].sequence, id.sequence);
    assert_eq!(first[0].sender_epoch, id.sender_epoch);
    assert_eq!(
        first.iter().filter(|p| p.route == Route::Flood).count(),
        1,
        "the flood was not sent again as new"
    );
    let mut seen_attempts = Vec::new();
    for p in &first[1..] {
        assert_eq!(p.route, Route::Direct, "seeking resends are zero-hop");
        assert_eq!(p.hops, 0, "zero-hop");
        assert!(p.attempt > 0);
        seen_attempts.push(p.attempt);
    }
    assert!(
        seen_attempts.len() >= 2,
        "seeking resends before and after the rebuild"
    );
    assert_eq!(
        seen_attempts,
        (1..=seen_attempts.len() as u8).collect::<Vec<_>>(),
        "attempt values carry on from the last persisted one, never twice as new"
    );
    let second: Vec<&OnAir> = air.iter().filter(|p| p.text == "second").collect();
    assert_eq!(
        second.iter().filter(|p| p.route == Route::Flood).count(),
        1,
        "one flood for the second message"
    );
    assert_eq!(
        second
            .iter()
            .find(|p| p.route == Route::Flood)
            .unwrap()
            .sequence,
        id2.sequence
    );
}

#[test]
fn s13_3_rebuild_before_message_record_accepts_one_resend() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::new(0x5130_0000_0000_0003, 1_800_000_000);
    let ha = hash_of(7);
    let _hello = app_hello(&mut rig, 0x10);
    app_configure_invite(&mut rig, 0x11, &invite_text(0, u32::MAX));
    let reference = client_ref(0x5130_0000_0000_0003, 1);
    let cmd = send_ref_cmd(ha, reference, "once");

    // Hold the message record persist and cut power before it is durable.
    rig.with_radio(|r, _now| r.hold_persist_class = Some(CLASS_MESSAGE));
    let frames = rig.send_frame(&chunk_frames(0x05, 0x12, &cmd)[0]);
    assert!(
        frames
            .iter()
            .all(|(_, _, f)| !(f.len() >= 4 && f[0] == 0x50 && f[1] == 0x05 && f[2] == 0x12)),
        "no OK before the message record is durable"
    );
    assert_eq!(
        rig.radio_tx_count(),
        0,
        "nothing transmitted before durable"
    );
    assert!(
        rig.radio().held_persist.is_some(),
        "message record was in flight"
    );
    assert_eq!(
        rig.records
            .borrow()
            .keys()
            .filter(|k| k[0] == CLASS_MESSAGE)
            .count(),
        0,
        "no message record in the map"
    );

    rig.with_radio(|r, now| r.boot(now));
    assert_eq!(
        rig.radio().status().outbox_messages,
        0,
        "no message after rebuild"
    );
    assert_eq!(
        rig.records
            .borrow()
            .keys()
            .filter(|k| k[0] == MK_CLASS_REFS)
            .count(),
        0,
        "no references record after rebuild"
    );
    assert_eq!(rig.radio_tx_count(), 0, "nothing was ever transmitted");

    // New session, resend the same reference through COMMAND.
    let _hello2 = app_hello(&mut rig, 0x20);
    let before_resend = rig.journal_events().len();
    let frames = app_command(&mut rig, 0x21, &send_ref_cmd(ha, reference, "once"));
    assert_eq!(response(&frames, 0x05, 0x21).expect("OK").0, 0);
    assert_eq!(rig.radio().status().outbox_messages, 1, "queued once");
    let events = rig.journal_events();
    let ids: Vec<MessageId> = events[before_resend..]
        .iter()
        .filter_map(|(_, ev)| match decode_event(ev) {
            ApiEvent::Queued {
                id, reference: r, ..
            } if r == reference => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 1, "one Queued after the rebuild");
    assert_eq!(
        rig.records
            .borrow()
            .keys()
            .filter(|k| k[0] == CLASS_MESSAGE)
            .count(),
        1,
        "one message record"
    );
    assert_eq!(
        rig.records
            .borrow()
            .keys()
            .filter(|k| k[0] == MK_CLASS_REFS)
            .count(),
        1,
        "one references record"
    );
    rig.run_for(5_000);
    let flood = radio_on_air(&rig);
    assert_eq!(flood.iter().filter(|p| p.text == "once").count(), 1);
    let tx_before = rig.radio_tx_count();

    // Another resend with the same reference queues nothing new.
    let frames = app_command(&mut rig, 0x22, &send_ref_cmd(ha, reference, "once"));
    assert_eq!(response(&frames, 0x05, 0x22).expect("OK").0, 0);
    rig.run_for(1_000);
    assert_eq!(rig.radio().status().outbox_messages, 1);
    assert_eq!(rig.radio_tx_count(), tx_before, "no new transmit");
    let air = radio_on_air(&rig);
    assert_eq!(air.iter().filter(|p| p.text == "once").count(), 1);
}

#[test]
fn s13_4_unknown_wall_clock_makes_past_window_advisory_and_flood_goes() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::new(0x5130_0000_0000_0004, 0);
    let ha = hash_of(7);
    let hello = app_hello(&mut rig, 0x10);
    assert_eq!(hello.clock, 0, "unix_s 0 is clock unset");
    let invite = invite_text(1_700_000_000, 1_700_003_600);
    app_configure_invite(&mut rig, 0x11, &invite);
    let reference = client_ref(0x5130_0000_0000_0004, 1);
    let _ = app_command_and_end(&mut rig, 0x12, &send_ref_cmd(ha, reference, "past"));
    let id = message_for_ref(&rig.journal_events(), reference);
    rig.run_for(5_000);

    let air = radio_on_air(&rig);
    let flood = air
        .iter()
        .find(|p| p.text == "past")
        .expect("the flood went out");
    assert_eq!(flood.route, Route::Flood);
    assert_eq!(flood.attempt, 0);
    let n = run_until_stored(&mut rig, id, 600_000);
    assert_eq!(n, 1);
}

#[test]
fn s13_5_never_heard_a_depot_seeks_zero_hop_at_seek0_doubling_then_stored() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::new(0x5130_0000_0000_0005, 1_800_000_000);
    let ha = hash_of(7);
    let _hello = app_hello(&mut rig, 0x10);
    app_configure_invite(&mut rig, 0x11, &invite_text(0, u32::MAX));
    rig.link_loss(1.0);
    let reference = client_ref(0x5130_0000_0000_0005, 1);
    let _ = app_command_and_end(&mut rig, 0x12, &send_ref_cmd(ha, reference, "seek"));
    let id = message_for_ref(&rig.journal_events(), reference);

    // Run until four seeking resends are out, then make the link lossless.
    let mut restore_at = None;
    while rig.now() < 1_500_000 {
        rig.run_for(1_000);
        let seeks = radio_on_air(&rig)
            .into_iter()
            .filter(|p| p.text == "seek" && p.attempt > 0)
            .count();
        if seeks >= 4 {
            restore_at = Some(rig.now());
            break;
        }
    }
    let restore_at = restore_at.expect("four seeking resends before SEEK0 doubling ends");
    rig.link(LinkCfg::perfect());

    // The next seeking resend reaches the depot; Stored follows the first
    // announcement the radio hears.
    let n = run_until_stored(&mut rig, id, 2_200_000);
    assert_eq!(n, 1);
    let ann_at = first_announcement_time(&rig, restore_at).expect("first announcement heard");
    let (stored_at, stored_n) = emitted_stored_time(&rig, id).expect("Stored event");
    assert_eq!(stored_n, 1);
    assert!(
        stored_at >= ann_at,
        "Stored at {stored_at} after announcement at {ann_at}"
    );
    assert!(rig.depot_held() >= 1, "depot stored the seeking resend");

    let air = radio_on_air(&rig);
    let mut first: Vec<OnAir> = air.into_iter().filter(|p| p.text == "seek").collect();
    first.sort_by_key(|p| p.at);
    assert!(first.len() >= 5);
    assert_eq!(first[0].attempt, 0);
    assert_eq!(first[0].route, Route::Flood);
    let seeks: Vec<&OnAir> = first.iter().filter(|p| p.attempt > 0).collect();
    assert!(seeks.len() >= 5, "at least five seeking resends");
    for p in &seeks {
        assert_eq!(p.route, Route::Direct, "seek is zero-hop");
        assert_eq!(p.hops, 0, "seek has an empty path");
        assert_eq!(p.sequence, id.sequence);
        assert_eq!(p.sender_epoch, id.sender_epoch);
    }
    let attempts: Vec<u8> = seeks.iter().map(|p| p.attempt).collect();
    assert_eq!(attempts[..5], [1, 2, 3, 4, 5]);
    assert!(first[0].at < seeks[0].at);
    let first_gap = seeks[0].at - first[0].at;
    assert!(
        (180_000..=190_000).contains(&first_gap),
        "the first seek follows CHECK0, gap {first_gap}"
    );
    for (i, w) in seeks.windows(2).enumerate().take(4) {
        let gap = w[1].at - w[0].at;
        let base = 60_000u64 << i;
        assert!(
            (base..=base + base / 4).contains(&gap),
            "gap {i} is {gap}, want {base}..={}",
            base + base / 4
        );
    }
}

#[test]
fn s13_6_journal_failing_from_start_blocks_all_transmits_until_recovery() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::unbooted(0x5130_0000_0000_0006, 1_800_000_000);
    let ha = hash_of(7);

    // The journal store fails before the radio boots.
    rig.jstore.borrow_mut().fail_append = true;
    let boot = rig.with_radio(|r, now| r.try_boot(now));
    assert_eq!(
        boot, MK_ERR_STORAGE,
        "mk_init refuses an unwritable journal"
    );
    assert!(rig.radio().core.is_null(), "the core stayed off");
    rig.run_for(80_000);
    assert_eq!(rig.radio_tx_count(), 0, "nothing transmits with no core");
    assert!(rig.radio().core.is_null());

    // The store recovers; startup now succeeds.
    rig.jstore.borrow_mut().fail_append = false;
    let boot = rig.with_radio(|r, now| r.try_boot(now));
    assert_eq!(boot, MK_OK, "mk_init after the store recovers");
    assert!(!rig.radio().core.is_null());

    // Fail again from before the join: runtime writes block transmits until
    // the store recovers.
    rig.jstore.borrow_mut().fail_append = true;
    let _hello = app_hello(&mut rig, 0x10);

    let invite = invite_text(0, u32::MAX);
    let mut data = vec![MK_CFG_INVITE];
    data.extend_from_slice(invite.as_bytes());
    let cfg = &chunk_frames(0x04, 0x11, &data)[0];
    let got = rig.send_frame(cfg);
    assert!(got.is_empty(), "no CONFIGURE reply while the journal fails");

    let reference = client_ref(0x5130_0000_0000_0006, 1);
    let cmd = send_ref_cmd(ha, reference, "held");
    let cmd_frames = chunk_frames(0x05, 0x12, &cmd);
    assert_eq!(cmd_frames.len(), 1);
    let got = rig.send_frame(&cmd_frames[0]);
    assert!(got.is_empty(), "no COMMAND reply while the journal fails");

    // Run past the retry schedule so the fault bit sets; nothing transmits.
    rig.run_for(80_000);
    assert_eq!(
        rig.radio_tx_count(),
        0,
        "nothing transmits while the journal fails"
    );
    let st = rig.radio().status();
    assert_ne!(st.faults & 2, 0, "journal fault bit set");
    assert_eq!(st.outbox_messages, 1);
    assert_eq!(rig.journal_events().len(), 0, "no event was journaled");

    // The store recovers; the next retry succeeds and work drains.
    rig.jstore.borrow_mut().fail_append = false;
    let id = loop {
        if let Some(id) = rig
            .journal_events()
            .iter()
            .find_map(|(_, ev)| match decode_event(ev) {
                ApiEvent::Queued {
                    id, reference: r, ..
                } if r == reference => Some(id),
                _ => None,
            })
        {
            break id;
        }
        assert!(
            rig.now() < 1_500_000,
            "the send is journaled after recovery"
        );
        rig.run_for(1_000);
    };
    let n = run_until_stored(&mut rig, id, 1_500_000);
    assert_eq!(n, 1);
    assert!(rig.radio_tx_count() > 0, "transmits after recovery");
    let st = rig.radio().status();
    assert_eq!(st.faults & 2, 0, "journal fault clears");
    let events = rig.journal_events();
    assert!(events.iter().any(|(_, ev)| matches!(
        decode_event(ev),
        ApiEvent::Channel { channel: Some(ch), .. } if ch == ha
    )));
    assert!(events.iter().any(|(_, ev)| matches!(
        decode_event(ev),
        ApiEvent::Queued { channel: Some(ch), reference: r, .. } if ch == ha && r == reference
    )));
    let frames = rig.with_radio(|r, _| r.take_frames());
    assert!(
        response(&frames, 0x04, 0x11).is_some(),
        "CONFIGURE reply after recovery"
    );
    assert!(
        response(&frames, 0x05, 0x12).is_some(),
        "COMMAND reply after recovery"
    );
}

/// Sends with `reference` after an earlier message reached Stored, with
/// every record durable but power lost before the flood leaves the radio,
/// then boots again. Returns the boot time.
fn send_then_lose_flood(rig: &mut Rig, ha: u8, reference: [u8; 12], text: &str) -> u64 {
    let cmd = send_ref_cmd(ha, reference, text);
    let boot_at = rig.with_radio(|r, now| {
        let _ = r.raw_send(now, SERIAL, CLIENT, &chunk_frames(0x05, 0x13, &cmd)[0]);
        assert!(
            !r.pending_tx.is_empty(),
            "the flood was handed to the radio"
        );
        r.pending_tx.clear();
        assert_eq!(r.try_boot(now), MK_OK);
        now
    });
    assert!(
        rig.records.borrow().keys().any(|k| k[0] == MK_CLASS_REFS),
        "the references record was durable"
    );
    boot_at
}

/// Sends the same reference again after the reboot and returns the message.
fn resend_same_ref(rig: &mut Rig, ha: u8, reference: [u8; 12], text: &str) -> MessageId {
    let _hello = app_hello(rig, 0x20);
    let before = rig.journal_events().len();
    let frames = app_command(rig, 0x21, &send_ref_cmd(ha, reference, text));
    assert_eq!(response(&frames, 0x05, 0x21).expect("OK").0, 0);
    let id = message_for_ref(&rig.journal_events(), reference);
    let queued_again = rig.journal_events()[before..]
        .iter()
        .filter(|(_, ev)| matches!(decode_event(ev), ApiEvent::Queued { id: got, .. } if got == id))
        .count();
    assert_eq!(queued_again, 1, "the resend reports the restored message");
    id
}

/// The message's states in the journal, in order.
fn states_of(rig: &Rig, id: MessageId) -> Vec<OutboxState> {
    rig.journal_events()
        .iter()
        .filter_map(|(_, ev)| match decode_event(ev) {
            ApiEvent::State { id: got, state, .. } if got == id => Some(state),
            _ => None,
        })
        .collect()
}

/// Spec issue 339, as on the companion bench: a message already Stored, then
/// a Send whose records are all durable but whose flood is still in the
/// radio's queue when power goes, then the same reference again after the
/// restart. The flood was never confirmed transmitted, so it goes once more
/// at boot with the same bytes; the radio's report shows Sent, and the
/// depot's announcement Stored (1).
#[test]
fn s13_7_reboot_before_flood_leaves_air_floods_once_more_then_stored() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::new(0x5130_0000_0000_0007, 1_800_000_000);
    let ha = hash_of(7);
    let _hello = app_hello(&mut rig, 0x10);
    app_configure_invite(&mut rig, 0x11, &invite_text(0, u32::MAX));
    let earlier = client_ref(0x5130_0000_0000_0007, 1);
    let _ = app_command(&mut rig, 0x12, &send_ref_cmd(ha, earlier, "earlier"));
    let earlier_id = message_for_ref(&rig.journal_events(), earlier);
    assert_eq!(run_until_stored(&mut rig, earlier_id, 600_000), 1);
    rig.run_for(60_000);

    let reference = client_ref(0x5130_0000_0000_0007, 2);
    let boot_at = send_then_lose_flood(&mut rig, ha, reference, "lost flood");
    let id = resend_same_ref(&mut rig, ha, reference, "lost flood");
    assert_eq!(
        rig.radio().status().outbox_messages,
        2,
        "nothing new queued"
    );

    let n = run_until_stored(&mut rig, id, boot_at + 300_000);
    assert_eq!(n, 1);
    let air: Vec<OnAir> = radio_on_air(&rig)
        .into_iter()
        .filter(|p| p.text == "lost flood")
        .collect();
    assert_eq!(air.len(), 1, "one flood on air, nothing else: {air:?}");
    assert_eq!(air[0].route, Route::Flood);
    assert_eq!(air[0].attempt, 0);
    assert_eq!(air[0].at, boot_at, "the flood goes again at boot");
    let states = states_of(&rig, id);
    let sent = states.iter().position(|s| *s == OutboxState::Sent);
    let stored = states.iter().position(|s| *s == OutboxState::Stored(1));
    assert!(
        sent.is_some() && sent < stored,
        "Sent then Stored (1): {states:?}"
    );
}

/// As S13.7 with the depot out of earshot behind a stock repeater. A
/// zero-hop resend never reaches the depot, so without the second flood
/// the message would end Held; the flood goes through the repeater and the
/// message reaches Stored (1).
#[test]
fn s13_8_reboot_before_flood_with_depot_behind_a_repeater_reaches_stored() {
    let _turn = ONE_NODE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rig = Rig::via_repeater(0x5130_0000_0000_0008, 1_800_000_000);
    let ha = hash_of(7);
    let _hello = app_hello(&mut rig, 0x10);
    app_configure_invite(&mut rig, 0x11, &invite_text(0, u32::MAX));
    let earlier = client_ref(0x5130_0000_0000_0008, 1);
    let _ = app_command(&mut rig, 0x12, &send_ref_cmd(ha, earlier, "earlier"));
    let earlier_id = message_for_ref(&rig.journal_events(), earlier);
    assert_eq!(run_until_stored(&mut rig, earlier_id, 600_000), 1);
    rig.run_for(60_000);

    let reference = client_ref(0x5130_0000_0000_0008, 2);
    let boot_at = send_then_lose_flood(&mut rig, ha, reference, "behind a repeater");
    let id = resend_same_ref(&mut rig, ha, reference, "behind a repeater");

    let mut stored = None;
    while rig.now() < boot_at + 3_600_000 {
        rig.run_for(10_000);
        let states = states_of(&rig, id);
        assert!(
            !states.contains(&OutboxState::Held),
            "Held before Stored: {states:?}"
        );
        if let Some(n) = journal_has_stored(&rig, id) {
            stored = Some(n);
            break;
        }
    }
    assert_eq!(stored, Some(1), "Stored (1) within an hour of the boot");
    let floods = radio_on_air(&rig)
        .into_iter()
        .filter(|p| p.text == "behind a repeater" && p.route == Route::Flood)
        .count();
    assert_eq!(floods, 1, "one flood on air");
    let states = states_of(&rig, id);
    let sent = states.iter().position(|s| *s == OutboxState::Sent);
    let st = states.iter().position(|s| *s == OutboxState::Stored(1));
    assert!(
        sent.is_some() && sent < st,
        "Sent then Stored (1): {states:?}"
    );
}

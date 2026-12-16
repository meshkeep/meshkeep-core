//! The discrete-event engine: simulated time, a radio channel with
//! half-duplex nodes and collisions, and the stock firmware's transmit
//! queue in front of every node.
//!
//! Nothing here reads a wall clock, sleeps or spawns a thread. Time is
//! [`Millis`] and advances only to the next event. Random draws come from
//! seeded streams (see [`SimRng`]): one for link loss, and two per node (its
//! own, and its radio's carrier-sense backoff), so a run is a pure function of
//! the seed and the scenario.
//!
//! # Radio model
//!
//! - Each directed link has a loss probability, drawn once per packet per
//!   link when the transmission starts. A lost packet leaves no signal at
//!   that receiver: no collision, no busy channel.
//! - A transmission occupies the channel for its airtime
//!   ([`RadioParams::airtime_ms`]) at every receiver that has a link from the
//!   sender and did not lose it.
//! - A node cannot receive while it transmits: a reception overlapping its
//!   own transmission is lost, whichever began first.
//! - Two receptions that overlap at a receiver are both lost. Receptions that
//!   only touch (one ends as the next begins) do not overlap.
//! - Carrier sense hears a signal only after it has been on air for
//!   [`NodeOpts::sense_delay_ms`], so transmissions that start closer together
//!   than that collide. The SX126x reports a busy channel from its
//!   PREAMBLE_DETECTED or HEADER_VALID flags (`CustomSX1262.h` `isReceiving`,
//!   L108-140), which take several symbols (4.1 ms each at SF8 and 62.5 kHz);
//!   the default is 5 symbols, an estimate, not a measurement.
//! - There is no capture effect: the louder of two overlapping packets does
//!   not survive.
//!
//! # Transmit queue (the dispatcher)
//!
//! Every node sends through the firmware's dispatcher model
//! (`src/Dispatcher.cpp`, `src/helpers/StaticPoolPacketManager.cpp`): a
//! 32-packet pool, delayed packets held until due, the lowest priority number
//! first and the earliest queued first among equals, carrier sense with a
//! 120, 240 or 360 ms random retry (`getCADFailRetryDelay`, `nextInt(1,4)*120`) and a 4 s limit, and the airtime token bucket
//! (capacity one hour times `1 / (1 + factor)`, full at start). A packet
//! offered to a full pool is dropped and counted.
//!
//! Not modelled: the receive-side score delay that spreads out flood
//! forwarding by signal quality, capture, preamble detection partway into a
//! packet, and clock drift.

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::rc::Rc;

use meshkeep_core::Millis;

use crate::radio::{LinkCfg, RadioParams};
use crate::rng::SimRng;

/// A node's index, in the order nodes were added.
pub type NodeId = usize;

/// Stream labels for [`SimRng::derive`].
const STREAM_LOSS: u64 = 1;
const STREAM_NODE: u64 = 0x1000;
const STREAM_RADIO: u64 = 0x2000;

/// Dispatcher constants, from `src/Dispatcher.cpp` and the repeater build.
const DUTY_WINDOW_MS: u64 = 3_600_000;
const MIN_TX_BUDGET_RESERVE_MS: u64 = 100;
const MIN_TX_BUDGET_AIRTIME_DIV: u64 = 2;
const MAX_TRANS_UNIT: usize = 255;
const CAD_FAIL_RETRY_UNIT_MS: u64 = 120;
const CAD_FAIL_MAX_MS: u64 = 4_000;
/// Packets a node's pool holds (`StaticPoolPacketManager(32)`).
pub const DEFAULT_POOL: usize = 32;
/// Default carrier-sense delay: about 5 symbols at SF8 and 62.5 kHz.
pub const DEFAULT_SENSE_DELAY_MS: Millis = 20;

/// One packet a node wants sent.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tx {
    /// The whole raw packet.
    pub raw: Vec<u8>,
    /// Lower sends first among packets that are due.
    pub priority: u8,
    /// Wait before the packet becomes due.
    pub delay_ms: Millis,
    /// Returned to the node by [`SimNode::on_transmitted`] when the packet
    /// has gone out.
    pub token: u64,
}

impl Tx {
    pub fn new(raw: Vec<u8>, priority: u8) -> Self {
        Self {
            raw,
            priority,
            delay_ms: 0,
            token: 0,
        }
    }

    pub fn delayed(mut self, delay_ms: Millis) -> Self {
        self.delay_ms = delay_ms;
        self
    }

    pub fn with_token(mut self, token: u64) -> Self {
        self.token = token;
        self
    }
}

/// A packet heard on air.
#[derive(Clone, Copy, Debug)]
pub struct Rx<'a> {
    pub raw: &'a [u8],
    /// SNR in quarter dB, as the radio reports it.
    pub snr_x4: i8,
    /// RSSI in dBm.
    pub rssi: i8,
}

/// Something with a radio. Time is passed in on every call; a node never
/// reads a clock. A node's random numbers come from the `rng` it is given.
///
/// Calling [`SimNode::on_timer`] early or without anything due must be
/// harmless, as it is for the core state machines.
pub trait SimNode: Any {
    /// A packet was decoded.
    fn on_receive(&mut self, now: Millis, rx: &Rx<'_>, rng: &mut SimRng) -> Vec<Tx>;

    /// The deadline from [`SimNode::next_deadline`] was reached.
    fn on_timer(&mut self, now: Millis, rng: &mut SimRng) -> Vec<Tx>;

    /// When the node next needs [`SimNode::on_timer`], if ever. A deadline in
    /// the past is treated as now; one that is still due after `on_timer` is
    /// retried a millisecond later, so a node that cannot make progress does
    /// not stop time.
    fn next_deadline(&self) -> Option<Millis>;

    /// A packet this node queued has finished transmitting.
    fn on_transmitted(&mut self, _now: Millis, _token: u64, _rng: &mut SimRng) -> Vec<Tx> {
        Vec::new()
    }
}

/// Per-node radio settings.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct NodeOpts {
    /// Airtime factor, clamped to 0 to 9 as the firmware does.
    pub airtime_factor: f64,
    /// Packets the transmit pool holds.
    pub pool: usize,
    /// Time from a node deciding to send until the radio has the packet
    /// queued: the serial, BLE or TCP round trip to a host behind a stock
    /// companion. Added to the delay of everything the node sends. Zero for a
    /// repeater, whose logic runs on the radio itself.
    ///
    /// Zero by default. A scenario that models a companion must set it and
    /// state why; it is not measured.
    pub latency_ms: Millis,
    /// How long a signal must have been on air before carrier sense reports
    /// the channel busy. See the module documentation.
    pub sense_delay_ms: Millis,
}

impl Default for NodeOpts {
    fn default() -> Self {
        Self {
            airtime_factor: 1.0,
            pool: DEFAULT_POOL,
            latency_ms: 0,
            sense_delay_ms: DEFAULT_SENSE_DELAY_MS,
        }
    }
}

/// Scenario-wide settings. The seed is fixed by the scenario and is never
/// changed to make a result pass.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct SimConfig {
    pub seed: u64,
    pub radio: RadioParams,
    /// Most events one `run_until` handles before giving up.
    pub event_limit: u64,
}

impl SimConfig {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            radio: RadioParams::UK_NARROW,
            event_limit: 50_000_000,
        }
    }
}

/// `run_until` handled `event_limit` events without reaching its time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EventLimit;

impl fmt::Display for EventLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("event limit reached")
    }
}

impl std::error::Error for EventLimit {}

/// Why a heard packet did not reach the node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxFail {
    /// Overlapped another reception, or the receiver's own transmission.
    Collision,
}

/// One line of the run's trace.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TraceEvent {
    /// A node began transmitting.
    Tx {
        at: Millis,
        node: NodeId,
        id: u64,
        priority: u8,
        raw: Rc<[u8]>,
    },
    /// A packet was lost on a link and left no signal.
    LinkLoss {
        at: Millis,
        from: NodeId,
        to: NodeId,
        id: u64,
    },
    /// A packet was decoded and given to the node.
    Rx {
        at: Millis,
        node: NodeId,
        from: NodeId,
        id: u64,
    },
    /// A packet was heard and could not be decoded.
    RxFail {
        at: Millis,
        node: NodeId,
        from: NodeId,
        id: u64,
        why: RxFail,
    },
    /// A node's pool was full and a packet was dropped.
    PoolFull { at: Millis, node: NodeId },
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

impl fmt::Display for TraceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tx {
                at,
                node,
                id,
                priority,
                raw,
            } => write!(f, "{at} tx n{node} #{id} p{priority} {}", hex(raw)),
            Self::LinkLoss { at, from, to, id } => {
                write!(f, "{at} loss n{from}->n{to} #{id}")
            }
            Self::Rx { at, node, from, id } => write!(f, "{at} rx n{node} from n{from} #{id}"),
            Self::RxFail {
                at,
                node,
                from,
                id,
                why,
            } => write!(f, "{at} rxfail n{node} from n{from} #{id} {why:?}"),
            Self::PoolFull { at, node } => write!(f, "{at} poolfull n{node}"),
        }
    }
}

/// Per-node counters.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NodeStats {
    pub tx_packets: u64,
    /// Milliseconds spent transmitting.
    pub tx_airtime_ms: u64,
    pub rx_packets: u64,
    pub rx_collisions: u64,
    pub pool_drops: u64,
}

struct Queued {
    ready_at: Millis,
    seq: u64,
    tx: Tx,
}

struct Reception {
    rec_id: u64,
    tx_id: u64,
    from: NodeId,
    start: Millis,
    end: Millis,
    corrupted: bool,
    link: LinkCfg,
    raw: Rc<[u8]>,
}

struct Radio {
    opts: NodeOpts,
    queue: Vec<Queued>,
    queue_seq: u64,
    tx_until: Millis,
    next_tx_time: Millis,
    cad_busy_start: Option<Millis>,
    budget_ms: u64,
    last_budget_update: Millis,
    dispatch_at: Option<Millis>,
    timer_at: Option<Millis>,
    active: Vec<Reception>,
    rng: SimRng,
    stats: NodeStats,
}

impl Radio {
    fn duty(&self) -> f64 {
        1.0 / (1.0 + self.opts.airtime_factor.clamp(0.0, 9.0))
    }

    fn max_budget(&self) -> u64 {
        (DUTY_WINDOW_MS as f64 * self.duty()) as u64
    }

    fn update_budget(&mut self, now: Millis) {
        let elapsed = now.saturating_sub(self.last_budget_update);
        let refill = (elapsed as f64 * self.duty()) as u64;
        if refill > 0 {
            self.budget_ms = (self.budget_ms + refill).min(self.max_budget());
            self.last_budget_update = now;
        }
    }

    fn transmitting(&self, now: Millis) -> bool {
        self.tx_until > now
    }

    /// Carrier sense: a signal that has been on air for at least the sense
    /// delay and is still on air.
    fn busy(&self, now: Millis) -> bool {
        let d = self.opts.sense_delay_ms.max(1);
        self.active
            .iter()
            .any(|r| r.start + d <= now && r.end > now)
    }
}

enum Event {
    Timer(NodeId),
    Dispatch(NodeId),
    TxEnd { node: NodeId, token: u64, air: u64 },
    RxEnd { node: NodeId, rec_id: u64 },
}

struct Slot {
    name: String,
    node: Box<dyn SimNode>,
    rng: SimRng,
    radio: Radio,
}

/// The simulator.
pub struct Sim {
    cfg: SimConfig,
    now: Millis,
    nodes: Vec<Slot>,
    links: Vec<Vec<(NodeId, LinkCfg)>>,
    events: BTreeMap<(Millis, u64), Event>,
    event_seq: u64,
    next_tx_id: u64,
    next_rec_id: u64,
    loss_rng: SimRng,
    trace: Vec<TraceEvent>,
    handled: u64,
}

impl Sim {
    pub fn new(cfg: SimConfig) -> Self {
        Self {
            loss_rng: SimRng::derive(cfg.seed, STREAM_LOSS),
            cfg,
            now: 0,
            nodes: Vec::new(),
            links: Vec::new(),
            events: BTreeMap::new(),
            event_seq: 0,
            next_tx_id: 1,
            next_rec_id: 1,
            trace: Vec::new(),
            handled: 0,
        }
    }

    pub fn config(&self) -> &SimConfig {
        &self.cfg
    }

    /// Simulated time now.
    pub fn now(&self) -> Millis {
        self.now
    }

    /// Adds a node with default radio settings.
    pub fn add_node(&mut self, name: &str, node: impl SimNode) -> NodeId {
        self.add_node_with(name, node, NodeOpts::default())
    }

    pub fn add_node_with(&mut self, name: &str, node: impl SimNode, opts: NodeOpts) -> NodeId {
        let id = self.nodes.len();
        let max_budget =
            (DUTY_WINDOW_MS as f64 / (1.0 + opts.airtime_factor.clamp(0.0, 9.0))) as u64;
        self.nodes.push(Slot {
            name: name.to_string(),
            node: Box::new(node),
            rng: SimRng::derive(self.cfg.seed, STREAM_NODE + id as u64),
            radio: Radio {
                opts,
                queue: Vec::new(),
                queue_seq: 0,
                tx_until: 0,
                next_tx_time: 0,
                cad_busy_start: None,
                budget_ms: max_budget,
                last_budget_update: self.now,
                dispatch_at: None,
                timer_at: None,
                active: Vec::new(),
                rng: SimRng::derive(self.cfg.seed, STREAM_RADIO + id as u64),
                stats: NodeStats::default(),
            },
        });
        self.links.push(Vec::new());
        self.reschedule_timer(id);
        id
    }

    pub fn node_name(&self, id: NodeId) -> &str {
        &self.nodes[id].name
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Sets the directed link `from` -> `to`: `to` hears `from` with `cfg`.
    /// Setting it again replaces it.
    pub fn link(&mut self, from: NodeId, to: NodeId, cfg: LinkCfg) {
        assert!(from != to && from < self.nodes.len() && to < self.nodes.len());
        let l = &mut self.links[from];
        match l.iter_mut().find(|(t, _)| *t == to) {
            Some(e) => e.1 = cfg,
            None => l.push((to, cfg)),
        }
    }

    /// Both directions with the same settings.
    pub fn link_both(&mut self, a: NodeId, b: NodeId, cfg: LinkCfg) {
        self.link(a, b, cfg);
        self.link(b, a, cfg);
    }

    /// Everything that happened, in order.
    pub fn trace(&self) -> &[TraceEvent] {
        &self.trace
    }

    /// The trace as text, one event per line, plain ASCII. Two runs of the
    /// same scenario and seed give the same bytes.
    pub fn trace_text(&self) -> String {
        let mut s = String::new();
        for e in &self.trace {
            let _ = writeln!(s, "{e}");
        }
        s
    }

    pub fn stats(&self, id: NodeId) -> NodeStats {
        self.nodes[id].radio.stats
    }

    /// Packets waiting in the node's transmit pool.
    pub fn queued(&self, id: NodeId) -> usize {
        self.nodes[id].radio.queue.len()
    }

    /// Airtime budget left, in milliseconds.
    pub fn budget_ms(&self, id: NodeId) -> u64 {
        self.nodes[id].radio.budget_ms
    }

    /// The node as its concrete type.
    pub fn node<T: SimNode>(&self, id: NodeId) -> &T {
        let n: &dyn Any = &*self.nodes[id].node;
        n.downcast_ref::<T>().expect("node is not that type")
    }

    /// Runs `f` on the node as its concrete type with the current time and
    /// the node's random stream, then queues the packets it returns. This is
    /// how a scenario acts as the user of a node, for example to send a
    /// message.
    pub fn with_node<T: SimNode, R>(
        &mut self,
        id: NodeId,
        f: impl FnOnce(&mut T, Millis, &mut SimRng) -> (R, Vec<Tx>),
    ) -> R {
        let now = self.now;
        let slot = &mut self.nodes[id];
        let n: &mut dyn Any = &mut *slot.node;
        let node = n.downcast_mut::<T>().expect("node is not that type");
        let (r, out) = f(node, now, &mut slot.rng);
        self.absorb(id, out);
        r
    }

    /// Handles every event due at or before `limit`, then sets the time to
    /// `limit`.
    pub fn run_until(&mut self, limit: Millis) -> Result<(), EventLimit> {
        let mut n = 0u64;
        while let Some((&(t, seq), _)) = self.events.first_key_value() {
            if t > limit {
                break;
            }
            if n >= self.cfg.event_limit {
                return Err(EventLimit);
            }
            n += 1;
            self.handled += 1;
            let ev = self.events.remove(&(t, seq)).expect("event present");
            self.now = t;
            self.handle(t, ev);
        }
        self.now = self.now.max(limit);
        Ok(())
    }

    /// `run_until(now + ms)`.
    pub fn run_for(&mut self, ms: Millis) -> Result<(), EventLimit> {
        self.run_until(self.now + ms)
    }

    /// True when no event is waiting: nothing more will ever happen unless a
    /// scenario acts.
    pub fn idle(&self) -> bool {
        self.events.is_empty()
    }

    fn push(&mut self, at: Millis, ev: Event) {
        self.event_seq += 1;
        self.events.insert((at, self.event_seq), ev);
    }

    fn handle(&mut self, t: Millis, ev: Event) {
        match ev {
            Event::Timer(id) => {
                if self.nodes[id].radio.timer_at != Some(t) {
                    return; // superseded
                }
                self.nodes[id].radio.timer_at = None;
                let slot = &mut self.nodes[id];
                let out = slot.node.on_timer(t, &mut slot.rng);
                self.absorb_after_timer(id, out);
            }
            Event::Dispatch(id) => {
                if self.nodes[id].radio.dispatch_at != Some(t) {
                    return; // superseded
                }
                self.nodes[id].radio.dispatch_at = None;
                self.dispatch(id);
            }
            Event::TxEnd { node, token, air } => {
                let r = &mut self.nodes[node].radio;
                r.update_budget(t);
                r.budget_ms = r.budget_ms.saturating_sub(air);
                if r.budget_ms < MIN_TX_BUDGET_RESERVE_MS {
                    let needed = MIN_TX_BUDGET_RESERVE_MS - r.budget_ms;
                    r.next_tx_time = t + (needed as f64 / r.duty()) as u64;
                } else {
                    r.next_tx_time = t;
                }
                let slot = &mut self.nodes[node];
                let out = slot.node.on_transmitted(t, token, &mut slot.rng);
                self.absorb(node, out);
                self.schedule_dispatch(node, t);
            }
            Event::RxEnd { node, rec_id } => {
                let r = &mut self.nodes[node].radio;
                let Some(i) = r.active.iter().position(|a| a.rec_id == rec_id) else {
                    return;
                };
                let rec = r.active.remove(i);
                if rec.corrupted {
                    r.stats.rx_collisions += 1;
                    self.trace.push(TraceEvent::RxFail {
                        at: t,
                        node,
                        from: rec.from,
                        id: rec.tx_id,
                        why: RxFail::Collision,
                    });
                    return;
                }
                r.stats.rx_packets += 1;
                self.trace.push(TraceEvent::Rx {
                    at: t,
                    node,
                    from: rec.from,
                    id: rec.tx_id,
                });
                let slot = &mut self.nodes[node];
                let rx = Rx {
                    raw: &rec.raw,
                    snr_x4: rec.link.snr_x4,
                    rssi: rec.link.rssi,
                };
                let out = slot.node.on_receive(t, &rx, &mut slot.rng);
                self.absorb(node, out);
            }
        }
    }

    /// Queue what a node returned and make sure its timer and dispatcher run.
    fn absorb(&mut self, id: NodeId, out: Vec<Tx>) {
        let now = self.now;
        let any = !out.is_empty();
        let latency = self.nodes[id].radio.opts.latency_ms;
        for tx in out {
            let r = &mut self.nodes[id].radio;
            if r.queue.len() >= r.opts.pool {
                r.stats.pool_drops += 1;
                self.trace.push(TraceEvent::PoolFull { at: now, node: id });
                continue;
            }
            r.queue_seq += 1;
            let seq = r.queue_seq;
            r.queue.push(Queued {
                ready_at: now + latency + tx.delay_ms,
                seq,
                tx,
            });
        }
        if any {
            self.schedule_dispatch(id, now);
        }
        self.reschedule_timer(id);
    }

    /// As [`Self::absorb`] after a timer fired: a deadline that is still due
    /// is retried a millisecond on, so time always advances.
    fn absorb_after_timer(&mut self, id: NodeId, out: Vec<Tx>) {
        let now = self.now;
        self.absorb(id, out);
        let r = &self.nodes[id].radio;
        if let Some(d) = self.nodes[id].node.next_deadline()
            && d <= now
            && r.timer_at.is_some_and(|t| t <= now)
        {
            let at = now + 1;
            self.nodes[id].radio.timer_at = Some(at);
            self.push(at, Event::Timer(id));
        }
    }

    fn reschedule_timer(&mut self, id: NodeId) {
        let Some(d) = self.nodes[id].node.next_deadline() else {
            self.nodes[id].radio.timer_at = None;
            return;
        };
        let at = d.max(self.now);
        if self.nodes[id].radio.timer_at != Some(at) {
            self.nodes[id].radio.timer_at = Some(at);
            self.push(at, Event::Timer(id));
        }
    }

    fn schedule_dispatch(&mut self, id: NodeId, at: Millis) {
        let at = at.max(self.now);
        match self.nodes[id].radio.dispatch_at {
            Some(x) if x <= at => {}
            _ => {
                self.nodes[id].radio.dispatch_at = Some(at);
                self.push(at, Event::Dispatch(id));
            }
        }
    }

    /// The dispatcher's `checkSend` for one node.
    fn dispatch(&mut self, id: NodeId) {
        let now = self.now;
        let params = self.cfg.radio;
        let r = &mut self.nodes[id].radio;
        if r.transmitting(now) {
            return; // TxEnd dispatches again
        }
        if r.queue.is_empty() {
            return;
        }
        if !r.queue.iter().any(|q| q.ready_at <= now) {
            let next = r.queue.iter().map(|q| q.ready_at).min().unwrap_or(now + 1);
            self.schedule_dispatch(id, next);
            return;
        }
        r.update_budget(now);
        let need = params.est_airtime_ms(MAX_TRANS_UNIT) / MIN_TX_BUDGET_AIRTIME_DIV;
        if r.budget_ms < need {
            let needed = need - r.budget_ms;
            r.next_tx_time = now + (needed as f64 / r.duty()) as u64;
            let at = r.next_tx_time.max(now + 1);
            self.schedule_dispatch(id, at);
            return;
        }
        if now < r.next_tx_time {
            let at = r.next_tx_time;
            self.schedule_dispatch(id, at);
            return;
        }
        if r.busy(now) {
            let start = *r.cad_busy_start.get_or_insert(now);
            if now - start <= CAD_FAIL_MAX_MS {
                let wait = CAD_FAIL_RETRY_UNIT_MS * (1 + r.rng.below(3));
                r.next_tx_time = now + wait;
                let at = r.next_tx_time;
                self.schedule_dispatch(id, at);
                return;
            }
            // Busy for too long: send anyway, as the firmware does.
        }
        r.cad_busy_start = None;
        let pick = r
            .queue
            .iter()
            .enumerate()
            .filter(|(_, q)| q.ready_at <= now)
            .min_by_key(|(_, q)| (q.tx.priority, q.seq))
            .map(|(i, _)| i)
            .expect("a due packet exists");
        let q = r.queue.remove(pick);
        self.start_tx(id, q.tx);
    }

    fn start_tx(&mut self, id: NodeId, tx: Tx) {
        let now = self.now;
        let air = self.cfg.radio.airtime_ms(tx.raw.len());
        let end = now + air;
        let tx_id = self.next_tx_id;
        self.next_tx_id += 1;
        let raw: Rc<[u8]> = Rc::from(tx.raw.as_slice());

        let r = &mut self.nodes[id].radio;
        r.tx_until = end;
        r.stats.tx_packets += 1;
        r.stats.tx_airtime_ms += air;
        // Half duplex: anything this node was hearing is lost.
        for a in r.active.iter_mut().filter(|a| a.end > now) {
            a.corrupted = true;
        }
        self.trace.push(TraceEvent::Tx {
            at: now,
            node: id,
            id: tx_id,
            priority: tx.priority,
            raw: raw.clone(),
        });

        let links = self.links[id].clone();
        for (to, link) in links {
            let lost = self.loss_rng.unit() < link.loss;
            if lost {
                self.trace.push(TraceEvent::LinkLoss {
                    at: now,
                    from: id,
                    to,
                    id: tx_id,
                });
                continue;
            }
            let rec_id = self.next_rec_id;
            self.next_rec_id += 1;
            let rr = &mut self.nodes[to].radio;
            let mut corrupted = rr.transmitting(now);
            for a in &mut rr.active {
                if a.end > now {
                    a.corrupted = true;
                    corrupted = true;
                }
            }
            rr.active.push(Reception {
                rec_id,
                tx_id,
                from: id,
                start: now,
                end,
                corrupted,
                link,
                raw: raw.clone(),
            });
            self.push(end, Event::RxEnd { node: to, rec_id });
        }
        self.push(
            end,
            Event::TxEnd {
                node: id,
                token: tx.token,
                air,
            },
        );
    }
}

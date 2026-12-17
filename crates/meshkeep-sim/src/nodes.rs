//! Meshkeep nodes: the real core state machines on a simulated radio.
//!
//! [`MemberNode`] wraps [`meshkeep_core::Member`] and [`DepotNode`] wraps
//! [`meshkeep_core::depot::Depot`] over any [`Store`], so a scenario runs the
//! code that ships, with the store of its choice (the core's `MemStore` or the
//! host's `FileStore` over a RAM device). Nothing of the protocol is
//! re-implemented here: a node feeds what it hears to the machine, runs its
//! deadline, saves the records it is asked to save (always successfully; the
//! store itself has the fault injection) and hands the packets it returns to
//! the radio.
//!
//! Both sit behind a stock companion, as the host tools do, so they keep its
//! limits: a packet over 173 bytes is never reported to them, one over 174
//! bytes is not sent (and counted), and every packet goes out at the
//! companion's raw-send priority 0 in the order the machine gave it, lowest
//! machine priority first within one batch (as `mkhost depot` orders it).

use std::collections::BTreeMap;

use meshkeep_core::depot::store::Store;
use meshkeep_core::depot::{Depot, DepotOutput, DepotPersist, DepotState};
use meshkeep_core::{
    DepotChannelKeys, MAX_APP_RX_LOG, MAX_APP_TX, Member, MemberConfig, MemberEvent, MemberOutput,
    Millis, Now, Path, RawPacket, RecordKey, RxMeta, message::MessageId,
};

use crate::engine::{Rx, SimNode, Tx};
use crate::rng::SimRng;

/// Why a node did not send or hear a packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CompanionLimits {
    /// Packets the companion would not send: over 174 bytes.
    pub tx_too_long: u64,
    /// Packets the companion would not report: over 173 bytes.
    pub rx_too_long: u64,
}

/// A Meshkeep member.
pub struct MemberNode {
    pub member: Member,
    /// Unix seconds at monotonic time 0.
    wall0: u32,
    records: BTreeMap<RecordKey, Vec<u8>>,
    /// Every event, with the time it was taken.
    pub events: Vec<(Millis, MemberEvent)>,
    pub limits: CompanionLimits,
    /// Whether the member is told when a packet it sent is on air. The
    /// firmware's own sends report it; a stock companion does not, so a node
    /// that models the host tools turns it off (see [`Self::host_style`]).
    report_transmitted: bool,
}

impl MemberNode {
    /// `wall0` is the wall clock, in Unix seconds, when simulated time is 0.
    pub fn new(cfg: MemberConfig, wall0: u32) -> Self {
        Self {
            member: Member::new(cfg),
            wall0,
            records: BTreeMap::new(),
            events: Vec::new(),
            limits: CompanionLimits::default(),
            report_transmitted: true,
        }
    }

    /// Behaves as under `mkhost client`: the stock companion never reports a
    /// packet sent, so the member is not told.
    pub fn host_style(mut self) -> Self {
        self.report_transmitted = false;
        self
    }

    fn now(&self, mono: Millis) -> Now {
        Now::new(mono, Some(self.wall0 + (mono / 1000) as u32))
    }

    /// Starts the member. Call once, through `Sim::with_node`.
    pub fn start(&mut self, mono: Millis, rng: &mut SimRng) -> Vec<Tx> {
        let now = self.now(mono);
        self.member.start(now, rng).expect("member starts");
        self.pump(mono)
    }

    /// The user sends a text. Returns its id when the outbox took it.
    pub fn send_text(
        &mut self,
        mono: Millis,
        text: &str,
        rng: &mut SimRng,
    ) -> (Option<MessageId>, Vec<Tx>) {
        let now = self.now(mono);
        let id = self.member.send(now, text, rng).expect("member is started");
        (id, self.pump(mono))
    }

    /// Texts the member has been shown, in order.
    pub fn texts(&self) -> Vec<String> {
        self.events
            .iter()
            .filter_map(|(_, e)| match e {
                MemberEvent::Message { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect()
    }

    /// Saves what the member asks to save, records its events and takes the
    /// packets it will send.
    fn pump(&mut self, mono: Millis) -> Vec<Tx> {
        let now = self.now(mono);
        let mut tx = Vec::new();
        loop {
            let mut progressed = false;
            while let Some(o) = self.member.poll_output() {
                progressed = true;
                match o {
                    MemberOutput::Persist { key, value } => {
                        if value.is_empty() {
                            self.records.remove(&key);
                        } else {
                            self.records.insert(key, value);
                        }
                        self.member.persist_done(now, true);
                    }
                    MemberOutput::Event(e) => self.events.push((mono, e)),
                }
            }
            while let Some(m) = self.member.poll_transmit(now) {
                progressed = true;
                if m.raw.len() > MAX_APP_TX {
                    self.limits.tx_too_long += 1;
                    continue;
                }
                let token = m.handle.map_or(0, |h| u64::from(h) + 1);
                tx.push(Tx::new(m.raw.to_vec(), 0).with_token(token));
            }
            if !progressed {
                break;
            }
        }
        tx
    }
}

impl SimNode for MemberNode {
    fn on_receive(&mut self, now: Millis, rx: &Rx<'_>, rng: &mut SimRng) -> Vec<Tx> {
        if rx.raw.len() > MAX_APP_RX_LOG {
            self.limits.rx_too_long += 1;
            return Vec::new();
        }
        let meta = RxMeta {
            snr_x4: rx.snr_x4,
            rssi: rx.rssi,
        };
        let n = self.now(now);
        self.member.on_rx_with(n, rx.raw, Some(meta), rng);
        self.pump(now)
    }

    fn on_timer(&mut self, now: Millis, rng: &mut SimRng) -> Vec<Tx> {
        let n = self.now(now);
        self.member.tick(n, rng);
        self.pump(now)
    }

    fn next_deadline(&self) -> Option<Millis> {
        self.member.next_deadline()
    }

    fn on_transmitted(&mut self, now: Millis, token: u64, rng: &mut SimRng) -> Vec<Tx> {
        if token != 0 && self.report_transmitted {
            let n = self.now(now);
            self.member.transmitted(n, (token - 1) as u32, rng);
        }
        self.pump(now)
    }
}

/// A Meshkeep depot for one channel.
pub struct DepotNode<S: Store + 'static> {
    pub depot: Depot<S>,
    /// The channel's keyed record as last saved.
    pub record: Option<DepotPersist>,
    pub states: Vec<(Millis, DepotState)>,
    pub limits: CompanionLimits,
}

impl<S: Store + 'static> DepotNode<S> {
    pub fn new(
        keys: DepotChannelKeys,
        area_paths: Vec<Path>,
        store: S,
        persisted: Option<DepotPersist>,
    ) -> Self {
        Self {
            depot: Depot::new(keys, area_paths, store, persisted.clone()),
            record: persisted,
            states: Vec::new(),
            limits: CompanionLimits::default(),
        }
    }

    /// Carries out the machine's outputs, as the host does: the keyed record
    /// first, then transmissions lowest machine priority first.
    fn apply(&mut self, mono: Millis, rng: &mut SimRng, outputs: Vec<DepotOutput>) -> Vec<Tx> {
        let mut work = outputs;
        let mut all: Vec<Tx> = Vec::new();
        while !work.is_empty() {
            // As `mkhost depot` does, each round of outputs is sent in transmit
            // order before the next round's.
            let mut sends: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut next = Vec::new();
            for o in work {
                match o {
                    DepotOutput::Persist => {
                        self.record = self.depot.persist();
                        next.extend(self.depot.persist_done(mono, true, rng));
                    }
                    DepotOutput::StateChanged(s) => self.states.push((mono, s)),
                    DepotOutput::Omitted { count, .. } => {
                        self.limits.tx_too_long += u64::from(count)
                    }
                    DepotOutput::Transmit { priority, raw } => {
                        if raw.len() > MAX_APP_TX {
                            self.limits.tx_too_long += 1;
                        } else {
                            sends.push((priority as u8, raw.to_vec()));
                        }
                    }
                }
            }
            sends.sort_by_key(|(p, _)| *p);
            all.extend(sends.into_iter().map(|(_, r)| Tx::new(r, 0)));
            work = next;
        }
        all
    }
}

impl<S: Store + 'static> SimNode for DepotNode<S> {
    fn on_receive(&mut self, now: Millis, rx: &Rx<'_>, rng: &mut SimRng) -> Vec<Tx> {
        if rx.raw.len() > MAX_APP_RX_LOG {
            self.limits.rx_too_long += 1;
            return Vec::new();
        }
        let Ok(pkt) = RawPacket::decode(rx.raw) else {
            return Vec::new();
        };
        let out = self.depot.on_raw(now, &pkt, rng);
        self.apply(now, rng, out)
    }

    fn on_timer(&mut self, now: Millis, rng: &mut SimRng) -> Vec<Tx> {
        let out = self.depot.on_tick(now, rng);
        self.apply(now, rng, out)
    }

    fn next_deadline(&self) -> Option<Millis> {
        self.depot.next_deadline()
    }
}

#[cfg(test)]
mod tests {
    use meshkeep_core::depot::store::MemStore;
    use meshkeep_core::depot::{Omitted, Priority};
    use meshkeep_core::{ChannelSecret, DepotId, MemberKeys};

    use super::*;

    fn node() -> DepotNode<MemStore> {
        let keys = DepotChannelKeys::for_depot(
            &MemberKeys::derive(&ChannelSecret([7; 16])),
            DepotId([0xd1, 0x22, 0x33, 0x44]),
        );
        DepotNode::new(keys, Vec::new(), MemStore::new(40, 4096).unwrap(), None)
    }

    fn transmit(priority: Priority, byte: u8) -> DepotOutput {
        DepotOutput::Transmit {
            priority,
            raw: heapless::Vec::from_slice(&[byte; 8]).unwrap(),
        }
    }

    #[test]
    fn an_omitted_output_counts_every_packet_it_stands_for() {
        let mut n = node();
        let mut rng = SimRng::derive(0x4d4b_5349_4d30_0273, 1);
        let omitted = DepotOutput::Omitted {
            what: Omitted::PushSymbols,
            count: 5,
            len: 200,
            path_bytes: 32,
        };
        n.apply(0, &mut rng, vec![omitted]);
        assert_eq!(n.limits.tx_too_long, 5);
    }

    #[test]
    fn a_round_is_sent_lowest_machine_priority_first() {
        let mut n = node();
        let mut rng = SimRng::derive(0x4d4b_5349_4d30_0273, 2);
        let out = vec![
            transmit(Priority::PushSymbol, 3),
            transmit(Priority::Status, 0),
            transmit(Priority::Replay, 2),
        ];
        let sent: Vec<u8> = n.apply(0, &mut rng, out).iter().map(|t| t.raw[0]).collect();
        assert_eq!(sent, vec![0, 2, 3]);
    }
}

//! Compare a lost route and two ways to spend a known route. The link
//! state is private to the radio. Fresh route inputs are injected separately.
use super::*;
use meshkeep_handover::{ATTEMPTS, sender::SEARCH};

const FIRST: u64 = 5569794815874301953;
const GAP: u64 = 90;
const POLICIES: [Policy; 3] = [Policy::Cold, Policy::All, Policy::SaveLast];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Policy {
    Cold,
    All,
    SaveLast,
}

impl Policy {
    fn ordinary(self) -> usize {
        match self {
            Self::Cold => 1,
            Self::All => ATTEMPTS,
            Self::SaveLast => ATTEMPTS - 1,
        }
    }
}

struct Contact {
    site: Site,
    serial: u64,
}

// A contact is an authorised route observation with a monotonically
// increasing ID in this fixture. A repeated observation is not a new visit.
fn on_contact(s: &mut Journal, now: u64, contact: &Contact) -> Option<Offer> {
    if contact.site != east() || s.last_contact.is_some_and(|n| contact.serial <= n) {
        return None;
    }
    let offer = s.reserve(now, false, GAP)?;
    s.last_contact = Some(contact.serial);
    Some(offer)
}

struct Outage {
    stations: Stations,
    disk: Store<Journal>,
    line: Line,
    path: Path,
}

impl Outage {
    fn new(seed: u64, label: &str) -> Self {
        let stations = Stations::new(label, 1);
        let disk = stations.sender();
        let path = path(3, 0);
        let line = Line::configured(&path, true, seed, LinkCfg::lossy(1.), Endpoint::new());
        Self {
            stations,
            disk,
            line,
            path,
        }
    }

    fn reopen(self) -> Self {
        drop(self.disk);
        let disk = self.stations.sender();
        Self { disk, ..self }
    }

    fn check(&self, at: u64, count: usize) {
        let journal = self.disk.read().unwrap();
        let task = journal.model.task(PRESS).unwrap();
        assert_eq!(task.original(), TEXT);
        assert_eq!(task.spent(), count);
        assert_eq!(journal.offers.len(), count);
        assert!(journal.answers.is_empty());
        assert_eq!(task.initial_route(), Some(Via::ScopedFlood));
        let expected = if count == ATTEMPTS || at >= SEARCH {
            View::Held
        } else {
            View::Unconfirmed
        };
        assert_eq!(
            journal.model.view(PRESS, &east(), Some(START + at)),
            Some(expected)
        );
        let sent = self.line.sim.stats(self.line.left);
        assert_eq!(sent.tx_packets, count as u64);
        // Direct, three-byte hash width, including group padding for the flood.
        assert_eq!(sent.tx_airtime_ms, 1460 + 1394 * (count as u64 - 1));
        assert_eq!(self.line.sim.stats(self.line.right).rx_packets, 0);
        assert_eq!(self.line.sim.stats(self.line.right).tx_packets, 0);
        assert_eq!(
            Store::<Depot>::open(&self.stations.depot())
                .unwrap()
                .read()
                .unwrap()
                .count(),
            0
        );
    }

    fn isolate(mut self, policy: Policy, restart: u64, until: u64) -> Self {
        // Fixed grid for the recovery control. No contention or jitter.
        for at in (0..=until).step_by(30) {
            self.line.sim.run_until(at * 1000).unwrap();
            if at > 0 && restart > 0 && at <= 7200 && at % (restart * 60) == 0 {
                self = self.reopen();
            }
            let n = self.disk.read().unwrap().model.task(PRESS).unwrap().spent();
            if at % GAP == 0 && n < policy.ordinary() {
                let cold = n == 0;
                let offer = self
                    .disk
                    .update(Cut::None, |s| s.reserve(START + at, cold, GAP))
                    .unwrap()
                    .unwrap();
                let raw = make_offer(&offer, &self.path, cold);
                assert!(self.line.send(false, &raw).is_empty());
            }
            if at == SEARCH {
                self.disk
                    .update(Cut::None, |s| s.model.tick(PRESS, Some(START + at)))
                    .unwrap();
            }
            if at == until || (at > 0 && at % 60 == 0) {
                self.check(at, policy.ordinary().min(1 + (at / GAP) as usize));
            }
        }
        self
    }

    fn restore(mut self, at: u64, prompt: bool) -> bool {
        self.line
            .sim
            .link_both(self.line.left, self.line.right, LinkCfg::perfect());
        let pinned = SigningKey::from_bytes(&SITE_SEED).verifying_key();
        let before = self.line.sim.stats(self.line.left).tx_packets;
        let contact = Contact {
            site: east(),
            serial: 1,
        };
        let offer = if prompt {
            self.disk
                .update(Cut::None, |s| on_contact(s, START + at, &contact))
                .unwrap()
        } else {
            None
        };
        if let Some(offer) = &offer {
            let received = self.line.send(false, &make_offer(offer, &self.path, false));
            let reply = deposit(
                &self.stations.depot(),
                &received[0],
                START + at + 30,
                Cut::None,
            )
            .unwrap()
            .unwrap();
            let delivered = self.line.send(true, &reply);
            let status = self
                .disk
                .update(Cut::None, |s| {
                    s.observe(&delivered[0], &pinned, START + at + 60)
                })
                .unwrap();
            assert!(matches!(
                status,
                Some(Ok(Assessment(Decision::Satisfied, _)))
            ));
        }
        // A second observation of the same path arrives after the wait.
        self = self.reopen();
        if prompt {
            self.line.sim.run_until((at + GAP) * 1000).unwrap();
            assert!(
                self.disk
                    .update(Cut::None, |s| on_contact(s, START + at + GAP, &contact))
                    .unwrap()
                    .is_none()
            );
        }
        self.line.sim.run_until((at + 3600) * 1000).unwrap();
        let success = offer.is_some();
        assert_eq!(
            self.line.sim.stats(self.line.left).tx_packets - before,
            u64::from(success)
        );
        let state = self.disk.read().unwrap();
        assert_eq!(state.model.task(PRESS).unwrap().original(), TEXT);
        assert_eq!(state.answers.len(), usize::from(success));
        let view = state.model.view(PRESS, &east(), Some(START + at + 3600));
        if success {
            assert!(matches!(view, Some(View::Protected(_))));
        } else {
            assert_eq!(view, Some(View::Held));
        }
        drop(self.disk);
        fs::rename(
            self.stations.0.join("sender"),
            self.stations.0.join("offline"),
        )
        .unwrap();
        let depot = self.stations.depot();
        let count = Store::<Depot>::open(&depot)
            .unwrap()
            .read()
            .unwrap()
            .count();
        assert_eq!(count, usize::from(success));
        if success {
            let reader = self.stations.0.join("reader");
            visit(&depot, &reader, &pinned);
            assert_eq!(
                Store::<Reader>::open(&reader)
                    .unwrap()
                    .read()
                    .unwrap()
                    .history()["7-1"],
                TEXT
            );
        }
        success
    }
}

#[test]
fn three_hours_with_the_radio_and_sender_directory() {
    for seed in FIRST..FIRST + 4 {
        for policy in POLICIES {
            for restart in [0, 1, 5, 15, 45] {
                let run = Outage::new(seed, "outage").isolate(policy, restart, 10800);
                run.reopen().check(10800, policy.ordinary());
            }
        }
    }
}

#[test]
fn clean_return_is_not_itself_a_route_observation() {
    for seed in FIRST..FIRST + 4 {
        for policy in POLICIES {
            for at in [900, 2700] {
                for reboot in [false, true] {
                    for prompt in [false, true] {
                        let mut run = Outage::new(seed, "return").isolate(policy, 0, at);
                        if reboot {
                            run = run.reopen();
                        }
                        let eligible = prompt && at < SEARCH && policy != Policy::All;
                        assert_eq!(run.restore(at, prompt), eligible);
                    }
                }
            }
        }
    }
}

#[test]
fn uncertain_contact_spend_is_not_another_opportunity() {
    let mut run = Outage::new(FIRST, "uncertain").isolate(Policy::Cold, 0, 900);
    let mut contact = Contact {
        site: east(),
        serial: 7,
    };
    contact.site.generation += 1;
    assert!(
        run.disk
            .update(Cut::None, |s| on_contact(s, START + 900, &contact))
            .unwrap()
            .is_none()
    );
    contact.site = east();
    assert!(
        run.disk
            .update(Cut::AfterCommit, |s| on_contact(s, START + 900, &contact))
            .is_err()
    );
    run = run.reopen();
    for id in [7, 6] {
        contact.serial = id;
        assert!(
            run.disk
                .update(Cut::None, |s| on_contact(s, START + 1000, &contact))
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        run.disk.read().unwrap().model.task(PRESS).unwrap().spent(),
        2
    );
    assert_eq!(run.line.sim.stats(run.line.left).tx_packets, 1);
}

#[path = "returns/contact.rs"]
pub(super) mod contact;

//! Model both companion clients around a real journal and two repeaters.
//! No channel slot or offline raw-log queue is assumed.
use super::*;
use meshkeep_companion::{Companion, Event};
use meshkeep_sim::SimCompanion;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    Healthy,
    BeforeOffer,
    SiteAway,
    SiteUnread,
    BeforeAnswer,
    AuthorAway,
    AuthorUnread,
    AuthorPowerLost,
}

struct Station {
    radio: SimCompanion,
    client: Companion<SimCompanion>,
}

impl Station {
    fn new(id: u8) -> Self {
        let radio = SimCompanion::new([id; 32], "test", 1, START as u32);
        Self {
            client: Companion::new(radio.clone()),
            radio,
        }
    }

    async fn reconnect(&mut self) {
        assert_eq!(self.radio.pending(), 0);
        self.radio.set_powered(true);
        self.radio.set_connected(true);
        self.client = Companion::new(self.radio.clone());
        // Reading SYNC_NEXT_MESSAGE would remove someone else's message.
        assert_eq!(
            self.radio
                .commands(meshkeep_companion::codes::cmd::SYNC_NEXT_MESSAGE),
            0
        );
        assert_eq!(self.radio.pending(), 0);
        assert!(self.radio.take_sent().is_empty());
    }

    async fn transmit(&mut self, bytes: &[u8], disconnected: bool) -> Option<Vec<u8>> {
        if disconnected {
            self.radio.set_connected(false);
            assert!(self.client.send_raw(bytes).await.is_err());
            assert!(self.radio.take_sent().is_empty());
            return None;
        }
        self.client.send_raw(bytes).await.unwrap();
        let mut packets = self.radio.take_sent();
        assert_eq!(packets.len(), 1);
        let accepted = packets.pop().unwrap();
        assert_eq!(accepted.raw, bytes);
        Some(accepted.raw)
    }

    async fn receive(
        &mut self,
        bytes: &[u8],
        away: bool,
        unread: bool,
        accepts: impl Fn(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        if away {
            self.radio.set_connected(false);
            assert!(!self.radio.push_rx(0, 0, bytes));
            return None;
        }
        assert!(self.radio.push_rx(0, 0, bytes));
        assert!(self.radio.pending() >= 1);
        if unread {
            self.radio.set_connected(false);
            assert_eq!(self.radio.pending(), 0);
            return None;
        }
        // The configured channel may also generate a waiting notification.
        // Use the raw log only, leaving the channel queue to its owner.
        while self.radio.pending() > 0 {
            match self.client.next_event().await.unwrap() {
                Event::MessagesWaiting => continue,
                Event::RxLog { raw, .. } if accepts(&raw) => return Some(raw),
                Event::RxLog { .. } => continue,
                other => panic!("unexpected event {other:?}"),
            }
        }
        panic!("missing raw log")
    }
}

struct Visit {
    stores: Stations,
    author: Station,
    site: Station,
    line: Line,
    path: Path,
}

impl Visit {
    fn new(label: &str) -> Self {
        let path = path(3, 2);
        Self {
            stores: Stations::new(label, 1),
            author: Station::new(31),
            site: Station::new(32),
            line: Line::new(&path, true),
            path,
        }
    }

    fn reserve(&self, at: u64, cold: bool) -> Option<Offer> {
        self.stores
            .sender()
            .update(Cut::None, |s| s.reserve(at, cold, 60))
            .unwrap()
    }

    async fn exchange(&mut self, at: u64, cold: bool, fault: Fault) -> Option<Assessment> {
        use Fault::*;
        // Exercise the real client command path. The value is never used
        // to restore time, authorise a send or infer reachability of East.
        self.author.client.get_time().await.ok()?;
        let offer = self.reserve(at, cold)?;
        let submission = make_offer(&offer, &self.path, cold);
        let raw = self
            .author
            .transmit(&submission, fault == BeforeOffer)
            .await?;
        let arrival = self.line.send(false, &raw);
        assert_eq!(arrival.len(), 1);
        let log = self
            .site
            .receive(&arrival[0], fault == SiteAway, fault == SiteUnread, |raw| {
                parse_offer(raw).is_some()
            })
            .await?;
        let reply = deposit(&self.stores.depot(), &log, at + 30, Cut::None)
            .unwrap()
            .unwrap();
        let raw = self.site.transmit(&reply, fault == BeforeAnswer).await?;
        let arrival = self.line.send(true, &raw);
        assert_eq!(arrival.len(), 1);
        if fault == AuthorPowerLost {
            self.author.radio.set_powered(false);
            assert!(!self.author.radio.push_rx(0, 0, &arrival[0]));
            return None;
        }
        let pin = SigningKey::from_bytes(&SITE_SEED).verifying_key();
        let journal = self.stores.sender().read().unwrap();
        let log = self
            .author
            .receive(
                &arrival[0],
                fault == AuthorAway,
                fault == AuthorUnread,
                |raw| {
                    journal
                        .offers
                        .iter()
                        .any(|sent| verify_answer(raw, sent, &pin).is_some())
                },
            )
            .await?;
        let answer = self
            .stores
            .sender()
            .update(Cut::None, |s| s.observe(&log, &pin, at + 60))
            .unwrap()
            .unwrap()
            .unwrap();
        Some(answer)
    }

    fn reservations(&self) -> usize {
        Store::<Depot>::open(&self.stores.depot())
            .unwrap()
            .read()
            .unwrap()
            .count()
    }
}

#[tokio::test]
async fn reconnect_cannot_recover_an_unread_raw_log_or_refund_a_spend() {
    use Fault::*;
    let mut first_journal = None;
    for (fault, admitted) in [
        (BeforeOffer, false),
        (SiteAway, false),
        (SiteUnread, false),
        (BeforeAnswer, true),
        (AuthorAway, true),
        (AuthorUnread, true),
        (AuthorPowerLost, true),
        (Fault::Healthy, true),
    ] {
        let mut run = Visit::new(&format!("reconnect-{fault:?}"));
        let answer = run.exchange(START, true, fault).await;
        assert_eq!(run.reservations(), usize::from(admitted));
        let clean = fault == Fault::Healthy;
        assert_eq!(answer.is_some(), clean);
        run.author.reconnect().await;
        run.site.reconnect().await;
        let state = run.stores.sender().read().unwrap();
        assert_eq!(state.model.task(PRESS).unwrap().spent(), 1);
        assert_eq!(state.answers.len(), usize::from(clean));
        assert_eq!(state.model.task(PRESS).unwrap().original(), TEXT);
        if clean {
            assert_eq!(answer.unwrap().0, Decision::Satisfied);
            assert!(run.reserve(START + 60, false).is_none());
            continue;
        }
        let journal = fs::read(run.stores.0.join("sender/committed")).unwrap();
        assert_eq!(
            first_journal.get_or_insert_with(|| journal.clone()),
            &journal
        );
        assert_eq!(
            state.model.view(PRESS, &east(), Some(START + 60)),
            Some(View::Unconfirmed)
        );
        // Only the scheduled retry with a supplied route can spend again.
        assert!(run.reserve(START + 59, false).is_none());
        let answer = run
            .exchange(START + 60, false, Fault::Healthy)
            .await
            .unwrap();
        let expected = START + TERM - 120 + if admitted { 0 } else { 60 };
        assert_eq!(answer, Assessment(Decision::Satisfied, Some(expected)));
        assert_eq!(run.reservations(), 1);
        let state = run.stores.sender().read().unwrap();
        assert_eq!(state.model.task(PRESS).unwrap().spent(), 2);
        assert_ne!(request(&state.offers[0]), request(&state.offers[1]));
        assert_eq!(state.answers.len(), 1);
        assert!(run.reserve(START + 120, false).is_none());
    }
}

#[tokio::test]
async fn repeated_cable_loss_stops_after_seven_committed_reservations() {
    let mut run = Visit::new("reconnect-exhaust");
    for i in 0..meshkeep_handover::ATTEMPTS {
        let at = START + i as u64 * 60;
        assert!(run.exchange(at, i == 0, Fault::BeforeOffer).await.is_none());
        run.author.reconnect().await;
        let state = run.stores.sender().read().unwrap();
        assert_eq!(state.model.task(PRESS).unwrap().spent(), i + 1);
    }
    assert!(run.reserve(START + 600, false).is_none());
    let state = run.stores.sender().read().unwrap();
    assert_eq!(
        state.model.view(PRESS, &east(), Some(START + 600)),
        Some(View::Held)
    );
    assert_eq!(state.model.task(PRESS).unwrap().original(), TEXT);
    assert_eq!(run.reservations(), 0);
}

#[tokio::test]
async fn a_known_outage_does_not_spend_or_restart_the_search_window() {
    let mut run = Visit::new("reconnect-known");
    let before = fs::read(run.stores.0.join("sender/committed")).unwrap();
    run.author.radio.set_connected(false);
    for i in 0..meshkeep_handover::ATTEMPTS {
        run.author.client = Companion::new(run.author.radio.clone());
        assert!(
            run.exchange(START + i as u64 * 60, true, Fault::Healthy)
                .await
                .is_none()
        );
    }
    assert_eq!(
        fs::read(run.stores.0.join("sender/committed")).unwrap(),
        before
    );
    run.author.reconnect().await;
    let answer = run
        .exchange(START + 600, true, Fault::Healthy)
        .await
        .unwrap();
    assert_eq!(answer.0, Decision::Satisfied);
    let state = run.stores.sender().read().unwrap();
    assert_eq!(state.model.task(PRESS).unwrap().spent(), 1);
    assert_eq!(state.offers[0].deadline, START + WINDOW);

    let mut late = Visit::new("reconnect-late");
    late.author.radio.set_connected(false);
    assert!(late.exchange(START, true, Fault::Healthy).await.is_none());
    late.author.reconnect().await;
    let end = START + meshkeep_handover::sender::SEARCH;
    assert!(late.exchange(end, true, Fault::Healthy).await.is_none());
    let state = late.stores.sender().read().unwrap();
    assert_eq!(state.model.task(PRESS).unwrap().spent(), 0);
    assert_eq!(
        state.model.view(PRESS, &east(), Some(end)),
        Some(View::Held)
    );
    assert_eq!(late.reservations(), 0);
}

#[path = "reconnect/queue.rs"]
mod queue;

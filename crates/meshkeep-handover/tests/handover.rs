//! Real file reopens, simulated time, pre-authorised identities. Each station
//! only sees the messages delivered to it. Assertions may inspect all stores.
use meshkeep_handover::{
    ATTEMPTS, Offer, Refusal, Site, TERM, WINDOW,
    depot::{Depot, Snapshot},
    membership::{Membership, Period},
    reader::Reader,
    receipt::{Assessment, Decision, Receipt},
    sender::{SEARCH, Sender, Stop, Via, View},
    store::{Cut, Store},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

const TEXT: &str = "South gate locked";
const KEY: &str = "press-1";

// Synthetic sealed bytes deliberately carry no plaintext. The depot does
// not have this fixture. Real sealing and opening need independent tests.
fn open(bytes: &[u8]) -> Option<(String, String)> {
    match bytes {
        [101] => Some(("7-1".into(), TEXT.into())),
        [102] => Some(("7-2".into(), TEXT.into())),
        [103] => Some(("7-1".into(), "Conflict".into())),
        _ => None,
    }
}

fn members() -> Membership {
    Membership::new(Period {
        version: 8,
        admin: "Alice".into(),
        successor: "Bob".into(),
        members: ["Alice".into(), "Bob".into()].into(),
    })
}

fn east() -> Site {
    Site {
        name: "East".into(),
        generation: 4,
    }
}

struct Run {
    root: PathBuf,
    trace: Vec<Value>,
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Run {
    fn new(slots: usize) -> Self {
        static ID: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "meshkeep-handover-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let run = Self {
            root,
            trace: Vec::new(),
        };
        run.provision("sender", Sender::new("Alice".into(), 7, members()));
        run.provision("depot", Depot::new(east(), members(), slots));
        run.provision("reader", Reader::default());
        run
    }
    fn provision<T: Serialize + DeserializeOwned>(&self, path: &str, initial: T) {
        let dir = self.root.join(path);
        fs::create_dir(&dir).unwrap();
        Store::create(&dir, initial).unwrap();
    }
    fn sender(&self) -> Store<Sender> {
        Store::open(&self.root.join("sender")).unwrap()
    }
    fn depot(&self) -> Store<Depot> {
        Store::open(&self.root.join("depot")).unwrap()
    }
    fn reader(&self) -> Store<Reader> {
        Store::open(&self.root.join("reader")).unwrap()
    }

    fn save(&self, key: &str, bytes: &[u8], cut: Cut) -> io::Result<Result<String, Refusal>> {
        self.sender()
            .update(cut, |s| s.submit(key, TEXT, bytes, east(), 0))
    }

    fn start(&self) {
        assert_eq!(self.save(KEY, &[101], Cut::None).unwrap().unwrap(), "7-1");
    }

    // The model transport is literal compact JSON. Record the bytes actually
    // delivered to it, even if the link subsequently drops the frame.
    fn send<T: Serialize + DeserializeOwned>(&mut self, authority: &str, message: &T) -> T {
        let bytes = serde_json::to_string(message).unwrap();
        self.trace
            .push(json!({"authority":authority,"bytes":bytes,"carrier_id":self.trace.len()+1}));
        serde_json::from_str(&bytes).unwrap()
    }

    fn dispatch(&mut self, key: &str, at: u64) -> Offer {
        let offer = self
            .sender()
            .update(Cut::None, |s| s.reserve(key, &east(), Some(at)))
            .unwrap()
            .unwrap();
        assert!(!serde_json::to_string(&offer).unwrap().contains(TEXT));
        self.send("Alice: committed attempt", &offer)
    }

    fn receive(
        &mut self,
        offer: &Offer,
        at: u64,
        cut: Cut,
    ) -> io::Result<Result<Receipt, Refusal>> {
        let result = self
            .depot()
            .update(cut, |d| d.admit("Alice", offer, Some(at)))?;
        Ok(match result {
            Ok(r) => Ok(self.send("East: committed reservation", &r)),
            Err(e) => {
                let (_, reason) = self.send("East: refusal", &(offer.binding.clone(), e));
                Err(reason)
            }
        })
    }

    fn observe(&self, key: &str, reply: Receipt, now: u64, cut: Cut) -> io::Result<Assessment> {
        self.sender()
            .update(cut, |s| s.observe(key, &east(), Some(now), true, reply))
    }

    fn fetch(&mut self, member: &str, period: u64) -> Snapshot {
        let inventory = self
            .depot()
            .read()
            .unwrap()
            .snapshot(member, period)
            .unwrap();
        self.send("East: authorised history", &inventory)
    }

    fn check(
        &mut self,
        label: &str,
        key: &str,
        at: u64,
        expected: View,
        count: usize,
        readable: usize,
    ) {
        let sender = self.sender().read().unwrap();
        let task = sender.task(key).unwrap();
        let view = sender.view(key, &east(), Some(at)).unwrap();
        assert_eq!(view, expected);
        assert_eq!(task.original(), TEXT);
        assert_eq!(self.depot().read().unwrap().count(), count);
        let snapshot = self.fetch("Bob", 8);
        let mut fresh = Reader::default();
        assert!(fresh.read(&east(), 8, &snapshot, open));
        assert_eq!(fresh.history().len(), readable);
        self.trace.push(
            json!({"check":label,"at":at,"view":view,"reservations":count,
            "spent":task.spent(),"receipts":task.evidence_count(),"original":task.original(),
            "fresh":fresh.history(),"cursor":fresh.cursor()}),
        );
    }

    fn golden(self, name: &str) {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/traces")
            .join(format!("{name}.jsonl"));
        let mut lines = String::new();
        for row in &self.trace {
            lines.push_str(&row.to_string());
            lines.push('\n');
        }
        if std::env::var_os("WRITE_HANDOVER_TRACES").is_some() {
            fs::write(&path, &lines).unwrap();
        }
        assert_eq!(fs::read_to_string(path).unwrap(), lines, "{name}");
    }
}

#[test]
fn s01_repeat_local_command_on_either_side_of_commit() {
    let mut r = Run::new(1);
    for cut in [Cut::PartialWrite, Cut::BeforeRename] {
        assert!(r.save(KEY, &[101], cut).is_err());
        assert!(r.sender().read().unwrap().task(KEY).is_none());
        r.trace
            .push(json!({"saved":false,"original_at_caller":TEXT}));
    }
    assert!(r.save(KEY, &[101], Cut::AfterCommit).is_err());
    r.start();
    assert_eq!(
        r.save(KEY, &[102], Cut::None).unwrap(),
        Err(Refusal::Conflict)
    );
    r.check("command recovered", KEY, 0, View::Saved, 0, 0);
    r.golden("S01");
}

#[test]
fn s02_same_sender_different_store() {
    let mut states = vec![];
    for lost_reply in [false, true] {
        let mut r = Run::new(1);
        r.start();
        let first = r.dispatch(KEY, 1);
        if lost_reply {
            r.receive(&first, 2, Cut::None).unwrap().unwrap();
        }
        let held = usize::from(lost_reply);
        r.check("silence", KEY, 10, View::Unconfirmed, held, held);
        states.push(fs::read(r.root.join("sender/committed")).unwrap());
        let retry = r.dispatch(KEY, 11);
        assert_eq!(retry.bytes, first.bytes);
        assert_ne!(retry.binding.request, first.binding.request);
        let reply = r.receive(&retry, 12, Cut::None).unwrap().unwrap();
        let until = if lost_reply {
            TERM + 1 - 120
        } else {
            TERM + 11 - 120
        };
        assert_eq!(
            r.observe(KEY, reply, 13, Cut::None).unwrap(),
            Assessment(Decision::Satisfied, Some(until))
        );
        r.check(
            "author off, evening read",
            KEY,
            36000,
            View::Protected(until),
            1,
            1,
        );
        r.golden(if lost_reply { "S02-reply" } else { "S02-offer" });
    }
    assert_eq!(states[0], states[1]);
}

#[test]
fn s03_fail_closed_under_pressure() {
    let mut r = Run::new(1);
    r.start();
    let first = r.dispatch(KEY, 1);
    for cut in [Cut::PartialWrite, Cut::BeforeRename] {
        assert!(r.receive(&first, 2, cut).is_err());
        r.check("failed write", KEY, 3, View::Unconfirmed, 0, 0);
    }
    let retry = r.dispatch(KEY, 4);
    let reply = r.receive(&retry, 5, Cut::None).unwrap().unwrap();
    r.observe(KEY, reply, 6, Cut::None).unwrap();
    let next = "press-2";
    r.save(next, &[102], Cut::None).unwrap().unwrap();
    let second = r.dispatch(next, 7);
    assert!(r.receive(&second, 8, Cut::PartialWrite).is_err());
    let reason = r.receive(&second, 9, Cut::None).unwrap().unwrap_err();
    assert_eq!(reason, Refusal::Full);
    r.sender()
        .update(Cut::None, |s| s.refuse(next, &second.binding, reason))
        .unwrap();
    r.check("full", next, 10, View::Refused(Refusal::Full), 1, 1);
    r.check(
        "older commitment",
        KEY,
        11,
        View::Protected(TERM + 4 - 120),
        1,
        1,
    );
    r.golden("S03");
}

#[test]
fn s04_ambiguous_commit_replay_and_lost_sender_write() {
    let mut r = Run::new(1);
    r.start();
    assert!(
        r.sender()
            .update(Cut::AfterCommit, |s| s.reserve(KEY, &east(), Some(0)))
            .is_err()
    );
    assert_eq!(r.sender().read().unwrap().task(KEY).unwrap().spent(), 1);
    let offer = r.dispatch(KEY, 1);
    assert!(r.receive(&offer, 2, Cut::AfterCommit).is_err());
    r.check("depot committed", KEY, 3, View::Unconfirmed, 1, 1);
    let first = r.receive(&offer, 4, Cut::None).unwrap().unwrap();
    assert!(r.observe(KEY, first.clone(), 5, Cut::BeforeRename).is_err());
    r.check("receipt not saved", KEY, 6, View::Unconfirmed, 1, 1);
    assert!(r.receive(&offer, 7, Cut::PartialWrite).is_err());
    let duplicate = r.receive(&offer, 8, Cut::None).unwrap().unwrap();
    assert_eq!(first, duplicate);
    assert!(r.observe(KEY, duplicate, 9, Cut::AfterCommit).is_err());
    r.check(
        "receipt recovered",
        KEY,
        10,
        View::Protected(TERM + 1 - 120),
        1,
        1,
    );
    assert!(
        r.sender()
            .update(Cut::None, |s| s.reserve(KEY, &east(), Some(11)))
            .unwrap()
            .is_none()
    );
    r.golden("S04");
}

#[test]
fn s05_identity_is_independent_of_text_and_carrier() {
    let mut r = Run::new(2);
    r.start();
    let first = r.dispatch(KEY, 1);
    let reply = r.receive(&first, 2, Cut::None).unwrap().unwrap();
    r.observe(KEY, reply.clone(), 3, Cut::None).unwrap();
    let copy = r.send("carrier redelivery", &first);
    assert_eq!(r.receive(&copy, 4, Cut::None).unwrap().unwrap(), reply);
    let second = "press-2";
    assert_eq!(r.save(second, &[102], Cut::None).unwrap().unwrap(), "7-2");
    let next = r.dispatch(second, 5);
    let ack = r.receive(&next, 6, Cut::None).unwrap().unwrap();
    r.observe(second, ack, 7, Cut::None).unwrap();
    let snapshot = r.fetch("Bob", 8);
    let mut reader = Reader::default();
    for _ in 0..2 {
        assert!(reader.read(&east(), 8, &snapshot, open));
    }
    assert_eq!(reader.history().len(), 2);
    let mut changed = first.clone();
    changed.bytes = vec![103];
    changed.binding.object = meshkeep_handover::reference(&changed.bytes);
    let conflict = r.send("injected conflicting report", &changed);
    assert_eq!(
        r.receive(&conflict, 8, Cut::None).unwrap(),
        Err(Refusal::Conflict)
    );
    let mut disagreement = snapshot;
    disagreement.records[0].bytes = conflict.bytes;
    assert!(!reader.read(&east(), 8, &disagreement, open));
    assert!(reader.conflict);
    assert_eq!(reader.history()["7-1"], TEXT);
    r.trace
        .push(json!({"reader_conflict":reader.conflict,"history":reader.history()}));
    r.check(
        "two presses",
        second,
        9,
        View::Protected(TERM + 5 - 120),
        2,
        2,
    );
    r.golden("S05");
}

#[test]
fn s06_keep_history_without_granting_more_time() {
    let mut r = Run::new(1);
    r.start();
    let offer = r.dispatch(KEY, 1);
    let original = r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    let mut stale = original.clone();
    stale.binding.generation -= 1;
    assert_eq!(
        r.observe(KEY, stale, 10, Cut::None).unwrap().0,
        Decision::Unmatched
    );
    r.check("stale generation", KEY, 10, View::Unconfirmed, 1, 1);
    let end = TERM + 1 - 120;
    for (at, decision) in [(WINDOW, Decision::Late), (end, Decision::Expired)] {
        let result = r.observe(KEY, original.clone(), at, Cut::None).unwrap();
        assert_eq!(result, Assessment(decision, Some(end)));
        r.trace.push(json!({"observed_at":at,"assessment":result}));
        r.check("late response", KEY, at, View::Held, 1, 1);
    }
    let saved = r.sender().read().unwrap();
    assert_eq!(saved.task(KEY).unwrap().evidence_count(), 1);
    r.golden("S06");
}

#[test]
fn s07_empty_replacement_has_a_different_cursor() {
    let mut r = Run::new(1);
    r.start();
    let offer = r.dispatch(KEY, 1);
    let receipt = r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    r.observe(KEY, receipt.clone(), 3, Cut::None).unwrap();
    let initial = r.fetch("Bob", 8);
    assert!(
        r.reader()
            .update(Cut::None, |b| b.read(&east(), 8, &initial, open))
            .unwrap()
    );
    assert_eq!(r.reader().read().unwrap().cursor(), 1);
    let new = Site {
        name: "East".into(),
        generation: 5,
    };
    r.provision("replacement", Depot::new(new.clone(), members(), 1));
    let empty = Store::<Depot>::open(&r.root.join("replacement"))
        .unwrap()
        .read()
        .unwrap()
        .snapshot("Bob", 8)
        .unwrap();
    let inventory = r.send("replacement: authorised history", &empty);
    let mut fresh = Reader::default();
    assert!(fresh.read(&new, 8, &inventory, open));
    assert!(fresh.history().is_empty());
    assert!(
        r.reader()
            .update(Cut::None, |b| b.read(&new, 8, &inventory, open))
            .unwrap()
    );
    let mut returning = r.reader().read().unwrap();
    assert!(returning.replacement);
    assert_eq!(returning.cursor(), 0);
    assert_eq!(returning.history()["7-1"], TEXT);
    assert!(!returning.read(&new, 8, &initial, open));
    let decision = r
        .sender()
        .update(Cut::None, |s| s.observe(KEY, &new, Some(4), true, receipt))
        .unwrap();
    assert_eq!(decision.0, Decision::Unmatched);
    let sender = r.sender().read().unwrap();
    assert_eq!(sender.view(KEY, &new, Some(5)), Some(View::Review));
    assert_eq!(sender.task(KEY).unwrap().original(), TEXT);
    r.trace.push(json!({"incident":returning.replacement,"cursor":returning.cursor(),"previous":returning.history(),
        "fresh":fresh.history(),"sender":sender.view(KEY,&new,Some(5)),"assessment":decision}));
    r.golden("S07");
}

#[test]
fn s08_new_invite_does_not_release_old_work() {
    let mut r = Run::new(2);
    r.start();
    let first = r.dispatch(KEY, 1);
    r.receive(&first, 2, Cut::None).unwrap().unwrap();
    let next = Period {
        version: 9,
        admin: "Bob".into(),
        successor: "Carol".into(),
        members: ["Bob".into(), "Carol".into()].into(),
    };
    assert!(
        r.depot()
            .update(Cut::None, |d| d.membership_mut().apply("Bob", next.clone()))
            .unwrap()
    );
    assert!(
        r.sender()
            .update(Cut::None, |s| s.membership.apply("Bob", next.clone()))
            .unwrap()
    );
    let d = r.depot().read().unwrap();
    assert_eq!(d.count(), 1);
    assert!(d.snapshot("Carol", 8).is_err());
    assert!(d.snapshot("Alice", 9).is_err());
    assert!(r.fetch("Carol", 9).records.is_empty());
    assert_eq!(
        r.receive(&first, 3, Cut::None).unwrap(),
        Err(Refusal::Invalid)
    );
    let renewal = Period {
        version: 10,
        members: ["Alice".into(), "Carol".into()].into(),
        ..next.clone()
    };
    assert!(
        r.sender()
            .update(Cut::None, |s| s.membership.apply("Bob", renewal))
            .unwrap()
    );
    assert!(
        r.sender()
            .update(Cut::None, |s| s.reserve(KEY, &east(), Some(5)))
            .unwrap()
            .is_none()
    );
    let fork = Period {
        admin: "Alice".into(),
        ..next
    };
    assert!(
        !r.sender()
            .update(Cut::None, |s| s.membership.apply("Alice", fork))
            .unwrap()
    );
    let s = r.sender().read().unwrap();
    assert!(s.membership.frozen());
    assert_eq!(s.view(KEY, &east(), Some(6)), Some(View::Review));
    assert_eq!(s.task(KEY).unwrap().spent(), 1);
    assert_eq!(s.task(KEY).unwrap().original(), TEXT);
    r.trace.push(
        json!({"frozen":s.membership.frozen(),"reservations":d.count(),
        "original":s.task(KEY).unwrap().original(),"spent":s.task(KEY).unwrap().spent(),
        "view":s.view(KEY,&east(),Some(6))}),
    );
    r.golden("S08");
}

#[test]
fn s09_cache_pressure_and_uncertain_expiry() {
    let mut r = Run::new(2);
    r.start();
    let offer = r.dispatch(KEY, 1);
    let reply = r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    r.observe(KEY, reply, 3, Cut::None).unwrap();
    r.depot()
        .update(Cut::None, |d| {
            for i in 0..32 {
                d.cache(vec![i])
            }
        })
        .unwrap();
    assert_eq!(r.depot().read().unwrap().cache_count(), 1);
    assert!(
        r.depot()
            .update(Cut::BeforeRename, |d| d.compact(Some(TERM + 2)))
            .is_err()
    );
    for bad in [None, Some(1)] {
        assert_eq!(
            r.depot().update(Cut::None, |d| d.compact(bad)).unwrap(),
            Err(Refusal::Unavailable)
        );
        assert_eq!(
            r.depot()
                .update(Cut::None, |d| d.admit("Alice", &offer, bad))
                .unwrap(),
            Err(Refusal::Unavailable)
        );
    }
    assert_eq!(
        r.sender().read().unwrap().view(KEY, &east(), None),
        Some(View::Review)
    );
    r.check(
        "reopened before reclaim",
        KEY,
        TERM + 1,
        View::Historical,
        1,
        1,
    );
    r.depot()
        .update(Cut::None, |d| d.compact(Some(TERM + 2)))
        .unwrap()
        .unwrap();
    assert_eq!(
        r.receive(&offer, TERM + 3, Cut::None).unwrap(),
        Err(Refusal::Expired)
    );
    r.check("expired", KEY, TERM + 3, View::Historical, 0, 0);
    r.golden("S09");
}

#[test]
fn s10_reject_oversize_and_partial_reports() {
    let mut r = Run::new(1);
    let exact = "é".repeat(16);
    let rejected = r
        .sender()
        .update(Cut::None, |s| {
            s.submit("large", &format!("{exact}x"), &[200], east(), 0)
        })
        .unwrap();
    assert_eq!(rejected, Err(Refusal::Invalid));
    assert!(r.sender().read().unwrap().task("large").is_none());
    r.start();
    let offer = r.dispatch(KEY, 1);
    for (site, fragment) in [
        (east(), 11),
        (
            Site {
                name: "West".into(),
                generation: 1,
            },
            12,
        ),
    ] {
        let mut part = offer.clone();
        part.binding.site = site.name.clone();
        part.binding.generation = site.generation;
        part.bytes = vec![fragment];
        let mut isolated = Depot::new(site, members(), 1);
        let received = r.send("injected incomplete copy", &part);
        assert_eq!(
            isolated.admit("Alice", &received, Some(2)),
            Err(Refusal::Invalid)
        );
        assert_eq!(isolated.count(), 0);
    }
    r.check("no whole object", KEY, 3, View::Unconfirmed, 0, 0);
    assert!(
        r.sender()
            .update(Cut::None, |s| s.submit("exact", &exact, &[200], east(), 4))
            .unwrap()
            .is_ok()
    );
    r.golden("S10");
}

#[test]
fn unreachable_does_not_regain_attempts_on_reopen() {
    let mut r = Run::new(1);
    r.start();
    for i in 0..ATTEMPTS {
        r.dispatch(KEY, i as u64);
    }
    for now in [20, 3600, WINDOW, TERM, 30 * TERM] {
        assert!(
            r.sender()
                .update(Cut::None, |s| s.reserve(KEY, &east(), Some(now)))
                .unwrap()
                .is_none()
        );
        r.check("unreachable", KEY, now, View::Held, 0, 0);
    }
    assert_eq!(
        r.sender().read().unwrap().task(KEY).unwrap().spent(),
        ATTEMPTS
    );
    r.golden("unreachable");
}

#[test]
fn corrupt_or_missing_state_never_bootstraps_a_new_sender() {
    let r = Run::new(1);
    r.start();
    let path = r.root.join("sender");
    let lock = r.sender();
    assert!(Store::<Sender>::open(&path).is_err());
    drop(lock);
    let file = path.join("committed");
    let mut bytes = fs::read(&file).unwrap();
    let idx = bytes.len() - 2;
    bytes[idx] ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(Store::<Sender>::open(&path).is_err());
    fs::remove_file(file).unwrap();
    assert!(Store::<Sender>::open(&path).is_err());
}

#[test]
fn replacement_author_cannot_be_satisfied_by_prior_stream() {
    let mut r = Run::new(1);
    r.start();
    let offer = r.dispatch(KEY, 1);
    let old = r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    let mut replacement = Sender::new("Alice".into(), 8, members());
    replacement.submit(KEY, TEXT, &[101], east(), 0).unwrap();
    let new = replacement.reserve(KEY, &east(), Some(1)).unwrap();
    assert_ne!(old.binding.report, new.binding.report);
    assert_eq!(
        replacement.observe(KEY, &east(), Some(3), true, old).0,
        Decision::Unmatched
    );
    assert_eq!(
        replacement.view(KEY, &east(), Some(4)),
        Some(View::Unconfirmed)
    );
}

#[test]
fn stale_or_changed_responses_cannot_destroy_prior_evidence() {
    let mut r = Run::new(1);
    r.start();
    let first = r.dispatch(KEY, 1);
    let mut reply = r.receive(&first, 2, Cut::None).unwrap().unwrap();
    let saved = r.observe(KEY, reply.clone(), 3, Cut::None).unwrap();
    assert_eq!(saved, Assessment(Decision::Satisfied, Some(TERM - 119)));
    reply.remaining -= 3600;
    assert_eq!(
        r.observe(KEY, reply, 4, Cut::None).unwrap().0,
        Decision::Unmatched
    );
    let s = r.sender().read().unwrap();
    assert_eq!(
        s.view(KEY, &east(), Some(5)),
        Some(View::Protected(TERM - 119))
    );
    assert_eq!(s.view(KEY, &east(), Some(1)), Some(View::Review));
}

#[test]
fn cancel_with_response_in_flight() {
    let mut r = Run::new(1);
    r.start();
    let offer = r.dispatch(KEY, 1);
    r.sender().update(Cut::None, |s| s.cancel(KEY)).unwrap();
    let receipt = r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    assert_eq!(
        r.observe(KEY, receipt, 3, Cut::None).unwrap().0,
        Decision::Cancelled
    );
    assert!(
        r.sender()
            .update(Cut::None, |s| s.reserve(KEY, &east(), Some(4)))
            .unwrap()
            .is_none()
    );
    let sender = r.sender().read().unwrap();
    assert_eq!(sender.view(KEY, &east(), Some(5)), Some(View::Cancelled));
    assert_eq!(sender.task(KEY).unwrap().original(), TEXT);
}

#[test]
fn incomplete_fetch_does_not_advance_a_read_cursor() {
    let mut r = Run::new(2);
    r.start();
    let offer = r.dispatch(KEY, 1);
    r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    let mut reader = Reader::default();
    let inventory = r.fetch("Bob", 8);
    assert!(!reader.read(&east(), 8, &inventory, |_| None));
    assert_eq!(reader.cursor(), 0);
    assert!(reader.read(&east(), 8, &inventory, open));
    assert_eq!(reader.cursor(), 1);
    assert_eq!(reader.history()["7-1"], TEXT);
}

// Exhaustive finite control, not a random radio workload. Code digit zero is
// interruption after reservation, one is outward loss, two is reply loss,
// three is a complete exchange. Unused suffixes after success are intentional.
#[test]
fn every_seven_attempt_loss_schedule() {
    let mut counts = [0; 3];
    for schedule in 0..4usize.pow(ATTEMPTS as u32) {
        let mut sender = Sender::new("Alice".into(), 7, members());
        sender.submit(KEY, TEXT, &[101], east(), 0).unwrap();
        let mut depot = Depot::new(east(), members(), 1);
        let mut first_commit = None;
        let mut first_success = None;
        for step in 0..ATTEMPTS {
            let digit = (schedule >> (2 * step)) & 3;
            let at = (step as u64) * 100;
            let next = sender.reserve(KEY, &east(), Some(at));
            if first_success.is_some() {
                assert!(next.is_none());
                continue;
            }
            let offer = next.unwrap();
            if digit < 2 {
                continue;
            }
            let accepted = at + 1;
            let reply = depot.admit("Alice", &offer, Some(accepted)).unwrap();
            let first = *first_commit.get_or_insert(accepted);
            assert_eq!(accepted + reply.remaining, first + TERM);
            if digit == 3 {
                first_success = Some(step + 1);
                assert_eq!(
                    sender.observe(KEY, &east(), Some(at + 2), true, reply).0,
                    Decision::Satisfied
                );
            }
        }
        let task = sender.task(KEY).unwrap();
        assert_eq!(task.original(), TEXT);
        assert_eq!(task.spent(), first_success.unwrap_or(ATTEMPTS));
        assert!(sender.reserve(KEY, &east(), Some(700)).is_none());
        let mut bob = Reader::default();
        let snapshot = depot.snapshot("Bob", 8).unwrap();
        assert!(bob.read(&east(), 8, &snapshot, open));
        assert_eq!(bob.history().len(), usize::from(first_commit.is_some()));
        let display = sender.view(KEY, &east(), Some(36000)).unwrap();
        match (first_commit, first_success) {
            (None, None) => {
                assert_eq!(display, View::Held);
                counts[0] += 1;
            }
            (Some(_), None) => {
                assert_eq!(display, View::Held);
                counts[1] += 1;
            }
            (Some(t), Some(_)) => {
                assert_eq!(display, View::Protected(t + TERM - 121));
                counts[2] += 1;
            }
            (None, Some(_)) => panic!("success without a commit"),
        }
    }
    assert_eq!(counts, [128, 2059, 14197]);
}

#[test]
fn three_hours_of_isolation_under_periodic_restarts() {
    // The harness requests a send every five minutes. This is a stress
    // input to the budget, not a choice of radio retry policy.
    for interval in [1, 5, 15, 45] {
        let r = Run::new(1);
        r.start();
        let mut store = r.sender();
        let mut sends = vec![];
        for minute in 0..=180 {
            if minute > 0 && minute % interval == 0 {
                drop(store);
                store = r.sender();
            }
            let now = Some(minute * 60);
            if minute % 5 == 0
                && store
                    .update(Cut::None, |s| s.reserve(KEY, &east(), now))
                    .unwrap()
                    .is_some()
            {
                sends.push(minute);
            }
            if minute >= 40 {
                let state = store.read().unwrap();
                assert_eq!(state.view(KEY, &east(), now), Some(View::Held));
                assert_eq!(state.task(KEY).unwrap().original(), TEXT);
            }
        }
        assert_eq!(sends, [0, 5, 10, 15, 20, 25, 30]);
    }
}

#[test]
fn cold_start_spend_and_next_wait_survive_ambiguous_commit() {
    let r = Run::new(1);
    r.start();
    let attempt = |cut, at, via| {
        r.sender()
            .update(cut, |s| s.reserve_via(KEY, &east(), Some(at), via, 90))
    };
    assert!(attempt(Cut::BeforeRename, 0, Via::ScopedFlood).is_err());
    assert_eq!(r.sender().read().unwrap().task(KEY).unwrap().spent(), 0);
    assert!(attempt(Cut::AfterCommit, 1, Via::ScopedFlood).is_err());
    let state = r.sender().read().unwrap();
    let task = state.task(KEY).unwrap();
    assert_eq!(task.initial_route(), Some(Via::ScopedFlood));
    assert_eq!(task.retry_at(), Some(91));
    assert_eq!(task.spent(), 1);
    assert!(attempt(Cut::None, 90, Via::Directed).unwrap().is_none());
    assert!(attempt(Cut::None, 91, Via::ScopedFlood).unwrap().is_none());
    let retry = attempt(Cut::None, 91, Via::Directed).unwrap().unwrap();
    assert_eq!(retry.deadline, WINDOW);
    assert_eq!(r.sender().read().unwrap().task(KEY).unwrap().spent(), 2);
}

#[test]
fn cold_search_ends_even_with_unused_attempts_and_restarts() {
    for interval in [1, 5, 15, 45] {
        let r = Run::new(1);
        r.start();
        let mut disk = r.sender();
        for minute in 0..=180 {
            if minute > 0 && minute % interval == 0 {
                drop(disk);
                disk = r.sender();
            }
            let now = minute * 60;
            let result = disk
                .update(Cut::None, |s| {
                    // No directed route. Repeated opportunities to flood cannot
                    // buy a second flood, even after a restart.
                    s.reserve_via(KEY, &east(), Some(now), Via::ScopedFlood, 60)
                })
                .unwrap();
            assert_eq!(result.is_some(), minute == 0);
            let state = disk.read().unwrap();
            let task = state.task(KEY).unwrap();
            assert_eq!(task.original(), TEXT);
            assert_eq!(task.spent(), 1);
            let (expected, reason) = if now < SEARCH {
                (View::Unconfirmed, None)
            } else {
                (View::Held, Some(Stop::SearchEnded))
            };
            assert_eq!(state.view(KEY, &east(), Some(now)), Some(expected));
            assert_eq!(task.stop(now), reason);
        }
        // A newly available route cannot revive an expired search.
        assert!(
            disk.update(Cut::None, |s| s.reserve(KEY, &east(), Some(10801)))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn automatic_cutoff_is_independent_of_receipt_eligibility() {
    let mut r = Run::new(1);
    r.start();
    let offer = r.dispatch(KEY, SEARCH - 1);
    let receipt = r.receive(&offer, SEARCH, Cut::None).unwrap().unwrap();
    assert!(
        r.sender()
            .update(Cut::None, |s| s.reserve(KEY, &east(), Some(SEARCH)))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        r.sender().read().unwrap().view(KEY, &east(), Some(SEARCH)),
        Some(View::Held)
    );
    assert_eq!(
        r.observe(KEY, receipt, SEARCH + 1, Cut::None).unwrap().0,
        Decision::Satisfied
    );
    let reopened = r.sender().read().unwrap();
    assert!(matches!(
        reopened.view(KEY, &east(), Some(SEARCH + 2)),
        Some(View::Protected(_))
    ));
    assert_eq!(reopened.task(KEY).unwrap().spent(), 1);
}

#[test]
fn clock_fault_does_not_clear_on_reopen_or_a_plausible_later_reading() {
    for clock in [None, Some(4)] {
        let mut r = Run::new(1);
        r.start();
        let offer = r.dispatch(KEY, 5);
        let receipt = r.receive(&offer, 6, Cut::None).unwrap().unwrap();
        r.sender()
            .update(Cut::None, |s| s.tick(KEY, clock))
            .unwrap();
        assert!(
            r.sender()
                .update(Cut::None, |s| s.reserve(KEY, &east(), Some(8)))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            r.observe(KEY, receipt, 9, Cut::None).unwrap().0,
            Decision::Unknown
        );
        let state = r.sender().read().unwrap();
        assert_eq!(state.view(KEY, &east(), Some(10)), Some(View::Review));
        let task = state.task(KEY).unwrap();
        assert_eq!(task.stop(10), Some(Stop::ClockUncertain));
        assert_eq!(task.spent(), 1);
        assert_eq!(task.original(), TEXT);
        assert_eq!(task.evidence_count(), 1);
    }
}

#[path = "handover/pages.rs"]
mod pages;

#[test]
fn local_status_preserves_historical_evidence_without_renewing_a_promise() {
    let mut r = Run::new(1);
    r.start();
    let offer = r.dispatch(KEY, 1);
    let receipt = r.receive(&offer, 2, Cut::None).unwrap().unwrap();
    r.observe(KEY, receipt, 3, Cut::None).unwrap();
    let state = r.sender().read().unwrap();
    let mut new = east();
    new.generation += 1;
    let changed = state.status_text(KEY, &new, Some(4)).unwrap();
    assert!(changed.contains("Needs review"));
    assert!(changed.contains("generation 4"));
    assert!(changed.contains("generation 5"));
    for label in [
        changed,
        state.status_text(KEY, &east(), None).unwrap(),
        state.status_text(KEY, &east(), Some(TERM)).unwrap(),
    ] {
        assert!(label.contains("Site proof recorded at +00:00:03"));
        assert!(!label.contains("period is covered"));
        assert!(!label.contains(TEXT));
    }
}

#[test]
fn local_history_escapes_control_characters_and_names_explicit_expiry() {
    let mut r = Run::new(2);
    r.start();
    let first = r.dispatch(KEY, 1);
    r.receive(&first, 1, Cut::None).unwrap().unwrap();
    r.save("next", &[102], Cut::None).unwrap().unwrap();
    let second = r.dispatch("next", 2);
    r.receive(&second, 2, Cut::None).unwrap().unwrap();
    let mut site = r.depot().read().unwrap();
    site.compact(Some(TERM + 1)).unwrap();
    let mut reader = Reader::default();
    assert!(
        reader.read(&east(), 8, &site.snapshot("Bob", 8).unwrap(), |_| Some((
            "7-2".into(),
            "x\n\x1b[2J".into()
        )))
    );
    let text = reader.timeline_text();
    assert!(text.contains("#1  [Expired before retrieval]"));
    assert!(!text.contains('\x1b'));
    assert_eq!(text.lines().count(), 4);
}

#[path = "handover/rotation.rs"]
mod rotation;

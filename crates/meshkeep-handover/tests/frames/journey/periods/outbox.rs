//! Restart the sender at each step. The grant is a trusted test input.
use super::*;
use meshkeep_handover::{
    WINDOW,
    sender::outbox::{Grant, Outbox, SealCuts, Status},
    store::witnessed::Cuts,
};

struct Pair {
    _root: Stations,
    station: PathBuf,
    witness: PathBuf,
}

impl Pair {
    fn new(label: &str, stream: u32) -> Self {
        let root = Stations::new(label, 1);
        let station = root.0.join("outbox");
        let witness = root.0.join("witness");
        fs::create_dir(&station).unwrap();
        fs::create_dir(&witness).unwrap();
        Outbox::create(
            &station,
            &witness,
            [stream as u8; 32],
            stream,
            member(10),
            initial(),
            initial().checkpoint().unwrap(),
        )
        .unwrap();
        Self {
            _root: root,
            station,
            witness,
        }
    }

    fn open(&self) -> Outbox {
        Outbox::open(&self.station, &self.witness).unwrap()
    }

    fn save(&self, key: &str) -> String {
        self.open()
            .save(key, TEXT, east(), START, Cuts::default())
            .unwrap()
            .unwrap()
    }

    fn seal(&self, key: &str) -> Status {
        self.open()
            .seal(key, &east(), Some(START), grant(), SealCuts::default())
            .unwrap()
    }

    fn reserve(&self, key: &str, t: u64) -> Option<Offer> {
        self.open()
            .reserve(
                key,
                &east(),
                Some(START + t),
                Via::Directed,
                90,
                Cuts::default(),
            )
            .unwrap()
    }

    fn original(&self) {
        assert_eq!(
            Outbox::original(&self.station, PRESS).unwrap().as_deref(),
            Some(TEXT)
        );
    }
}

fn grant() -> Grant<'static> {
    Grant {
        checkpoint: initial().checkpoint().unwrap(),
        secret: &[48; 32],
    }
}

fn verify(offer: &Offer, stream: u32, sequence: u64, nonce: u64, attempt: u32) {
    let content = Distribution {
        pin: grant().checkpoint,
        secret: *grant().secret,
    }
    .grant(&initial(), &member(10))
    .unwrap();
    assert_eq!(offer.binding.report, format!("{stream}-{sequence}"));
    assert_eq!(offer.bytes.len(), OBJECT);
    assert_eq!(
        offer.bytes,
        content
            .seal(
                stream,
                sequence,
                TEXT,
                [stream.to_be_bytes().as_slice(), &nonce.to_be_bytes()]
                    .concat()
                    .try_into()
                    .unwrap()
            )
            .unwrap()
    );
    assert_eq!(
        content.open(&offer.bytes),
        Some((offer.binding.report.clone(), TEXT.to_owned()))
    );
    let tag = [
        (START as u32 + WINDOW as u32).to_le_bytes(),
        stream.to_be_bytes(),
        attempt.to_be_bytes(),
    ]
    .concat();
    assert_eq!(offer.binding.request, hex(&tag));
}

#[test]
fn retries_share_only_the_sealed_object_and_a_late_first_answer_still_matches() {
    let pair = Pair::new("retry", 7);
    let other = Pair::new("another", 8);
    assert_eq!(pair.save(PRESS), "7-1");
    assert_eq!(pair.reserve(PRESS, 0), None);
    assert_eq!(pair.seal(PRESS), Status::Ready);
    assert_eq!(pair.save(PRESS), "7-1");
    assert_eq!(pair.seal(PRESS), Status::AlreadySealed);
    assert_eq!(
        pair.open()
            .save(PRESS, "changed", east(), START, Cuts::default())
            .unwrap(),
        Err(Refusal::Conflict)
    );
    let first = pair.reserve(PRESS, 0).unwrap();
    verify(&first, 7, 1, 1, 1);
    assert!(pair.reserve(PRESS, 89).is_none());
    let again = pair.reserve(PRESS, 90).unwrap();
    verify(&again, 7, 1, 1, 2);
    assert_eq!(first.bytes, again.bytes);
    other.save(PRESS);
    assert_eq!(other.seal(PRESS), Status::Ready);
    let second = other.reserve(PRESS, 0).unwrap();
    verify(&second, 8, 1, 1, 1);
    assert_ne!(first.bytes, second.bytes);
    let mut site = Depot::new(east(), initial(), 2);
    let receipt = site.admit(&member(10), &first, Some(START + 1)).unwrap();
    let wrong = site.admit(&member(10), &second, Some(START + 1)).unwrap();
    let observe = |reply| {
        pair.open()
            .observe(
                PRESS,
                &east(),
                Some(START + 100),
                true,
                reply,
                Cuts::default(),
            )
            .unwrap()
            .0
    };
    assert_eq!(observe(wrong), Decision::Unmatched);
    assert_eq!(observe(receipt), Decision::Satisfied);
    assert!(pair.reserve(PRESS, 180).is_none());
    pair.original();
    assert_eq!(pair.save("next"), "7-2");
    assert_eq!(pair.seal("next"), Status::Ready);
    verify(&pair.reserve("next", 0).unwrap(), 7, 2, 2, 3);
}

#[test]
fn a_new_period_cannot_reseal_an_old_draft_or_reset_the_counters() {
    let pair = Pair::new("period", 7);
    pair.save(PRESS);
    pair.seal(PRESS);
    let first = pair.reserve(PRESS, 0).unwrap();
    pair.save("draft");
    let mut authority = initial();
    for name in ["takeover", "renewal"] {
        assert_eq!(
            pair.open().import(&file(name), Cuts::default()).unwrap(),
            Import::Advanced
        );
        assert_eq!(authority.import(&file(name)), Import::Advanced);
        assert!(pair.reserve(PRESS, 90).is_none());
        assert_eq!(
            pair.open().view("draft", &east(), Some(START)).unwrap(),
            Some(View::Review)
        );
    }
    let current = || Grant {
        checkpoint: authority.checkpoint().unwrap(),
        secret: &[50; 32],
    };
    assert_eq!(
        pair.open()
            .seal(
                "draft",
                &east(),
                Some(START),
                current(),
                SealCuts::default()
            )
            .unwrap(),
        Status::Review
    );
    assert_eq!(pair.save("latest"), "7-3");
    assert_eq!(pair.seal("latest"), Status::Review);
    assert_eq!(
        pair.open()
            .seal(
                "latest",
                &east(),
                Some(START),
                current(),
                SealCuts::default()
            )
            .unwrap(),
        Status::Ready
    );
    let latest = pair.reserve("latest", 0).unwrap();
    assert_eq!(&latest.bytes[4..12], &2u64.to_be_bytes());
    assert!(latest.binding.request.ends_with("00000002"));
    assert_eq!(latest.binding.policy, Some(current().checkpoint.digest));
    let content = Distribution {
        pin: current().checkpoint,
        secret: *current().secret,
    }
    .grant(&authority, &member(10))
    .unwrap();
    assert!(content.open(&first.bytes).is_none());
    assert_eq!(
        content.open(&latest.bytes),
        Some(("7-3".into(), TEXT.into()))
    );
    assert_eq!(
        pair.open()
            .import(&file("sibling"), Cuts::default())
            .unwrap(),
        Import::Frozen
    );
    assert!(Outbox::open(&pair.station, &pair.witness).is_err());
    pair.original();
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    Allocate,
    Save,
    Offer,
}

#[test]
fn cuts_before_sealing_after_encryption_and_before_dispatch() {
    let mut outcomes = [0; 3];
    for phase in [Phase::Allocate, Phase::Save, Phase::Offer] {
        for (index, (witness, station, expected)) in [
            (Cut::PartialWrite, Cut::None, Some(false)),
            (Cut::BeforeRename, Cut::None, Some(false)),
            (Cut::AfterCommit, Cut::None, None),
            (Cut::None, Cut::PartialWrite, None),
            (Cut::None, Cut::BeforeRename, None),
            (Cut::None, Cut::AfterCommit, Some(true)),
        ]
        .into_iter()
        .enumerate()
        {
            let pair = Pair::new(&format!("seal-{phase:?}-{index}"), 7);
            pair.save(PRESS);
            let cuts = Cuts { witness, station };
            if matches!(phase, Phase::Offer) {
                assert_eq!(pair.seal(PRESS), Status::Ready);
                assert!(
                    pair.open()
                        .reserve(PRESS, &east(), Some(START), Via::ScopedFlood, 90, cuts)
                        .is_err()
                );
            } else {
                let mut steps = SealCuts::default();
                if matches!(phase, Phase::Allocate) {
                    steps.allocate = cuts;
                } else {
                    steps.save = cuts;
                }
                assert!(
                    pair.open()
                        .seal(PRESS, &east(), Some(START), grant(), steps)
                        .is_err()
                );
            }
            pair.original();
            let Some(committed) = expected else {
                outcomes[2] += 1;
                assert!(Outbox::open(&pair.station, &pair.witness).is_err());
                continue;
            };
            outcomes[usize::from(committed)] += 1;
            let (status, nonce, seq) = match phase {
                Phase::Allocate => (Status::Ready, 1 + u64::from(committed), 1),
                Phase::Save if !committed => (Status::Ready, 2, 1),
                Phase::Save => (Status::AlreadySealed, 1, 1),
                Phase::Offer => (Status::AlreadySealed, 1, 1 + u32::from(committed)),
            };
            assert_eq!(pair.seal(PRESS), status);
            if seq == 2 {
                assert!(pair.reserve(PRESS, 89).is_none());
            }
            verify(&pair.reserve(PRESS, 90).unwrap(), 7, 1, nonce, seq);
        }
    }
    assert_eq!(outcomes, [6, 3, 9]);
}

#[test]
fn a_stale_station_or_witness_cannot_authorise_another_seal_or_request() {
    let pair = Pair::new("outbox-restore", 7);
    let station = pair.station.join("committed");
    let witness = pair.witness.join("committed");
    pair.save(PRESS);
    let draft = fs::read(&station).unwrap();
    pair.seal(PRESS);
    let earlier = fs::read(&witness).unwrap();
    let first = pair.reserve(PRESS, 0).unwrap();
    let current = fs::read(&station).unwrap();
    let pin = fs::read(&witness).unwrap();

    let mut live = pair.open();
    fs::write(&station, draft).unwrap();
    assert!(
        live.seal(PRESS, &east(), Some(START), grant(), SealCuts::default())
            .is_err()
    );
    drop(live);
    assert!(Outbox::open(&pair.station, &pair.witness).is_err());
    pair.original();
    fs::write(&station, current).unwrap();
    fs::write(&witness, earlier).unwrap();
    assert!(Outbox::open(&pair.station, &pair.witness).is_err());
    pair.original();
    fs::write(&witness, pin).unwrap();
    let second = pair.reserve(PRESS, 90).unwrap();
    assert_eq!(second.bytes, first.bytes);
    verify(&second, 7, 1, 1, 2);
}

#[test]
fn an_ambiguous_receipt_commit_and_terminal_states_survive_reopening() {
    let pair = Pair::new("committed-proof", 7);
    pair.save(PRESS);
    pair.seal(PRESS);
    let first = pair.reserve(PRESS, 0).unwrap();
    let mut site = Depot::new(east(), initial(), 1);
    let receipt = site.admit(&member(10), &first, Some(START + 1)).unwrap();
    assert!(
        pair.open()
            .observe(
                PRESS,
                &east(),
                Some(START + 2),
                true,
                receipt,
                Cuts {
                    station: Cut::AfterCommit,
                    ..Cuts::default()
                }
            )
            .is_err()
    );
    assert!(matches!(
        pair.open().view(PRESS, &east(), Some(START + 3)).unwrap(),
        Some(View::Protected(_))
    ));
    assert!(pair.reserve(PRESS, 90).is_none());
    for (key, expected) in [
        ("cancel", View::Cancelled),
        ("clock", View::Review),
        ("refuse", View::Refused(Refusal::Full)),
    ] {
        pair.save(key);
        pair.seal(key);
        let offer = pair.reserve(key, 0).unwrap();
        match key {
            "cancel" => pair.open().cancel(key, Cuts::default()).unwrap(),
            "clock" => pair.open().tick(key, None, Cuts::default()).unwrap(),
            _ => pair
                .open()
                .refuse(key, &offer.binding, Refusal::Full, Cuts::default())
                .unwrap(),
        }
        assert!(pair.reserve(key, 90).is_none());
        assert_eq!(
            pair.open().view(key, &east(), Some(START + 90)).unwrap(),
            Some(expected)
        );
        assert_eq!(
            Outbox::original(&pair.station, key).unwrap().as_deref(),
            Some(TEXT)
        );
    }
}

#[test]
fn expiry_must_fit_before_the_original_is_accepted() {
    let pair = Pair::new("deadline-bound", 7);
    let last = u64::from(u32::MAX) - WINDOW;
    assert_eq!(
        pair.open()
            .save(PRESS, TEXT, east(), last + 1, Cuts::default())
            .unwrap(),
        Err(Refusal::Invalid)
    );
    assert!(Outbox::original(&pair.station, PRESS).unwrap().is_none());
    pair.open()
        .save(PRESS, TEXT, east(), last, Cuts::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        pair.open()
            .seal(PRESS, &east(), Some(last), grant(), SealCuts::default())
            .unwrap(),
        Status::Ready
    );
    let result = pair
        .open()
        .reserve(
            PRESS,
            &east(),
            Some(last),
            Via::ScopedFlood,
            90,
            Cuts::default(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(result.binding.request, "ffffffff0000000700000001");
}

#[path = "outbox/exchange.rs"]
mod exchange;

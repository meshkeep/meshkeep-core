//! Restore valid bytes from an earlier point in the same period.
use super::*;
use meshkeep_handover::store::witnessed::{Archive, Cuts, Witnessed};

fn dirs(run: &Run) -> (PathBuf, PathBuf) {
    let pair = (run.root.join("station"), run.root.join("witness"));
    fs::create_dir(&pair.0).unwrap();
    fs::create_dir(&pair.1).unwrap();
    pair
}

fn ready() -> Sender {
    let mut sender = Sender::new(member(10), 7, fresh());
    sender.submit(KEY, TEXT, &[101], east(), 0).unwrap();
    sender
}

fn reserve(s: &mut Sender) -> Offer {
    s.reserve(KEY, &east(), Some(1)).unwrap()
}

fn provision(run: &Run) -> (PathBuf, PathBuf) {
    let (station, witness) = dirs(run);
    Witnessed::create(
        &station,
        &witness,
        [31; 32],
        fresh().checkpoint().unwrap(),
        ready(),
    )
    .unwrap();
    (station, witness)
}

#[test]
fn full_restore_repeats_the_first_request_even_with_a_current_membership_pin() {
    let run = Run::new(1);
    let root = fresh().checkpoint().unwrap();
    run.provision("ordinary", ready());
    let path = run.root.join("ordinary");
    let file = path.join("committed");
    let old = fs::read(&file).unwrap();
    let attempt = || {
        Store::<Sender>::open(&path)
            .unwrap()
            .update_pinned(root, Cut::None, reserve)
            .unwrap()
    };
    let first = attempt();
    fs::write(file, old).unwrap();
    assert_eq!(attempt(), first);

    let (station, witness) = provision(&run);
    let s = station.join("committed");
    let w = witness.join("committed");
    let original = fs::read(&s).unwrap();
    let old_head = fs::read(&w).unwrap();
    let open = || Witnessed::<Sender>::open(&station, &witness);
    let mut live = open().unwrap();
    let offer = live.update(Cuts::default(), reserve).unwrap();
    assert_eq!(offer, first);
    let current = fs::read(&s).unwrap();
    fs::write(&s, &original).unwrap();
    // A writer already holding both locks must still recheck before acting.
    let err = live
        .update(Cuts::default(), |_| panic!("stale"))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    drop(live);
    assert!(open().is_err());
    assert!(Store::<Sender>::open(&station).is_err());
    let archive = Archive::<Sender>::inspect(&station).unwrap();
    assert_eq!(archive.task(KEY).unwrap().original(), TEXT);
    assert_eq!(archive.task(KEY).unwrap().spent(), 0);
    assert_eq!(fs::read(&s).unwrap(), original);
    fs::write(&s, current).unwrap();
    assert!(open().is_ok());
    fs::write(&w, old_head).unwrap();
    assert!(open().is_err());
    // Negative control. Simultaneously rolling back both defeats the check.
    fs::write(&s, original).unwrap();
    assert_eq!(
        open().unwrap().update(Cuts::default(), reserve).unwrap(),
        first
    );
}

#[test]
fn cut_before_between_or_after_the_two_replacements_never_returns_a_frame() {
    for (witness_cut, station_cut, expected) in [
        (Cut::PartialWrite, Cut::None, Some(0)),
        (Cut::BeforeRename, Cut::None, Some(0)),
        (Cut::AfterCommit, Cut::None, None),
        (Cut::None, Cut::PartialWrite, None),
        (Cut::None, Cut::BeforeRename, None),
        (Cut::None, Cut::AfterCommit, Some(1)),
    ] {
        let run = Run::new(1);
        let (station, witness) = provision(&run);
        let open = || Witnessed::<Sender>::open(&station, &witness);
        let cuts = Cuts {
            witness: witness_cut,
            station: station_cut,
        };
        assert!(open().unwrap().update(cuts, reserve).is_err());
        let archive = Archive::<Sender>::inspect(&station).unwrap();
        assert_eq!(archive.task(KEY).unwrap().original(), TEXT);
        let actual = open().ok().map(|mut pair| {
            pair.update(Cuts::default(), |s| s.task(KEY).unwrap().spent())
                .unwrap()
        });
        assert_eq!(actual, expected);
    }
}

#[test]
fn a_restored_empty_depot_cannot_sell_a_reserved_slot_twice() {
    let run = Run::new(1);
    let (station, witness) = dirs(&run);
    let pin = fresh().checkpoint().unwrap();
    Witnessed::create(
        &station,
        &witness,
        [32; 32],
        pin,
        Depot::new(east(), fresh(), 1),
    )
    .unwrap();
    let file = station.join("committed");
    let empty = fs::read(&file).unwrap();
    let open = || Witnessed::<Depot>::open(&station, &witness);
    let offer = reserve(&mut ready());
    let receipt = open()
        .unwrap()
        .update(Cuts::default(), |d| d.admit(&member(10), &offer, Some(2)))
        .unwrap()
        .unwrap();
    assert_eq!(receipt.binding, offer.binding);
    let occupied = fs::read(&file).unwrap();
    fs::write(&file, empty).unwrap();
    assert_eq!(
        Archive::<Depot>::inspect(&station)
            .unwrap()
            .recorded_reservations(),
        0
    );
    assert!(open().is_err());
    assert!(Store::<Depot>::open(&station).is_err());
    fs::write(&file, occupied).unwrap();
    let mut second = ready();
    second.submit("new", "Second", &[102], east(), 3).unwrap();
    let next = second.reserve("new", &east(), Some(4)).unwrap();
    let decision = open()
        .unwrap()
        .update(Cuts::default(), |d| d.admit(&member(10), &next, Some(5)))
        .unwrap();
    assert_eq!(decision, Err(Refusal::Full));
}

#[test]
fn missing_or_foreign_witness_does_not_reprovision_an_existing_station() {
    let run = Run::new(1);
    let (station, witness) = provision(&run);
    let spare = Run::new(1);
    let (other, foreign) = dirs(&spare);
    let pin = fresh().checkpoint().unwrap();
    assert!(Witnessed::<Sender>::open(&station, &foreign).is_err());
    assert!(Witnessed::create(&station, &foreign, [32; 32], pin, ready()).is_err());
    assert!(!foreign.join("committed").exists());
    Witnessed::create(&other, &foreign, [32; 32], pin, ready()).unwrap();
    assert!(Witnessed::<Sender>::open(&station, &foreign).is_err());
    let mut live = Witnessed::<Sender>::open(&station, &witness).unwrap();
    assert!(Witnessed::<Sender>::open(&station, &witness).is_err());
    let fork = live
        .update(Cuts::default(), |s| {
            assert_eq!(s.membership.import(&fixture("takeover")), Import::Advanced);
            s.membership.import(&fixture("sibling"))
        })
        .unwrap();
    assert_eq!(fork, Import::Frozen);
    assert!(live.update(Cuts::default(), |_| panic!("frozen")).is_err());
    drop(live);
    assert!(Witnessed::<Sender>::open(&station, &witness).is_err());
    let archive = Archive::<Sender>::inspect(&station).unwrap();
    assert!(archive.conflict_files().is_some());
    assert_eq!(archive.task(KEY).unwrap().original(), TEXT);
}

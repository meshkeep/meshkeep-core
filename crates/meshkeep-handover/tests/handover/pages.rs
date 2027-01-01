//! Only after every fetched object opens may the durable page advance.
use super::*;

fn add(r: &mut Run, n: u8) {
    let key = format!("report-{n}");
    let expected = format!("7-{n}");
    assert_eq!(
        r.save(&key, &[100 + n], Cut::None).unwrap().unwrap(),
        expected
    );
    let at = u64::from(n);
    let offer = r.dispatch(&key, at);
    r.receive(&offer, at, Cut::None).unwrap().unwrap();
}

fn decode(bytes: &[u8]) -> Option<(String, String)> {
    match bytes {
        [103] => Some(("7-3".into(), "Road clear".into())),
        _ => open(bytes),
    }
}

#[test]
fn broken_final_fetch_leaves_no_partial_history_or_generation_change() {
    let mut r = Run::new(2);
    add(&mut r, 1);
    add(&mut r, 2);
    let valid = r.fetch("Bob", 8);
    let mut broken = valid.clone();
    broken.records[1].bytes.clear();
    assert!(
        !r.reader()
            .update(Cut::None, |reader| reader.read(&east(), 8, &broken, open))
            .unwrap()
    );
    let mut reader = r.reader().read().unwrap();
    assert_eq!(reader.cursor(), 0);
    assert!(reader.history().is_empty());
    assert!(reader.read(&east(), 8, &valid, open));
    let before = serde_json::to_vec(&reader).unwrap();
    broken.site.generation += 1;
    assert!(!reader.read(&broken.site, 8, &broken, open));
    assert_eq!(serde_json::to_vec(&reader).unwrap(), before);

    let mut gap = valid.clone();
    gap.records.remove(0);
    assert!(!reader.read(&east(), 8, &gap, open));
    let mut truncated = valid.clone();
    truncated.records.pop();
    assert!(!reader.read(&east(), 8, &truncated, open));
    assert_eq!(serde_json::to_vec(&reader).unwrap(), before);
}

#[test]
fn resume_pinned_inventory_after_a_cut_while_another_report_arrives() {
    let mut r = Run::new(3);
    add(&mut r, 1);
    add(&mut r, 2);
    let first = r
        .depot()
        .read()
        .unwrap()
        .page("Bob", 8, 0, None, 1)
        .unwrap();
    assert!(
        r.reader()
            .update(Cut::None, |s| s.read_page(&east(), 8, &first, decode))
            .unwrap()
    );
    add(&mut r, 3);
    let site = r.depot().read().unwrap();
    let second = site.page("Bob", 8, 1, Some(2), 1).unwrap();
    let moved = site.page("Bob", 8, 1, None, 1).unwrap();
    let mut reader = r.reader().read().unwrap();
    assert_eq!(reader.pending(), Some((2, 2)));
    assert!(!reader.read_page(&east(), 8, &first, decode));
    assert!(!reader.read_page(&east(), 8, &moved, decode));
    let mut missing = second.clone();
    missing.inventory.records.clear();
    assert!(!reader.read_page(&east(), 8, &missing, decode));
    assert_eq!(reader.history().len(), 1);
    assert!(
        r.reader()
            .update(Cut::BeforeRename, |s| s.read_page(
                &east(),
                8,
                &second,
                decode
            ))
            .is_err()
    );
    assert_eq!(r.reader().read().unwrap().pending(), Some((2, 2)));
    assert!(
        r.reader()
            .update(Cut::AfterCommit, |s| s.read_page(
                &east(),
                8,
                &second,
                decode
            ))
            .is_err()
    );
    let mut reader = r.reader().read().unwrap();
    assert_eq!((reader.cursor(), reader.pending()), (2, None));
    assert!(!reader.read_page(&east(), 8, &second, decode));
    let third = site.page("Bob", 8, 2, None, 1).unwrap();
    assert!(reader.read_page(&east(), 8, &third, decode));
    assert_eq!(reader.cursor(), 3);
    assert_eq!(reader.history()["7-3"], "Road clear");
    assert_eq!(reader.history().len(), 3);
}

#[test]
fn expiry_during_paging_distinguishes_missed_from_saved() {
    let mut r = Run::new(3);
    for n in 1..=3 {
        add(&mut r, n);
    }
    let first = r
        .depot()
        .read()
        .unwrap()
        .page("Bob", 8, 0, None, 1)
        .unwrap();
    assert!(
        r.reader()
            .update(Cut::None, |s| s.read_page(&east(), 8, &first, decode))
            .unwrap()
    );
    r.depot()
        .update(Cut::None, |s| s.compact(Some(TERM + 2)))
        .unwrap()
        .unwrap();
    let site = r.depot().read().unwrap();
    let final_page = site.page("Bob", 8, 1, Some(3), 1).unwrap();
    assert_eq!(final_page.inventory.expired_through, 2);
    assert!(
        r.reader()
            .update(Cut::None, |s| s.read_page(&east(), 8, &final_page, decode))
            .unwrap()
    );
    let returning = r.reader().read().unwrap();
    assert_eq!(returning.expired_unread(), &[(2, 2)]);
    assert_eq!(returning.cursor(), 3);
    assert_eq!(returning.history()["7-1"], TEXT);
    assert_eq!(returning.history()["7-3"], "Road clear");
    let mut fresh = Reader::default();
    assert!(fresh.read(&east(), 8, &site.snapshot("Bob", 8).unwrap(), decode));
    assert_eq!(fresh.expired_unread(), &[(1, 2)]);
    assert_eq!(fresh.history().len(), 1);
    assert_eq!(fresh.pending(), None);
    assert!(site.page("Bob", 8, 0, None, 0).is_err());
    assert!(site.page("Bob", 8, 2, Some(1), 1).is_err());
    assert!(site.page("Bob", 8, 0, Some(4), 1).is_err());
}

#[test]
fn new_period_cannot_measure_or_continue_the_previous_period() {
    let mut r = Run::new(2);
    add(&mut r, 1);
    let mut site = r.depot().read().unwrap();
    assert!(site.membership_mut().apply(
        "Alice",
        Period {
            version: 9,
            admin: "Alice".into(),
            successor: "Carol".into(),
            members: ["Alice".into(), "Carol".into()].into()
        }
    ));
    assert!(site.page("Bob", 8, 1, Some(1), 1).is_err());
    assert!(site.page("Carol", 9, 0, Some(1), 1).is_err());
    assert_eq!(site.snapshot("Carol", 9).unwrap().through, 0);
    let mut sender = r.sender().read().unwrap();
    sender.membership = site.membership_mut().clone();
    sender.submit("another", TEXT, &[102], east(), 2).unwrap();
    let next = sender.reserve("another", &east(), Some(3)).unwrap();
    site.admit("Alice", &next, Some(4)).unwrap();
    let fresh = site.snapshot("Carol", 9).unwrap();
    assert_eq!(fresh.through, 1);
    assert_eq!(fresh.records[0].position, 1);
    site.compact(Some(TERM + 1)).unwrap();
    assert_eq!(site.snapshot("Carol", 9).unwrap().expired_through, 0);
}

#[test]
fn cannot_reassign_a_position_or_repeat_a_report_across_pages() {
    let mut r = Run::new(2);
    add(&mut r, 1);
    add(&mut r, 2);
    let site = r.depot().read().unwrap();
    let one = site.page("Bob", 8, 0, None, 1).unwrap();
    let mut two = site.page("Bob", 8, 1, Some(2), 1).unwrap();
    let mut reader = Reader::default();
    assert!(reader.read_page(&east(), 8, &one, open));
    two.inventory.records[0] = one.inventory.records[0].clone();
    two.inventory.records[0].position = 2;
    assert!(!reader.read_page(&east(), 8, &two, open));
    let mut swapped = site.snapshot("Bob", 8).unwrap();
    swapped.records.swap(0, 1);
    swapped.records[0].position = 1;
    swapped.records[1].position = 2;
    assert!(!reader.read(&east(), 8, &swapped, open));
    assert!(reader.conflict);
    assert_eq!(reader.cursor(), 1);
    assert_eq!(reader.history().len(), 1);
}

#[test]
fn later_reports_are_visible_with_exact_gaps_across_reopen() {
    let mut r = Run::new(3);
    for n in 1..=3 {
        add(&mut r, n);
    }
    let site = r.depot().read().unwrap();
    let page = |after| site.page("Bob", 8, after, Some(3), 1).unwrap();
    let mut reader = Reader::default();
    assert!(!reader.read_later(&east(), 8, &page(2), decode));
    assert!(reader.begin(&east(), 8, 3));
    assert!(!reader.begin(&east(), 8, 4));
    assert!(!reader.read_later(&east(), 8, &page(0), decode));
    let mut different = page(2);
    different.inventory.through = 4;
    assert!(!reader.read_later(&east(), 8, &different, decode));
    let mut expired = page(2);
    expired.inventory.expired_through = 2;
    assert!(!reader.read_later(&east(), 8, &expired, decode));
    assert_eq!(reader.missing(), [(1, 3)]);
    r.reader().update(Cut::None, |s| *s = reader).unwrap();
    assert!(
        r.reader()
            .update(Cut::None, |s| s.read_later(&east(), 8, &page(1), decode))
            .unwrap()
    );
    assert!(
        r.reader()
            .update(Cut::BeforeRename, |s| s.read_later(
                &east(),
                8,
                &page(2),
                decode
            ))
            .is_err()
    );
    let reader = r.reader().read().unwrap();
    assert_eq!(reader.history()["7-2"], TEXT);
    assert_eq!(reader.cursor(), 0);
    assert_eq!(reader.missing(), [(1, 1), (3, 3)]);
    assert_eq!(reader.records().collect::<Vec<_>>(), vec![(2, "7-2", TEXT)]);
    assert!(
        r.reader()
            .update(Cut::None, |s| s.read_later(&east(), 8, &page(2), decode))
            .unwrap()
    );
    let mut reader = r.reader().read().unwrap();
    assert_eq!(reader.history()["7-3"], "Road clear");
    assert_eq!(reader.missing(), [(1, 1)]);
    assert!(reader.read_page(&east(), 8, &page(0), decode));
    assert_eq!(reader.cursor(), 3);
    assert!(reader.missing().is_empty());
    assert_eq!(reader.history().len(), 3);
}

#[test]
fn expiry_excludes_records_already_saved_out_of_order() {
    let mut r = Run::new(3);
    for n in 1..=3 {
        add(&mut r, n);
    }
    let mut site = r.depot().read().unwrap();
    let mut reader = Reader::default();
    assert!(reader.begin(&east(), 8, 3));
    assert!(reader.read_later(
        &east(),
        8,
        &site.page("Bob", 8, 1, None, 1).unwrap(),
        decode
    ));
    site.compact(Some(TERM + 3)).unwrap();
    assert!(reader.read_page(
        &east(),
        8,
        &site.page("Bob", 8, 0, Some(3), 1).unwrap(),
        decode
    ));
    assert_eq!(reader.expired_unread(), [(1, 1), (3, 3)]);
    assert!(reader.missing().is_empty());
    assert_eq!(reader.cursor(), 3);
    assert_eq!(reader.history()["7-2"], TEXT);
    let mut empty = Reader::default();
    assert!(empty.begin(&east(), 8, u64::MAX));
    assert_eq!(empty.missing(), [(1, u64::MAX)]);
}

#[test]
fn a_refresh_must_wait_for_the_original_boundary_and_keep_its_scope() {
    let mut r = Run::new(2);
    add(&mut r, 1);
    let mut reader = Reader::default();
    assert!(reader.begin(&east(), 8, 1));
    assert!(!reader.begin(&east(), 8, 2));
    assert!(
        reader.read_page(
            &east(),
            8,
            &r.depot()
                .read()
                .unwrap()
                .page("Bob", 8, 0, None, 1)
                .unwrap(),
            decode
        )
    );
    let mut replaced = east();
    replaced.generation += 1;
    assert!(!reader.begin(&replaced, 8, 2));
    assert!(!reader.begin(&east(), 9, 2));
    assert!(!reader.begin(&east(), 8, 0));
    assert!(reader.begin(&east(), 8, 2));
    assert_eq!(reader.cursor(), 1);
    assert_eq!(reader.missing(), [(2, 2)]);
    assert_eq!(reader.history()["7-1"], TEXT);
}

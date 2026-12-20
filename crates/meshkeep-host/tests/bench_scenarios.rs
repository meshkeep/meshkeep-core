//! Bench scenarios b1, b2, b3, b5 and b7 on fake radios and a fake clock. No hardware, no real
//! waits. The bench is a companion `wio1`, a stock repeater `wio2` and a depot build `heltec` with
//! repeat on that stands in for a second repeater.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_companion::FakeClock;
use meshkeep_companion::codes::cmd;
use meshkeep_host::bench::fake::{FakeAir, FakeSettings};
use meshkeep_host::bench::{BenchFile, Outcome, Scenario, Verdict, b1, b2, b3, b5, b7, rig, run};

const RUN: u32 = 1_765_929_600;

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "mkscn-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&d);
    d
}

async fn drive<F: Future>(clock: &FakeClock, f: F) -> F::Output {
    tokio::pin!(f);
    for _ in 0..4_000_000 {
        tokio::select! {
            biased;
            r = &mut f => return r,
            _ = tokio::task::yield_now() => clock.advance(10),
        }
    }
    panic!("run did not finish");
}

fn bench() -> BenchFile {
    let mut s = String::new();
    for (name, port, role) in [
        ("wio1", "/dev/fake-wio1", rig::COMPANION),
        ("wio2", "radio2.lan:7000", rig::REPEATER),
        ("heltec", "/dev/fake-heltec", rig::DEPOT),
    ] {
        s.push_str(&format!(
            "[[node]]\nname = \"{name}\"\nport = \"{port}\"\nrole = \"{role}\"\n\n"
        ));
    }
    BenchFile::parse(&s).unwrap()
}

fn air() -> FakeAir {
    let air = FakeAir::new();
    air.add("wio1", FakeSettings::bench());
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air.add_cli("heltec", FakeSettings::bench(), 0x32, true, None);
    air
}

async fn go<S: Scenario>(mut scn: S, air: &FakeAir, tag: &str) -> (Outcome, String) {
    let clock = FakeClock::new();
    let dir = temp_dir(tag);
    let r = drive(
        &clock,
        run(
            &mut scn,
            &bench(),
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut Vec::new(),
        ),
    )
    .await
    .unwrap();
    let notes = fs::read_to_string(dir.join("notes.txt")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    (r, notes)
}

fn has(notes: &str, parts: &[&str]) {
    for p in parts {
        assert!(notes.contains(p), "{p}\n{notes}");
    }
}

fn failed(r: Outcome, notes: &str) -> String {
    match r {
        Outcome::Ran(Verdict::Fail(why)) => why,
        other => panic!("{other:?}\n{notes}"),
    }
}

/// Every CLI line and companion frame of a run was a read, an allowed command or a raw send.
fn only_allowed(air: &FakeAir) {
    for n in ["wio2", "heltec"] {
        for l in air.cli_lines(n) {
            assert!(
                [
                    "get radio",
                    "get tx",
                    "get repeat",
                    "get public.key",
                    "ver",
                    "neighbors",
                    "stats-packets",
                    "stats-radio",
                ]
                .contains(&l.as_str()),
                "{n}: {l}"
            );
        }
    }
    for f in air.sent("wio1") {
        assert!(
            [cmd::DEVICE_QUERY, cmd::APP_START, cmd::SEND_RAW_PACKET].contains(&f[0]),
            "companion frame {:02x}",
            f[0]
        );
    }
}

// ---------------------------------------------------------------------------
// b1

#[tokio::test]
async fn b1_passes_when_only_a_holds_the_region() {
    let air = air();
    air.set_regions("wio2", &[b1::REGION]);
    let (r, notes) = go(b1::B1::new(RUN), &air, "b1pass").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    has(
        &notes,
        &[
            "unscoped flood relayed by A and B: pass",
            "scoped flood relayed by A, not by B: pass",
            "flood of another region relayed by neither: pass",
        ],
    );
    only_allowed(&air);
    // Three floods from the companion, nothing else on air from it.
    assert_eq!(air.transmitted("wio1").len(), 3);
}

#[tokio::test]
async fn b1_fails_when_a_has_no_region() {
    let air = air();
    let (r, notes) = go(b1::B1::new(RUN), &air, "b1noregion").await;
    let why = failed(r, &notes);
    assert!(why.contains("does A hold the region"), "{why}");
}

#[tokio::test]
async fn b1_fails_when_b_forwards_a_scoped_flood() {
    let air = air();
    air.set_regions("wio2", &[b1::REGION]);
    air.set_regions("heltec", &[b1::REGION]);
    let (r, notes) = go(b1::B1::new(RUN), &air, "b1both").await;
    let why = failed(r, &notes);
    assert!(why.contains("B relayed it"), "{why}");
}

#[tokio::test]
async fn b1_fails_when_a_forwards_a_flood_of_another_region() {
    let air = air();
    air.set_regions("wio2", &[b1::REGION, b1::OTHER]);
    let (r, notes) = go(b1::B1::new(RUN), &air, "b1other").await;
    let why = failed(r, &notes);
    assert!(why.contains("another region relayed by neither"), "{why}");
}

// ---------------------------------------------------------------------------
// b7

#[tokio::test]
async fn b7_passes_when_both_repeaters_append_two_byte_hashes() {
    let air = air();
    let (r, notes) = go(b7::B7::new(RUN), &air, "b7pass").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    has(
        &notes,
        &[
            "stock repeater relays the first flood: pass, path_len 0x41 [2121]",
            "depot relays the first flood: pass, path_len 0x41 [3232]",
            "stock repeater relays the one-hop flood: pass, path_len 0x42 [eeee2121]",
            "depot relays the one-hop flood: pass, path_len 0x42 [eeee3232]",
        ],
    );
    only_allowed(&air);
}

#[tokio::test]
async fn b7_names_a_repeater_that_does_not_forward() {
    let air = air();
    air.corrupt_relays("heltec");
    let (r, notes) = go(b7::B7::new(RUN), &air, "b7bad").await;
    let why = failed(r, &notes);
    assert!(why.contains("depot relays the first flood"), "{why}");
    assert!(!why.contains("stock repeater"), "{why}");
}

// ---------------------------------------------------------------------------
// b3

#[tokio::test]
async fn b3_passes_when_repeats_are_dropped_and_resends_pass() {
    let air = air();
    let (r, notes) = go(b3::B3::new(RUN), &air, "b3pass").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    has(
        &notes,
        &[
            "each repeater relays once and drops the other's relay: pass",
            "exact repeat dropped by both: pass",
            "attempt-1 resend relayed by both: pass",
            "both push symbols pass A: pass",
            "both push symbols pass B: pass",
        ],
    );
    only_allowed(&air);
}

#[tokio::test]
async fn b3_fails_when_a_repeater_keeps_no_seen_table() {
    let air = air();
    air.forget_duplicates("heltec");
    let (r, notes) = go(b3::B3::new(RUN), &air, "b3nodedup").await;
    let why = failed(r, &notes);
    assert!(why.contains("exact repeat dropped by both"), "{why}");
}

#[tokio::test]
async fn b3_fails_when_a_resend_is_not_relayed() {
    let air = air();
    air.deafen("heltec");
    let (r, notes) = go(b3::B3::new(RUN), &air, "b3deaf").await;
    let why = failed(r, &notes);
    assert!(why.contains("attempt-1 resend relayed by both"), "{why}");
    assert!(why.contains("both push symbols pass B"), "{why}");
}

// ---------------------------------------------------------------------------
// b2

#[tokio::test]
async fn b2_passes_when_only_the_named_repeater_transmits() {
    let air = air();
    let (r, notes) = go(b2::B2::new(RUN), &air, "b2pass").await;
    let Outcome::Ran(Verdict::NotRun(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("a listener only near A"), "{why}\n{notes}");
    assert!(
        notes.contains("verdict: NOT RUN: a listener only near A"),
        "{notes}"
    );
    has(
        &notes,
        &[
            "direct GRP_DATA along B: pass, B transmitted once",
            "direct RAW_CUSTOM along B: pass",
            "direct GRP_DATA along A: pass, A transmitted once",
            "zero-hop GRP_DATA: pass, neither repeater transmitted",
            "zero-hop RAW_CUSTOM: pass, neither repeater transmitted",
            "not run: a listener only near A",
        ],
    );
    only_allowed(&air);
}

#[tokio::test]
async fn b2_fails_when_the_named_repeater_stays_silent() {
    let air = air();
    air.deafen("heltec");
    let (r, notes) = go(b2::B2::new(RUN), &air, "b2deaf").await;
    let why = failed(r, &notes);
    assert!(
        why.contains("direct GRP_DATA along B: A sent +0, B sent +0"),
        "{why}"
    );
}

// ---------------------------------------------------------------------------
// b5

#[tokio::test]
async fn b5_passes_when_the_counters_match_the_formula() {
    let air = air();
    let (r, notes) = go(b5::B5::new(RUN), &air, "b5pass").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    for kind in [
        "full message relay",
        "announcement forward",
        "replay forward",
    ] {
        for who in ["stock repeater", "depot"] {
            has(&notes, &[&format!("{kind}, {who}: pass")]);
        }
    }
    has(&notes, &["accuracy +-"]);
    only_allowed(&air);
    // 8 + 16 + 8 packets from the companion, no more.
    assert_eq!(air.transmitted("wio1").len(), 32);
}

#[tokio::test]
async fn b5_fails_when_a_repeater_reports_far_more_time_than_the_formula() {
    let air = air();
    air.scale_reported_airtime("wio2", 130);
    let (r, notes) = go(b5::B5::new(RUN), &air, "b5scale").await;
    let why = failed(r, &notes);
    assert!(why.contains("full message relay, stock repeater"), "{why}");
    assert!(!why.contains("depot"), "{why}");
}

#[tokio::test]
async fn b5_is_inconclusive_when_no_repeater_sends_the_expected_packets() {
    let air = air();
    air.deafen("wio2");
    air.deafen("heltec");
    let (r, notes) = go(b5::B5::new(RUN), &air, "b5deaf").await;
    assert!(
        matches!(r, Outcome::Ran(Verdict::Inconclusive(ref w)) if w.contains("expected number")),
        "{r:?}\n{notes}"
    );
}

// ---------------------------------------------------------------------------
// Shared

#[tokio::test]
async fn a_repeater_with_repeat_off_is_inconclusive() {
    let air = FakeAir::new();
    air.add("wio1", FakeSettings::bench());
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air.add_cli("heltec", FakeSettings::bench(), 0x32, false, None);
    let (r, _) = go(b3::B3::new(RUN), &air, "reproff").await;
    assert!(
        matches!(r, Outcome::Ran(Verdict::Inconclusive(ref w)) if w.contains("repeat off")),
        "{r:?}"
    );
    assert!(air.transmitted("wio1").is_empty());
}

#[tokio::test]
async fn equal_two_byte_hashes_are_inconclusive_and_nothing_is_sent() {
    let air = FakeAir::new();
    air.add("wio1", FakeSettings::bench());
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air.add_cli("heltec", FakeSettings::bench(), 0x21, true, None);
    let (r, _) = go(b7::B7::new(RUN), &air, "samehash").await;
    assert!(
        matches!(r, Outcome::Ran(Verdict::Inconclusive(ref w)) if w.contains("share their first 2")),
        "{r:?}"
    );
    assert!(air.transmitted("wio1").is_empty());
}

#[tokio::test]
async fn nothing_transmits_off_the_bench_settings() {
    let air = air();
    air.set_settings(
        "wio1",
        FakeSettings {
            tx_dbm: 10,
            ..FakeSettings::bench()
        },
    );
    for n in 0..5 {
        let (r, _) = match n {
            0 => go(b1::B1::new(RUN), &air, "off1").await,
            1 => go(b2::B2::new(RUN), &air, "off2").await,
            2 => go(b3::B3::new(RUN), &air, "off3").await,
            3 => go(b5::B5::new(RUN), &air, "off5").await,
            _ => go(b7::B7::new(RUN), &air, "off7").await,
        };
        assert!(
            matches!(&r, Outcome::Refused(x) if x.to_string().contains("wio1: TX power 10 dBm")),
            "{r:?}"
        );
    }
    for n in ["wio1", "wio2", "heltec"] {
        assert!(air.transmitted(n).is_empty(), "{n}");
    }
}

async fn dry<S: Scenario>(mut scn: S, air: &FakeAir) -> String {
    let mut out = Vec::new();
    let r = run(
        &mut scn,
        &bench(),
        air.clone(),
        FakeClock::new(),
        false,
        &temp_dir("dry"),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn every_dry_run_opens_nothing_and_lists_ascii_plans() {
    let air = air();
    for (text, what) in [
        (
            dry(b1::B1::new(7), &air).await,
            "scoped to #mk-bench-region",
        ),
        (dry(b2::B2::new(7), &air).await, "zero-hop RAW_CUSTOM"),
        (dry(b3::B3::new(7), &air).await, "attempt-1 resend"),
        (dry(b5::B5::new(7), &air).await, "full message relay"),
        (dry(b7::B7::new(7), &air).await, "path_len 0x40"),
    ] {
        assert!(text.contains(what), "{what}\n{text}");
        assert!(
            text.contains("node wio2 (repeater) on radio2.lan:7000"),
            "{text}"
        );
        assert!(text.is_ascii());
    }
    for n in ["wio1", "wio2", "heltec"] {
        assert_eq!(air.opens(n), 0);
    }
}

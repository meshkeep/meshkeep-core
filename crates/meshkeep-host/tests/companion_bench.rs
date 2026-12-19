//! S18 companion bench scenarios on fake radios and a fake clock.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_companion::FakeClock;
use meshkeep_core::{ChannelSecret, DepotId, Invite};
use meshkeep_host::bench::c1::C1;
use meshkeep_host::bench::c2::C2;
use meshkeep_host::bench::compat::{self, Compat};
use meshkeep_host::bench::fake::{FakeAir, FakeSettings};
use meshkeep_host::bench::{BenchFile, Outcome, Scenario, Verdict, rig, run};

const RUN: u32 = 1_765_929_600;
const SECRET: [u8; 16] = [0x5a; 16];
const DEPOT: DepotId = DepotId([0x32; 4]);

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "mkcmp-{tag}-{}-{}",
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

fn invite() -> Invite {
    Invite {
        version: 1,
        secret: ChannelSecret(SECRET),
        valid_from: 0,
        valid_until: u32::MAX,
        depots: heapless::Vec::from_slice(&[DEPOT]).unwrap(),
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Test").unwrap(),
        espnow_channel: None,
    }
}

fn bench() -> BenchFile {
    let mut s = String::new();
    for (name, port, role) in [
        ("wio1", "/dev/fake-wio1", rig::MKCOMPANION),
        ("heltec", "/dev/fake-heltec", rig::DEPOT),
        ("wio2", "radio2.lan:7000", rig::REPEATER),
    ] {
        s.push_str(&format!(
            "[[node]]\nname = \"{name}\"\nport = \"{port}\"\nrole = \"{role}\"\n\n"
        ));
    }
    BenchFile::parse(&s).unwrap()
}

fn air() -> FakeAir {
    let air = FakeAir::new();
    air.add_mkcompanion("wio1", FakeSettings::bench(), 0x41);
    air.add_cli("heltec", FakeSettings::bench(), 0x32, true, Some(SECRET));
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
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

#[tokio::test]
async fn c1_passes_on_a_good_fake() {
    let air = air();
    let (r, notes) = go(C1::new(RUN, invite()), &air, "c1good").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(
        notes.contains("journal shows Sent then Stored: pass"),
        "{notes}"
    );
}

#[tokio::test]
async fn c1_fails_when_the_depot_announcement_is_dropped() {
    let air = air();
    air.drop_announcements();
    let (r, notes) = go(C1::new(RUN, invite()), &air, "c1drop").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("journal shows Sent then Stored"),
        "{why}\n{notes}"
    );
}

#[tokio::test]
async fn c2_passes_on_a_good_fake() {
    let air = air();
    let (r, notes) = go(C2::new(RUN, invite()), &air, "c2good").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
}

#[tokio::test]
async fn c2_fails_when_the_message_is_duplicated() {
    let air = air();
    air.duplicate_messages();
    let (r, notes) = go(C2::new(RUN, invite()), &air, "c2dup").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("distinct messages"), "{why}\n{notes}");
}

#[tokio::test]
async fn c1_dry_run_opens_nothing() {
    let air = air();
    let mut out = Vec::new();
    let clock = FakeClock::new();
    let r = run(
        &mut C1::new(RUN, invite()),
        &bench(),
        air.clone(),
        clock,
        false,
        &temp_dir("c1dry"),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    for n in ["wio1", "heltec", "wio2"] {
        assert_eq!(air.opens(n), 0, "{n}");
    }
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("bench c1: dry run"), "{text}");
    assert!(text.is_ascii());
}

#[tokio::test]
async fn c2_dry_run_opens_nothing() {
    let air = air();
    let mut out = Vec::new();
    let clock = FakeClock::new();
    let r = run(
        &mut C2::new(RUN, invite()),
        &bench(),
        air.clone(),
        clock,
        false,
        &temp_dir("c2dry"),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    for n in ["wio1", "heltec", "wio2"] {
        assert_eq!(air.opens(n), 0, "{n}");
    }
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("bench c2: dry run"), "{text}");
    assert!(text.is_ascii());
}

fn compat_bench() -> BenchFile {
    let mut s = String::new();
    for (name, port, role) in [
        ("heltec", "/dev/fake-heltec", compat::MKCOMPANION),
        ("wio1", "/dev/fake-wio1", compat::COMPANION),
        ("wio2", "radio2.lan:7000", compat::REPEATER),
    ] {
        s.push_str(&format!(
            "[[node]]\nname = \"{name}\"\nport = \"{port}\"\nrole = \"{role}\"\n\n"
        ));
    }
    BenchFile::parse(&s).unwrap()
}

fn compat_air() -> FakeAir {
    let air = FakeAir::new();
    air.add_mkcompanion("heltec", FakeSettings::bench(), 0x41);
    air.add_with_key("wio1", FakeSettings::bench(), [0xAB; 32]);
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air
}

fn compat_for(inv: &Invite) -> Compat {
    Compat::new(RUN, inv.secret.clone())
        .with_depots(inv.depots.iter().map(|d| d.0).collect())
        .with_invite_text(inv.to_text())
        .with_under_test_companion()
}

async fn go_compat(air: &FakeAir, tag: &str) -> (Outcome, String) {
    let clock = FakeClock::new();
    let dir = temp_dir(tag);
    let inv = invite();
    let r = drive(
        &clock,
        run(
            &mut compat_for(&inv),
            &compat_bench(),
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

#[tokio::test]
async fn compat_companion_passes_on_a_good_fake() {
    let air = compat_air();
    let (r, notes) = go_compat(&air, "ccompatgood").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    for part in [
        "stock handshake and contact sync see no Meshkeep frame: pass",
        "flood adverts match stock, both ways: pass",
        "channel messages match stock, both ways: pass",
        "direct messages match stock, both ways: pass",
        "path discovery matches stock, both ways: pass",
        "Meshkeep flood from our companion passes the stock repeater: pass",
    ] {
        assert!(notes.contains(part), "{part}\n{notes}");
    }
}

#[tokio::test]
async fn compat_companion_fails_when_a_meshkeep_frame_leaks_to_a_stock_session() {
    let air = compat_air();
    air.leak_meshkeep();
    let (r, notes) = go_compat(&air, "ccompatleak").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("stock handshake and contact sync see no Meshkeep frame"),
        "{why}\n{notes}"
    );
}

#[tokio::test]
async fn compat_companion_dry_run_opens_nothing() {
    let air = compat_air();
    let mut out = Vec::new();
    let clock = FakeClock::new();
    let inv = invite();
    let r = run(
        &mut compat_for(&inv),
        &compat_bench(),
        air.clone(),
        clock,
        false,
        &temp_dir("ccompatdry"),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    for n in ["heltec", "wio1", "wio2"] {
        assert_eq!(air.opens(n), 0, "{n}");
    }
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("bench compat: dry run"), "{text}");
    assert!(text.is_ascii());
}

fn host_depot_bench() -> BenchFile {
    let mut s = String::new();
    for (name, port, role) in [
        ("heltec", "/dev/fake-heltec", rig::MKCOMPANION),
        ("wio1", "/dev/fake-wio1", rig::DEPOT),
        ("wio2", "radio2.lan:7000", rig::REPEATER),
    ] {
        s.push_str(&format!(
            "[[node]]\nname = \"{name}\"\nport = \"{port}\"\nrole = \"{role}\"\n\n"
        ));
    }
    BenchFile::parse(&s).unwrap()
}

fn host_depot_air() -> FakeAir {
    let air = FakeAir::new();
    air.add_mkcompanion("heltec", FakeSettings::bench(), 0x41);
    air.add_with_key("wio1", FakeSettings::bench(), [0xAB; 32]);
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air
}

async fn go_host<S: Scenario>(mut scn: S, air: &FakeAir, tag: &str) -> (Outcome, String) {
    let clock = FakeClock::new();
    let dir = temp_dir(tag);
    let r = drive(
        &clock,
        run(
            &mut scn,
            &host_depot_bench(),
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

#[tokio::test]
async fn c1_passes_with_a_host_depot_observer() {
    let air = host_depot_air();
    let (r, notes) = go_host(C1::new(RUN, invite()), &air, "c1host").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(
        notes.contains("depot announcement heard by the observer: pass"),
        "{notes}"
    );
    assert!(notes.contains("announcement packet(s)"), "{notes}");
}

#[tokio::test]
async fn c2_passes_with_a_host_depot_observer() {
    let air = host_depot_air();
    let (r, notes) = go_host(C2::new(RUN, invite()), &air, "c2host").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(notes.contains("announced on air once: pass"), "{notes}");
}

#[tokio::test]
async fn c1_fails_with_a_host_depot_when_announcements_are_dropped() {
    let air = host_depot_air();
    air.drop_announcements();
    let (r, notes) = go_host(C1::new(RUN, invite()), &air, "c1hostdrop").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("no Stored state") || why.contains("depot announcement heard by the observer"),
        "{why}\n{notes}"
    );
}

#[tokio::test]
async fn c2_fails_when_the_depot_announcement_is_dropped() {
    let air = air();
    air.drop_announcements();
    let (r, notes) = go(C2::new(RUN, invite()), &air, "c2drop").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("exactly one message announced") || why.contains("no Stored state"),
        "{why}\n{notes}"
    );
}

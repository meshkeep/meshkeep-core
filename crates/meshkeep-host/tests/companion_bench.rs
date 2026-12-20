//! S18 companion bench scenarios on fake radios and a fake clock.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_companion::FakeClock;
use meshkeep_core::api::{Command, FORMAT_2};
use meshkeep_core::{ChannelSecret, DepotId, Invite, channel_hash};
use meshkeep_host::bench::c1::C1;
use meshkeep_host::bench::c2::C2;
use meshkeep_host::bench::c3::{self, C3};
use meshkeep_host::bench::compat::{self, Compat};
use meshkeep_host::bench::fake::{FakeAir, FakeSettings, JournalFault};
use meshkeep_host::bench::rig::LinkSession;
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

/// A directory removed when dropped, so a failed assertion leaves nothing.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        Self(temp_dir(tag))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

async fn go<S: Scenario>(scn: S, air: &FakeAir, tag: &str) -> (Outcome, String) {
    go_clocked(scn, &bench(), air, &FakeClock::new(), tag).await
}

/// One scenario run on `bench` and `air`, on a clock that later runs on the
/// same boards share, as the host clock does on the real bench.
async fn go_clocked<S: Scenario>(
    mut scn: S,
    bench: &BenchFile,
    air: &FakeAir,
    clock: &FakeClock,
    tag: &str,
) -> (Outcome, String) {
    let dir = temp_dir(tag);
    let r = drive(
        clock,
        run(
            &mut scn,
            bench,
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
async fn c1_is_not_run_when_the_observer_check_did_not_run() {
    let air = air();
    let (r, notes) = go(C1::new(RUN, invite()), &air, "c1good").await;
    let Outcome::Ran(Verdict::NotRun(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains(
            "depot announcement heard by the observer: no observer companion on this bench"
        ),
        "{why}\n{notes}"
    );
    assert!(
        notes.contains("verdict: NOT RUN: depot announcement heard by the observer"),
        "{notes}"
    );
    assert!(
        notes.contains("journal shows Sent then Stored: pass"),
        "{notes}"
    );
    assert!(
        notes.contains(
            "depot announcement heard by the observer: not run, no observer companion on this bench"
        ),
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
async fn c2_is_not_run_when_the_observer_checks_did_not_run() {
    let air = air();
    let (r, notes) = go(C2::new(RUN, invite()), &air, "c2good").await;
    let Outcome::Ran(Verdict::NotRun(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    for part in ["reset-after-flood", "reset-before-ack"] {
        assert!(
            why.contains(&format!(
                "run {part}: announced on air once: no observer companion on this bench"
            )),
            "{why}\n{notes}"
        );
    }
    assert!(
        notes.contains("verdict: NOT RUN: run reset-after-flood"),
        "{notes}"
    );
    assert!(
        notes.contains("announced on air once: not run, no observer companion on this bench"),
        "{notes}"
    );
}

#[tokio::test]
async fn c2_passes_when_the_reset_before_the_reply_loses_the_flood() {
    // The record is durable but the flood is still in the radio's queue when
    // the reset comes, as on the Heltec and Wio benches (spec issue 339).
    // Never confirmed transmitted, so it floods once more after the reboot.
    let air = air();
    air.delay_mk_air("wio1", 500);
    let (r, notes) = go(C2::new(RUN, invite()), &air, "c2lost").await;
    assert!(
        matches!(r, Outcome::Ran(Verdict::NotRun(ref why)) if why.contains("no observer companion")),
        "{r:?}\n{notes}"
    );
    assert!(
        notes.contains("run reset-before-ack: exactly one message announced: pass"),
        "{notes}"
    );
    assert!(
        notes.contains("run reset-before-ack: exactly one message announced: pass, one message queued, Sent seq"),
        "{notes}"
    );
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
        "direct messages match stock, both ways: pass, flood, empty path",
        "direct messages match stock along the learned path, both ways: pass, route Direct",
        "path discovery matches stock, both ways: pass",
        "Meshkeep flood from our companion passes the stock repeater: pass",
    ] {
        assert!(notes.contains(part), "{part}\n{notes}");
    }
}

#[tokio::test]
async fn compat_companion_resets_both_paths_before_each_flood_direct_message() {
    use meshkeep_host::bench::{CMD_RESET_PATH, CMD_SEND_TXT_MSG};
    let air = compat_air();
    let (r, notes) = go_compat(&air, "ccompatreset").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    for (name, want) in [
        (
            "wio1",
            vec![
                CMD_RESET_PATH,
                CMD_SEND_TXT_MSG,
                CMD_RESET_PATH,
                CMD_SEND_TXT_MSG,
            ],
        ),
        (
            "heltec",
            vec![
                CMD_RESET_PATH,
                CMD_RESET_PATH,
                CMD_SEND_TXT_MSG,
                CMD_SEND_TXT_MSG,
            ],
        ),
    ] {
        let codes: Vec<u8> = air
            .sent(name)
            .iter()
            .filter_map(|f| f.first().copied())
            .filter(|c| *c == CMD_RESET_PATH || *c == CMD_SEND_TXT_MSG)
            .collect();
        assert_eq!(codes, want, "{name}\n{notes}");
        let resets: Vec<usize> = codes
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (*c == CMD_RESET_PATH).then_some(i))
            .collect();
        let sends: Vec<usize> = codes
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (*c == CMD_SEND_TXT_MSG).then_some(i))
            .collect();
        assert_eq!(resets.len(), 2, "{name}\n{notes}");
        assert_eq!(sends.len(), 2, "{name}\n{notes}");
        for (reset, send) in resets.iter().zip(sends.iter()) {
            assert!(
                reset < send,
                "{name}: resets {resets:?}, sends {sends:?}\n{notes}"
            );
        }
    }
}

#[tokio::test]
async fn compat_companion_fails_when_the_companion_floods_on_the_learned_path() {
    let air = compat_air();
    air.flood_on_learned_path();
    let (r, notes) = go_compat(&air, "ccompatflood").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("direct messages match stock along the learned path, both ways"),
        "{why}\n{notes}"
    );
    assert!(
        notes.contains("direct messages match stock, both ways: pass"),
        "{notes}"
    );
    assert!(
        notes.contains("direct messages match stock along the learned path, both ways: FAIL"),
        "{notes}"
    );
}

#[tokio::test]
async fn compat_companion_fails_when_the_contact_path_is_not_reset() {
    let air = compat_air();
    air.ignore_reset_path();
    let (r, notes) = go_compat(&air, "ccompatnoreset").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("direct messages match stock, both ways"),
        "{why}\n{notes}"
    );
}

#[tokio::test]
async fn compat_companion_fails_when_a_direct_message_differs() {
    let air = compat_air();
    air.corrupt_direct();
    let (r, notes) = go_compat(&air, "ccompatdiff").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("direct messages match stock, both ways"),
        "{why}\n{notes}"
    );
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

async fn go_host<S: Scenario>(scn: S, air: &FakeAir, tag: &str) -> (Outcome, String) {
    go_clocked(scn, &host_depot_bench(), air, &FakeClock::new(), tag).await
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
async fn c2_passes_with_a_host_depot_when_the_reset_loses_the_flood() {
    let air = host_depot_air();
    air.delay_mk_air("heltec", 500);
    let (r, notes) = go_host(C2::new(RUN, invite()), &air, "c2hostlost").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(
        notes.contains("run reset-before-ack: announced on air once: pass"),
        "{notes}"
    );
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

// ---------------------------------------------------------------------------
// Guard drift and reconnect checks

async fn go_on<S: Scenario>(
    mut scn: S,
    air: &FakeAir,
    bf: &BenchFile,
    tag: &str,
) -> (Outcome, String) {
    let clock = FakeClock::new();
    let dir = temp_dir(tag);
    let r = drive(
        &clock,
        run(
            &mut scn,
            bf,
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

struct Drift<S> {
    inner: S,
    air: FakeAir,
    node: &'static str,
}

impl<S: Scenario> Scenario for Drift<S> {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn roles(&self) -> &'static [&'static str] {
        self.inner.roles()
    }
    fn channel_roles(&self) -> &'static [&'static str] {
        self.inner.channel_roles()
    }
    fn cli_roles(&self) -> &'static [&'static str] {
        self.inner.cli_roles()
    }
    fn probe_roles(&self) -> &'static [&'static str] {
        self.inner.probe_roles()
    }
    fn admin_roles(&self) -> &'static [&'static str] {
        self.inner.admin_roles()
    }
    fn reboot_roles(&self) -> &'static [&'static str] {
        self.inner.reboot_roles()
    }
    fn meshkeep_roles(&self) -> &'static [&'static str] {
        self.inner.meshkeep_roles()
    }
    fn plan(&self) -> Vec<meshkeep_host::bench::Planned> {
        self.inner.plan()
    }
    async fn run<K: meshkeep_host::bench::Connector, C: meshkeep_host::clock::HostClock>(
        &mut self,
        nodes: &mut meshkeep_host::bench::Nodes<K, C>,
        clock: &C,
    ) -> Verdict {
        self.air.set_settings(
            self.node,
            FakeSettings {
                tx_dbm: 10,
                ..FakeSettings::bench()
            },
        );
        self.inner.run(nodes, clock).await
    }
}

#[tokio::test]
async fn c1_refuses_when_the_companion_drifts_after_the_guard() {
    let air = air();
    let scn = Drift {
        inner: C1::new(RUN, invite()),
        air: air.clone(),
        node: "wio1",
    };
    let (r, notes) = go_on(scn, &air, &bench(), "c1drift").await;
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("TX power 10 dBm"), "{why}\n{notes}");
    assert!(air.transmitted("wio1").is_empty(), "{notes}");
    let codes: Vec<u8> = air.sent("wio1").iter().map(|f| f[0]).collect();
    assert!(
        codes.iter().all(|c| matches!(*c, 1 | 22)),
        "{codes:?}\n{notes}"
    );
}

#[tokio::test]
async fn c2_refuses_when_the_companion_drifts_after_the_guard() {
    let air = air();
    let scn = Drift {
        inner: C2::new(RUN, invite()),
        air: air.clone(),
        node: "wio1",
    };
    let (r, notes) = go_on(scn, &air, &bench(), "c2drift").await;
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("TX power 10 dBm"), "{why}\n{notes}");
    assert!(air.transmitted("wio1").is_empty(), "{notes}");
    let codes: Vec<u8> = air.sent("wio1").iter().map(|f| f[0]).collect();
    assert!(
        codes.iter().all(|c| matches!(*c, 1 | 22)),
        "{codes:?}\n{notes}"
    );
}

#[tokio::test]
async fn compat_companion_refuses_when_the_companion_drifts_after_the_guard() {
    let air = compat_air();
    let inv = invite();
    let scn = Drift {
        inner: compat_for(&inv),
        air: air.clone(),
        node: "heltec",
    };
    let (r, notes) = go_on(scn, &air, &compat_bench(), "ccompatdrift").await;
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("TX power 10 dBm"), "{why}\n{notes}");
    for n in ["heltec", "wio1"] {
        assert!(air.transmitted(n).is_empty(), "{n}\n{notes}");
    }
    let codes: Vec<u8> = air.sent("heltec").iter().map(|f| f[0]).collect();
    assert!(
        codes.iter().all(|c| matches!(*c, 1 | 22)),
        "{codes:?}\n{notes}"
    );
}

struct DriftSession {
    air: FakeAir,
    invite: Invite,
    what: &'static str,
}

impl Scenario for DriftSession {
    fn name(&self) -> &'static str {
        "drift-session"
    }
    fn roles(&self) -> &'static [&'static str] {
        &[rig::MKCOMPANION]
    }
    fn meshkeep_roles(&self) -> &'static [&'static str] {
        &[rig::MKCOMPANION]
    }
    fn plan(&self) -> Vec<meshkeep_host::bench::Planned> {
        Vec::new()
    }
    async fn run<K: meshkeep_host::bench::Connector, C: meshkeep_host::clock::HostClock>(
        &mut self,
        nodes: &mut meshkeep_host::bench::Nodes<K, C>,
        clock: &C,
    ) -> Verdict {
        let mk = nodes.role(rig::MKCOMPANION).unwrap();
        let mut s = match LinkSession::new(nodes, mk, clock.clone()) {
            Ok(s) => s,
            Err(e) => return e.into(),
        };
        if let Err(e) = s.hello().await {
            return Verdict::Inconclusive(format!("HELLO: {e}"));
        }
        if let Err(e) = s.set_clock(RUN).await {
            return Verdict::Inconclusive(format!("SET_CLOCK: {e}"));
        }
        let channel = channel_hash(&self.invite.secret);
        if matches!(self.what, "command" | "command_start") {
            let text = self.invite.to_text();
            if let Err(e) = s.configure_invite(text.as_bytes()).await {
                return Verdict::Inconclusive(format!("join: {e}"));
            }
        }
        // Move the radio off the bench settings after the session is open.
        self.air.set_settings(
            "heltec",
            FakeSettings {
                tx_dbm: 10,
                ..FakeSettings::bench()
            },
        );
        let mut reference = [0u8; 12];
        reference[0] = 0x5a;
        let text = "guard drift";
        let send = Command::Send {
            channel: Some(channel),
            reference,
            text,
        }
        .encode(FORMAT_2)
        .unwrap();
        let err = match self.what {
            "command" => s.command(&send).await.err(),
            "command_start" => s.command_start_only(&send).await.err(),
            "stock" => s.stock_exchange(&[7, 1], 0).await.err(),
            "reboot" => s
                .send_frame(&[19, b'r', b'e', b'b', b'o', b'o', b't'])
                .await
                .err(),
            _ => unreachable!(),
        };
        drop(s);
        let Some(e) = err else {
            return Verdict::Fail(format!("{} send was not refused", self.what));
        };
        if !e.contains("TX power 10 dBm") {
            return Verdict::Fail(format!("wrong refusal: {e}"));
        }
        if !self.air.transmitted("heltec").is_empty() {
            return Verdict::Fail(format!("{} sent packets after drift", self.what));
        }
        let bad = match self.what {
            "command" | "command_start" => self.air.sent("heltec").iter().any(|f| {
                f.len() >= 2
                    && f[0] == meshkeep_core::proto::CMD_MESHKEEP
                    && f[1] == meshkeep_core::proto::OP_COMMAND
            }),
            "stock" => self
                .air
                .sent("heltec")
                .iter()
                .any(|f| f.first() == Some(&7)),
            "reboot" => self
                .air
                .sent("heltec")
                .iter()
                .any(|f| f.first() == Some(&19)),
            _ => false,
        };
        if bad {
            return Verdict::Fail(format!("{} frame reached the fake", self.what));
        }
        Verdict::Pass
    }
}

#[tokio::test]
async fn link_session_rereads_settings_before_every_transmitting_send() {
    let single = BenchFile::parse(
        "[[node]]\nname = \"heltec\"\nport = \"/dev/fake-heltec\"\nrole = \"mkcompanion\"\n",
    )
    .unwrap();
    for what in ["command", "command_start", "stock", "reboot"] {
        let air = FakeAir::new();
        air.add_mkcompanion("heltec", FakeSettings::bench(), 0x41);
        let scn = DriftSession {
            air: air.clone(),
            invite: invite(),
            what,
        };
        let (r, notes) = go_on(scn, &air, &single, &format!("drifts-{what}")).await;
        assert_eq!(r, Outcome::Ran(Verdict::Pass), "{what}: {notes}");
    }
}

#[tokio::test]
async fn c2_refuses_to_reconnect_after_reset_off_the_bench_settings() {
    let air = air();
    air.set_settings_on_reboot(
        "wio1",
        FakeSettings {
            tx_dbm: 10,
            ..FakeSettings::bench()
        },
    );
    let (r, notes) = go(C2::new(RUN, invite()), &air, "c2reconnect").await;
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("TX power 10 dBm"), "{why}\n{notes}");
    let sent = air.sent("wio1");
    let reboot_pos = sent
        .iter()
        .position(|f| f.first() == Some(&19))
        .expect("reboot frame");
    let after: Vec<u8> = sent[reboot_pos + 1..].iter().map(|f| f[0]).collect();
    assert!(!after.is_empty(), "{notes}");
    assert!(
        after.iter().all(|c| matches!(*c, 1 | 22)),
        "frames after reset: {after:?}\n{notes}"
    );
}

// Spec #343: runs repeated on the same boards without reflashing, on one
// host clock. Each run builds a new host depot; the companion keeps its
// member state from the run before.

#[tokio::test]
async fn c1_repeated_passes_with_a_host_depot() {
    let air = host_depot_air();
    let clock = FakeClock::new();
    let data = Scratch::new("c1hostrepdata");
    for k in 0..3u32 {
        let (r, notes) = go_clocked(
            C1::new(RUN + 100 * k, invite()).with_host_depot_dir(data.0.clone()),
            &host_depot_bench(),
            &air,
            &clock,
            "c1hostrep",
        )
        .await;
        assert_eq!(r, Outcome::Ran(Verdict::Pass), "run {k}\n{notes}");
    }
}

#[tokio::test]
async fn c1_after_c2_passes_with_a_host_depot() {
    let air = host_depot_air();
    let clock = FakeClock::new();
    let bench = host_depot_bench();
    let data = Scratch::new("c2hostrepdata");
    let (r, notes) = go_clocked(
        C2::new(RUN, invite()).with_host_depot_dir(data.0.clone()),
        &bench,
        &air,
        &clock,
        "c2hostrep",
    )
    .await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    let (r, notes) = go_clocked(
        C1::new(RUN + 300, invite()).with_host_depot_dir(data.0.clone()),
        &bench,
        &air,
        &clock,
        "c1hostrep2",
    )
    .await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
}

#[tokio::test]
async fn c1_repeated_runs_with_a_cli_depot() {
    let air = air();
    let clock = FakeClock::new();
    for k in 0..3u32 {
        let (r, notes) = go_clocked(
            C1::new(RUN + 100 * k, invite()),
            &bench(),
            &air,
            &clock,
            "c1rep",
        )
        .await;
        assert!(
            matches!(r, Outcome::Ran(Verdict::NotRun(ref why)) if why.contains("observer")),
            "run {k}: {r:?}\n{notes}"
        );
        assert!(
            notes.contains("journal shows Sent then Stored: pass"),
            "{notes}"
        );
    }
}

#[tokio::test]
async fn c2_repeated_runs_with_a_cli_depot() {
    let air = air();
    let clock = FakeClock::new();
    for k in 0..5u32 {
        let (r, notes) = go_clocked(
            C2::new(RUN + 300 * k, invite()),
            &bench(),
            &air,
            &clock,
            "c2rep",
        )
        .await;
        assert!(
            matches!(r, Outcome::Ran(Verdict::NotRun(ref why)) if why.contains("observer")),
            "run {k}: {r:?}\n{notes}"
        );
        assert!(
            notes.contains("run reset-before-ack: exactly one message announced: pass"),
            "{notes}"
        );
    }
}

#[tokio::test]
async fn host_depot_state_is_keyed_by_channel_as_well_as_depot_id() {
    let data = Scratch::new("hostkeyed");
    let a = rig::open_host_depot(Some(&data.0), SECRET, DEPOT, RUN).unwrap();
    let b = rig::open_host_depot(Some(&data.0), [0x6b; 16], DEPOT, RUN).unwrap();
    drop((a, b));
    let dirs: Vec<_> = fs::read_dir(&data.0).unwrap().collect();
    assert_eq!(dirs.len(), 2, "one directory per channel: {dirs:?}");
}

#[test]
fn host_depot_without_a_data_directory_cleans_up_after_itself() {
    // A depot ID no other test uses, so the count is this test's alone.
    let id = DepotId([0x99; 4]);
    let mine = || {
        fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("mkhost-depot-") && n.ends_with("-99999999")
            })
            .count()
    };
    assert_eq!(mine(), 0);
    let h = rig::open_host_depot(None, SECRET, id, RUN).unwrap();
    assert_eq!(mine(), 1);
    drop(h);
    assert_eq!(mine(), 0, "the run's directory is removed");
}

// ---------------------------------------------------------------------------
// c3: companion journal reset trial

fn c3_bench() -> BenchFile {
    BenchFile::parse(
        "[[node]]\nname = \"wio1\"\nport = \"/dev/fake-wio1\"\nrole = \"mkcompanion\"\n",
    )
    .unwrap()
}

fn c3_air() -> FakeAir {
    let air = FakeAir::new();
    air.add_mkcompanion("wio1", FakeSettings::bench(), 0x41);
    air
}

async fn go_c3_scn(air: &FakeAir, mut scn: C3, tag: &str) -> (Outcome, String) {
    let clock = FakeClock::new();
    let dir = temp_dir(tag);
    let r = drive(
        &clock,
        run(
            &mut scn,
            &c3_bench(),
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

async fn go_c3(air: &FakeAir, tag: &str) -> (Outcome, String) {
    go_c3_scn(air, C3::new(RUN, invite()), tag).await
}

#[tokio::test]
async fn c3_passes_on_a_good_fake_and_records_pushed_events() {
    let air = c3_air();
    let (r, notes) = go_c3(&air, "c3good").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(
        notes.contains(&format!(
            "companion pushed {} events (seq 1..60)",
            c3::STREAM_COMMANDS * 3
        )),
        "{notes}"
    );
    assert!(
        notes.contains("journal after reset: pass, same journal"),
        "{notes}"
    );
    assert!(
        notes.contains("60 pushed events present in order from cursor 1 to 61"),
        "{notes}"
    );
    assert!(notes.contains("no faults after reset: pass"), "{notes}");
}

#[tokio::test]
async fn c3_fails_when_the_reset_loses_pushed_events() {
    let air = c3_air();
    air.fault_journal_on_reboot("wio1", JournalFault::LoseEvents(2));
    let (r, notes) = go_c3(&air, "c3lost").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("lost after reset"), "{why}\n{notes}");
    assert!(
        why.contains("last pushed event at seq 60 lost after reset"),
        "{why}\n{notes}"
    );
    assert!(notes.contains("journal after reset: FAIL"), "{notes}");
}

#[tokio::test]
async fn c3_fails_when_a_sequence_number_is_reused_under_one_journal() {
    let air = c3_air();
    air.fault_journal_on_reboot(
        "wio1",
        JournalFault::ReuseSequences {
            drop: 1000,
            add: 10,
        },
    );
    let (r, notes) = go_c3(&air, "c3reuse").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("sequence number 1 reused under journal"),
        "{why}\n{notes}"
    );
    assert!(
        why.contains("pushed event differs from the journal event"),
        "{why}\n{notes}"
    );
    assert!(notes.contains("companion pushed 60 events"), "{notes}");
}

#[tokio::test]
async fn c3_allows_and_reports_a_gap_with_a_new_journal_id() {
    let air = c3_air();
    air.fault_journal_on_reboot("wio1", JournalFault::NewJournal);
    let (r, notes) = go_c3(&air, "c3newid").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(notes.contains("new journal ID"), "{notes}");
    assert!(
        notes.contains("GAP for old cursor") && notes.contains("reported, allowed"),
        "{notes}"
    );
}

#[tokio::test]
async fn c3_dry_run_opens_nothing() {
    let air = c3_air();
    let mut out = Vec::new();
    let clock = FakeClock::new();
    let r = run(
        &mut C3::new(RUN, invite()),
        &c3_bench(),
        air.clone(),
        clock,
        false,
        &temp_dir("c3dry"),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    assert_eq!(air.opens("wio1"), 0);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("bench c3: dry run"), "{text}");
    assert!(text.is_ascii());
}

#[tokio::test]
async fn c3_fails_when_next_sequence_goes_backwards_after_reset() {
    let air = c3_air();
    air.fault_journal_on_reboot("wio1", JournalFault::LoseEvents(1000));
    let (r, notes) = go_c3(&air, "c3back").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("went backwards from 1 to 0"), "{why}\n{notes}");
    assert!(notes.contains("journal after reset: FAIL"), "{notes}");
}

#[tokio::test]
async fn c3_fails_on_faults_or_last_error_after_reset() {
    let air = c3_air();
    air.set_status_faults("wio1", 0x01, -7);
    let (r, notes) = go_c3(&air, "c3faults").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("no faults after reset: faults 0x01, last error -7"),
        "{why}\n{notes}"
    );
    assert!(notes.contains("journal after reset: pass"), "{notes}");
}

#[tokio::test]
async fn c3_rts_reset_uses_seeded_offset_mid_stream_on_a_fake_serial_line() {
    let air = c3_air();
    air.enable_rts_line("wio1");
    let seed = 20_261_219u64;
    let offset = c3::seeded_offset_ms(seed);
    let (r, notes) = go_c3_scn(&air, C3::new(RUN, invite()).with_rts_seed(seed), "c3rts").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    let head =
        format!("reset: hardware serial RTS seed {seed}, offset {offset} ms into the stream");
    assert!(notes.contains(&head), "{notes}");
    assert!(
        notes.find(&head).unwrap() < notes.find("starting cursor").unwrap(),
        "{notes}"
    );
    assert!(notes.contains("hardware RTS stream sent"), "{notes}");
    assert!(!notes.contains("companion pushed 0 events"), "{notes}");
    assert!(
        notes.contains("hardware RTS reset over the serial line after"),
        "{notes}"
    );
    assert_eq!(air.rts_resets("wio1"), 1);
    // The reset fires at the seeded offset on the injected clock, within one pump step.
    let tail = notes
        .split("hardware RTS reset over the serial line after ")
        .nth(1)
        .unwrap_or_else(|| panic!("{notes}"));
    let elapsed: u64 = tail.split(" ms").next().unwrap().parse().unwrap();
    assert!(
        (offset..=offset + 20).contains(&elapsed),
        "reset after {elapsed} ms, seeded offset {offset} ms\n{notes}"
    );
    assert!(
        air.sent("wio1").iter().all(|f| f.first() != Some(&19)),
        "no CMD_REBOOT on the RTS path"
    );
    assert!(
        notes.contains("journal after reset: pass, same journal"),
        "{notes}"
    );
}

#[tokio::test]
async fn c3_rts_reset_reports_lost_events() {
    let air = c3_air();
    air.enable_rts_line("wio1");
    air.fault_journal_on_reboot("wio1", JournalFault::LoseEvents(2));
    let (r, notes) = go_c3_scn(
        &air,
        C3::new(RUN, invite()).with_rts_seed(20_261_219),
        "c3rtslost",
    )
    .await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("lost after reset"), "{why}\n{notes}");
    assert_eq!(air.rts_resets("wio1"), 1);
}

#[tokio::test]
async fn c3_rts_reset_inside_a_command_checks_the_events_already_pushed() {
    // Each pushed frame takes 100 ms, so a command lasts 300 ms and the seeded reset (1877 ms
    // for this seed) lands inside the sixth, after two of its three events arrived. The
    // reset then loses all three journal records, including the two the harness received.
    let air = c3_air();
    air.enable_rts_line("wio1");
    air.push_gap_ms("wio1", 100);
    air.fault_journal_on_reboot("wio1", JournalFault::LoseEvents(3));
    let (r, notes) = go_c3_scn(
        &air,
        C3::new(RUN, invite()).with_rts_seed(20_261_219),
        "c3rtsmid",
    )
    .await;
    assert!(notes.contains("companion pushed 17 events"), "{notes}");
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("lost after reset"), "{why}\n{notes}");
    assert_eq!(air.rts_resets("wio1"), 1);
}

#[tokio::test]
async fn c3_rts_reset_inside_a_command_passes_when_nothing_is_lost() {
    let air = c3_air();
    air.enable_rts_line("wio1");
    air.push_gap_ms("wio1", 100);
    let (r, notes) = go_c3_scn(
        &air,
        C3::new(RUN, invite()).with_rts_seed(20_261_219),
        "c3rtsmidok",
    )
    .await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(notes.contains("companion pushed 17 events"), "{notes}");
}

#[tokio::test]
async fn c3_rts_pulse_that_does_not_reset_is_inconclusive() {
    let air = c3_air();
    air.enable_rts_line("wio1");
    air.make_rts_inert("wio1");
    let (r, notes) = go_c3_scn(
        &air,
        C3::new(RUN, invite()).with_rts_seed(20_261_219),
        "c3rtsinert",
    )
    .await;
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(why.contains("radio did not reset"), "{why}\n{notes}");
    assert_eq!(air.rts_resets("wio1"), 0);
}

#[tokio::test]
async fn c3_rts_seed_on_a_native_usb_cdc_port_is_not_run_before_the_stream() {
    let air = c3_air();
    air.enable_native_usb_cdc("wio1");
    let seed = 20_261_219u64;
    let (r, notes) = go_c3_scn(
        &air,
        C3::new(RUN, invite()).with_rts_seed(seed),
        "c3nativeusb",
    )
    .await;
    let Outcome::Ran(Verdict::NotRun(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert_eq!(why, c3::RTS_UNAVAILABLE, "{notes}");
    let line = "RTS reset not available on this port, use CMD_REBOOT";
    assert!(notes.contains(line), "{notes}");
    assert!(
        notes.find(line).unwrap() < notes.find("verdict:").unwrap(),
        "{notes}"
    );
    assert!(!notes.contains("starting cursor"), "{notes}");
    assert!(!notes.contains("ReportState"), "{notes}");
    assert_eq!(air.rts_resets("wio1"), 0);
    assert!(air.sent("wio1").iter().all(|f| f.first() != Some(&19)));
}

#[tokio::test]
async fn c3_rts_seed_falls_back_to_cmd_reboot_without_a_serial_line() {
    let air = c3_air();
    let seed = 20_261_219u64;
    let offset = c3::seeded_offset_ms(seed);
    let (r, notes) = go_c3_scn(
        &air,
        C3::new(RUN, invite()).with_rts_seed(seed),
        "c3rtsfallback",
    )
    .await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(
        notes.contains(&format!(
            "reset: hardware serial RTS seed {seed}, offset {offset} ms requested"
        )),
        "{notes}"
    );
    assert!(
        notes.contains("no serial line; using CMD_REBOOT after the stream"),
        "{notes}"
    );
    assert!(
        notes.contains("sent 20 ReportState commands, companion pushed 60 events"),
        "{notes}"
    );
    assert_eq!(air.rts_resets("wio1"), 0);
    assert!(air.sent("wio1").iter().any(|f| f.first() == Some(&19)));
}

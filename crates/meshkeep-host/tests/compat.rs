//! The compatibility scenario on fake radios and a fake clock. No hardware, no real waits.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_companion::FakeClock;
use meshkeep_core::ChannelSecret;
use meshkeep_host::bench::compat::{self, Compat};
use meshkeep_host::bench::fake::{FakeAir, FakeSettings};
use meshkeep_host::bench::{BenchFile, Connector, Nodes, Outcome, Planned, Scenario, Verdict, run};
use meshkeep_host::clock::HostClock;

const INVITE: [u8; 16] = [0x5a; 16];

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "mkcompat-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&d);
    d
}

async fn drive<F: Future>(clock: &FakeClock, f: F) -> F::Output {
    tokio::pin!(f);
    for _ in 0..2_000_000 {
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
        ("wio1", "/dev/fake-wio1", compat::COMPANION),
        ("wio2", "radio2.lan:7000", compat::REPEATER),
        ("heltec", "/dev/fake-heltec", compat::DEPOT),
    ] {
        s.push_str(&format!(
            "[[node]]\nname = \"{name}\"\nport = \"{port}\"\nrole = \"{role}\"\n\n"
        ));
    }
    BenchFile::parse(&s).unwrap()
}

/// Companion `wio1`, stock repeater `wio2`, depot `heltec`.
fn air(depot_repeat: bool, depot_secret: Option<[u8; 16]>) -> FakeAir {
    let air = FakeAir::new();
    air.add("wio1", FakeSettings::bench());
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air.add_cli(
        "heltec",
        FakeSettings::bench(),
        0x32,
        depot_repeat,
        depot_secret,
    );
    air
}

async fn go(air: &FakeAir, tag: &str) -> (Outcome, String) {
    let clock = FakeClock::new();
    let dir = temp_dir(tag);
    let r = drive(
        &clock,
        run(
            &mut Compat::new(1_765_929_600, ChannelSecret(INVITE)),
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
async fn passes_with_a_depot_that_repeats() {
    let air = air(true, Some(INVITE));
    let (r, notes) = go(&air, "pass").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    for part in [
        "stock repeater flood advert heard: pass",
        "depot flood advert matches stock: pass",
        "stock repeater relays the depot advert: pass",
        "companion accepts the depot advert: pass",
        "zero-hop adverts match stock: pass",
        "repeaters list each other as neighbours: pass",
        "depot relay of the flood advert equals stock: pass",
        "depot relay of the channel text equals stock: pass",
        "both repeaters count the companion's packets: pass",
        "trace through the stock repeater: pass",
        "trace through the depot: pass",
        "depot announces: pass",
        "stock repeater forwards a depot announcement: pass",
    ] {
        assert!(notes.contains(part), "{part}\n{notes}");
    }
    assert!(!notes.contains("not run"), "{notes}");
    // Only the two adverts a repeater sends, each way, and nothing else, ever reached the CLIs.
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
                    "advert",
                    "advert.zerohop"
                ]
                .contains(&l.as_str()),
                "{n}: {l}"
            );
        }
    }
}

#[tokio::test]
async fn a_depot_that_does_not_repeat_skips_the_relay_and_trace_checks() {
    let air = air(false, Some(INVITE));
    let (r, notes) = go(&air, "norepeat").await;
    assert_eq!(r, Outcome::Ran(Verdict::Pass), "{notes}");
    assert!(
        notes.contains(
            "depot relay of the flood advert equals stock: not run, depot has repeat off"
        ),
        "{notes}"
    );
    assert!(
        notes.contains("trace through the depot: not run"),
        "{notes}"
    );
    assert!(
        notes.contains("trace through the stock repeater: pass"),
        "{notes}"
    );
    assert!(notes.contains("not run: "), "{notes}");
    assert!(
        notes.contains("stock repeater forwards a depot announcement: pass"),
        "{notes}"
    );
}

#[tokio::test]
async fn a_depot_relay_that_differs_from_the_stock_relay_fails() {
    let air = air(true, Some(INVITE));
    air.corrupt_relays("heltec");
    let (r, notes) = go(&air, "corrupt").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("depot relay of the channel text equals stock: payload"),
        "{why}"
    );
}

#[tokio::test]
async fn a_depot_that_never_announces_fails() {
    // Provisioned for another channel: it admits nothing and announces nothing.
    let air = air(true, Some([0x11; 16]));
    let (r, notes) = go(&air, "silent").await;
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("depot announces: no announcement heard"),
        "{why}"
    );
}

#[tokio::test]
async fn nothing_transmits_when_a_cli_node_is_off_the_bench_settings() {
    let air = air(true, Some(INVITE));
    air.set_settings(
        "heltec",
        FakeSettings {
            tx_dbm: 10,
            ..FakeSettings::bench()
        },
    );
    let (r, notes) = go(&air, "off").await;
    assert!(
        matches!(&r, Outcome::Refused(x) if x.to_string().contains("heltec: TX power 10 dBm")),
        "{r:?}\n{notes}"
    );
    for n in ["wio2", "heltec"] {
        assert!(
            !air.cli_lines(n).iter().any(|l| l.starts_with("advert")),
            "{n}"
        );
        assert!(air.transmitted(n).is_empty(), "{n}");
    }
    assert!(air.transmitted("wio1").is_empty());
}

#[tokio::test]
async fn equal_path_hashes_are_inconclusive() {
    let air = FakeAir::new();
    air.add("wio1", FakeSettings::bench());
    air.add_cli("wio2", FakeSettings::bench(), 0x21, true, None);
    air.add_cli("heltec", FakeSettings::bench(), 0x21, true, Some(INVITE));
    let (r, _) = go(&air, "samehash").await;
    assert!(
        matches!(r, Outcome::Ran(Verdict::Inconclusive(ref w)) if w.contains("first key byte")),
        "{r:?}"
    );
    assert!(air.transmitted("wio2").is_empty());
}

#[tokio::test]
async fn a_stock_repeater_with_repeat_off_is_inconclusive() {
    let air = FakeAir::new();
    air.add("wio1", FakeSettings::bench());
    air.add_cli("wio2", FakeSettings::bench(), 0x21, false, None);
    air.add_cli("heltec", FakeSettings::bench(), 0x32, true, Some(INVITE));
    let (r, _) = go(&air, "reproff").await;
    assert!(
        matches!(r, Outcome::Ran(Verdict::Inconclusive(ref w)) if w.contains("repeat off")),
        "{r:?}"
    );
}

#[tokio::test]
async fn the_dry_run_opens_nothing_and_lists_the_plan() {
    let air = air(true, Some(INVITE));
    let mut out = Vec::new();
    let r = run(
        &mut Compat::new(7, ChannelSecret(INVITE)),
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
    for n in ["wio1", "wio2", "heltec"] {
        assert_eq!(air.opens(n), 0);
    }
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("node wio2 (repeater) on radio2.lan:7000"),
        "{text}"
    );
    assert!(text.contains("CLI advert.zerohop"), "{text}");
    assert!(text.contains("flood GRP_DATA record"), "{text}");
    assert!(text.is_ascii());
}

/// Sends one advert from the depot, moves it off the bench settings, then tries again.
struct Probe(FakeAir);

impl Scenario for Probe {
    fn name(&self) -> &'static str {
        "probe"
    }
    fn roles(&self) -> &'static [&'static str] {
        &[compat::DEPOT]
    }
    fn cli_roles(&self) -> &'static [&'static str] {
        &[compat::DEPOT]
    }
    fn plan(&self) -> Vec<Planned> {
        Vec::new()
    }
    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        _clock: &C,
    ) -> Verdict {
        let d = nodes.role(compat::DEPOT).unwrap();
        assert!(nodes.cli_transmit(d, "advert").await.is_ok());
        // Lines that change or move the radio never reach it, armed or not.
        for l in [
            "set tx 22",
            "tempradio 869.6 62.5 8 8 10",
            "set repeat on",
            "reboot",
        ] {
            assert!(nodes.cli(d, l).await.is_err(), "{l}");
        }
        self.0.set_settings(
            "heltec",
            FakeSettings {
                freq_khz: 869_618,
                ..FakeSettings::bench()
            },
        );
        let e = nodes.cli_transmit(d, "advert").await.unwrap_err();
        assert!(e.to_string().contains("frequency 869618 kHz"), "{e}");
        // The guard stays down for the rest of the run.
        assert!(nodes.cli(d, "advert").await.is_err());
        Verdict::Pass
    }
}

#[tokio::test]
async fn a_cli_transmit_rereads_the_settings_first() {
    let air = FakeAir::new();
    air.add_cli("heltec", FakeSettings::bench(), 0x32, false, None);
    let bench =
        BenchFile::parse("[[node]]\nname = \"heltec\"\nport = \"/dev/fake\"\nrole = \"depot\"\n")
            .unwrap();
    let clock = FakeClock::new();
    let dir = temp_dir("probe");
    let r = drive(
        &clock,
        run(
            &mut Probe(air.clone()),
            &bench,
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut Vec::new(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::Ran(Verdict::Pass));
    assert_eq!(air.transmitted("heltec").len(), 1);
    let lines = air.cli_lines("heltec");
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == "advert").count(),
        1,
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("set") || l == "reboot" || l.starts_with("tempradio"))
    );
    let _ = fs::remove_dir_all(&dir);
}

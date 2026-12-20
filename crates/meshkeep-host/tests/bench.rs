//! Bench harness tests: fake radios on a fake channel, a fake clock, a temp directory.
//! No hardware, no real waits.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use meshkeep_companion::codes::cmd;
use meshkeep_companion::{Event, FakeClock, SelfInfo};
use meshkeep_host::bench::b4::{self, B4};
use meshkeep_host::bench::fake::{FakeAir, FakeSettings};
use meshkeep_host::bench::{
    BENCH, BenchFile, Connector, Nodes, Outcome, Planned, Refusal, Scenario, Verdict, airtime_cs,
    airtime_us, command_allowed, guard, run,
};
use meshkeep_host::clock::HostClock;

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "mkbench-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&d);
    d
}

/// Polls `f`, advancing the fake clock 10 ms whenever it is waiting.
async fn drive<F: Future>(clock: &FakeClock, f: F) -> F::Output {
    tokio::pin!(f);
    for _ in 0..1_000_000 {
        tokio::select! {
            biased;
            r = &mut f => return r,
            _ = tokio::task::yield_now() => clock.advance(10),
        }
    }
    panic!("run did not finish in 10000 fake seconds");
}

fn bench_file(nodes: &[(&str, &str)]) -> BenchFile {
    let mut s = String::new();
    for (name, role) in nodes {
        s.push_str(&format!(
            "[[node]]\nname = \"{name}\"\nport = \"/dev/fake-{name}\"\nrole = \"{role}\"\n\n"
        ));
    }
    BenchFile::parse(&s).unwrap()
}

fn self_info(freq_khz: u32, tx: i8) -> SelfInfo {
    SelfInfo {
        adv_type: 1,
        tx_power_dbm: tx,
        max_tx_power_dbm: 22,
        public_key: [0; 32],
        lat_micro: 0,
        lon_micro: 0,
        multi_acks: 0,
        advert_loc_policy: 0,
        telemetry_modes: 0,
        manual_add_contacts: 0,
        freq_khz,
        bw_hz: 62_500,
        sf: 8,
        cr: 8,
        name: "n".into(),
    }
}

/// A flood `GRP_DATA` with an arbitrary payload: header 0x19, path_len 0.
const RAW: [u8; 42] = {
    let mut r = [0x5a; 42];
    r[0] = 0x19;
    r[1] = 0x00;
    r
};

/// Sends one packet from `a` and passes when `b` logs it.
struct Dummy;

impl Scenario for Dummy {
    fn name(&self) -> &'static str {
        "dummy"
    }
    fn roles(&self) -> &'static [&'static str] {
        &["a", "b"]
    }
    fn plan(&self) -> Vec<Planned> {
        vec![Planned {
            role: "a",
            what: "one packet".into(),
            raw: RAW.to_vec(),
        }]
    }
    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        _clock: &C,
    ) -> Verdict {
        let a = nodes.role("a").unwrap();
        let b = nodes.role("b").unwrap();
        if let Err(e) = nodes.send_raw(a, &RAW).await {
            return e.into();
        }
        match nodes
            .wait_event(b, 5_000, |e| matches!(e, Event::RxLog { .. }))
            .await
        {
            Ok(Some(Event::RxLog { raw, .. })) if raw == RAW => Verdict::Pass,
            Ok(_) => Verdict::Fail("b heard nothing".into()),
            Err(e) => e.into(),
        }
    }
}

#[test]
fn airtime_matches_the_spec() {
    assert_eq!(airtime_cs(airtime_us(149)), 143);
    assert_eq!(airtime_cs(airtime_us(250)), 225);
}

#[tokio::test]
async fn sent_counter_counts_every_transmitting_command() {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use meshkeep_companion::Transport;
    use meshkeep_companion::codes::resp;
    use meshkeep_host::bench::{
        CMD_ADD_UPDATE_CONTACT, CMD_SEND_TXT_MSG, Log, NodeSpec, Recorder, Scope,
    };

    async fn exchange<T: Transport>(rec: &mut T, frame: &[u8]) -> Vec<u8> {
        rec.send(frame).await.unwrap();
        rec.recv().await.unwrap()
    }

    let air = FakeAir::new();
    air.add("a", FakeSettings::bench());
    let clock = FakeClock::new();
    let spec = NodeSpec {
        name: "a".into(),
        port: "/dev/fake-a".into(),
        role: "companion".into(),
    };
    let mut connector = air.clone();
    let link = Connector::open(&mut connector, &spec).await.unwrap();
    let log = Arc::new(Mutex::new(Log::default()));
    let mut rec = Recorder::new(
        link,
        0,
        log.clone(),
        Arc::new(AtomicBool::new(true)),
        Scope {
            may_set_channel: true,
            may_admin: true,
            may_reboot: false,
            may_meshkeep: false,
        },
        clock,
    );

    // A channel and a contact so every transmit command succeeds.
    let mut set_channel = vec![0u8; 50];
    set_channel[0] = cmd::SET_CHANNEL;
    set_channel[2..6].copy_from_slice(b"test");
    set_channel[34..].copy_from_slice(&[7u8; 16]);
    assert_eq!(exchange(&mut rec, &set_channel).await[0], resp::OK);
    let mut contact = vec![0u8; 136];
    contact[0] = CMD_ADD_UPDATE_CONTACT;
    contact[1..33].copy_from_slice(&[0xCD; 32]);
    contact[35] = 0xff;
    contact[100..103].copy_from_slice(b"obs");
    assert_eq!(exchange(&mut rec, &contact).await[0], resp::OK);
    assert_eq!(
        exchange(&mut rec, &[cmd::DEVICE_QUERY, 3]).await[0],
        resp::DEVICE_INFO
    );

    assert_eq!(
        exchange(&mut rec, &[cmd::SEND_SELF_ADVERT, 1]).await[0],
        resp::OK
    );
    let mut msg = vec![cmd::SEND_CHANNEL_TXT_MSG, 0, 0];
    msg.extend_from_slice(&1_766_000_000u32.to_le_bytes());
    msg.extend_from_slice(b"hello");
    assert_eq!(exchange(&mut rec, &msg).await[0], resp::OK);
    let mut dm = vec![CMD_SEND_TXT_MSG, 0, 0];
    dm.extend_from_slice(&1_766_000_000u32.to_le_bytes());
    dm.extend_from_slice(&[0xCD; 6]);
    dm.extend_from_slice(b"hi");
    assert_eq!(exchange(&mut rec, &dm).await[0], resp::SENT);
    let mut trace = vec![cmd::SEND_TRACE_PATH];
    trace.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    trace.extend_from_slice(&0x9abc_def0u32.to_le_bytes());
    trace.push(0);
    trace.push(0x21);
    assert_eq!(exchange(&mut rec, &trace).await[0], resp::SENT);
    let mut raw = vec![cmd::SEND_RAW_PACKET, 0];
    raw.extend_from_slice(&RAW);
    assert_eq!(exchange(&mut rec, &raw).await[0], resp::OK);

    let airtime = log.lock().unwrap().airtime[0];
    assert_eq!(airtime.sent, 5);
    assert_eq!(
        airtime.sent_us,
        airtime_us(RAW.len()) + airtime_us(trace.len() + 1),
        "{airtime:?}"
    );
}

#[test]
fn guard_takes_only_the_exact_bench_frequency() {
    assert_eq!(BENCH.freq_khz, 869_462);
    assert_eq!(guard(true, &[("n", &self_info(869_462, -9))]), Ok(()));
    for f in [869_461, 869_463, 869_618] {
        assert!(guard(true, &[("n", &self_info(f, -9))]).is_err(), "{f}");
    }
}

#[test]
fn guard_refuses_more_than_minimum_power_and_other_modulation() {
    let r = guard(true, &[("n", &self_info(869_462, -8))]);
    assert!(matches!(r, Err(Refusal::Settings(ref l)) if l[0].contains("TX power")));
    let mut me = self_info(869_462, -9);
    me.sf = 9;
    me.bw_hz = 125_000;
    me.cr = 5;
    let Err(Refusal::Settings(lines)) = guard(true, &[("n", &me)]) else {
        panic!()
    };
    assert_eq!(lines.len(), 3);
}

#[test]
fn guard_refuses_without_transmit() {
    assert_eq!(
        guard(false, &[("n", &self_info(869_462, -9))]),
        Err(Refusal::NoTransmit)
    );
}

#[test]
fn only_the_commands_the_harness_uses_pass() {
    use meshkeep_host::bench::Scope;
    let reads = [
        cmd::APP_START,
        cmd::DEVICE_QUERY,
        cmd::SYNC_NEXT_MESSAGE,
        cmd::GET_CHANNEL,
        meshkeep_host::bench::CMD_GET_CONTACTS,
    ];
    let sends = [
        cmd::SEND_RAW_PACKET,
        cmd::SEND_SELF_ADVERT,
        cmd::SEND_CHANNEL_TXT_MSG,
        cmd::SEND_TRACE_PATH,
    ];
    let admin = [
        meshkeep_host::bench::CMD_SEND_TXT_MSG,
        meshkeep_host::bench::CMD_ADD_UPDATE_CONTACT,
        meshkeep_host::bench::CMD_SET_ADVERT_NAME,
        meshkeep_host::bench::CMD_RESET_PATH,
    ];
    let reboot = [meshkeep_host::bench::CMD_REBOOT];
    let meshkeep = [meshkeep_core::proto::CMD_MESHKEEP];
    for code in 0..=255u8 {
        let read = reads.contains(&code);
        for armed in [false, true] {
            for may_set_channel in [false, true] {
                for may_admin in [false, true] {
                    for may_reboot in [false, true] {
                        for may_meshkeep in [false, true] {
                            let scope = Scope {
                                may_set_channel,
                                may_admin,
                                may_reboot,
                                may_meshkeep,
                            };
                            let allowed = read
                                || (armed
                                    && (sends.contains(&code)
                                        || (may_admin && admin.contains(&code))
                                        || (may_reboot && reboot.contains(&code))
                                        || (may_meshkeep && meshkeep.contains(&code))
                                        || (may_set_channel && code == cmd::SET_CHANNEL)));
                            assert_eq!(
                                command_allowed(code, armed, scope),
                                allowed,
                                "{code} {scope:?} armed {armed}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn bench_file_parses_and_rejects_mistakes() {
    let b = BenchFile::parse(
        "# bench\n[[node]]\nname = \"depot\"\nport = \"/dev/ttyUSB0\" # heltec\nrole = \"sender\"\n\n[[node]]\nname = \"wio\"\nport = \"10.0.0.5:5000\"\nrole = \"receiver\"\n",
    )
    .unwrap();
    assert_eq!(b.nodes.len(), 2);
    assert_eq!(b.nodes[0].port, "/dev/ttyUSB0");
    assert_eq!(b.nodes[1].port, "10.0.0.5:5000");
    b.check_roles(&["sender", "receiver"]).unwrap();
    assert!(b.check_roles(&["depot"]).is_err());
    assert!(BenchFile::parse("[[node]]\nname = \"a\"\nrole = \"x\"\n").is_err());
    assert!(BenchFile::parse("name = \"a\"\n").is_err());
    assert!(
        BenchFile::parse("[[node]]\nname = \"a\"\nport = \"p\"\nrole = \"x\"\nspeed = \"1\"\n")
            .is_err()
    );
    assert!(
        BenchFile::parse("[[node]]\nname = \"a\"\nport = \"p\"\nrole = \"x\"\n[[node]]\nname = \"a\"\nport = \"q\"\nrole = \"y\"\n")
            .is_err()
    );
}

#[tokio::test]
async fn without_transmit_it_prints_the_plan_and_opens_nothing() {
    let air = FakeAir::new();
    air.add("a", FakeSettings::bench());
    air.add("b", FakeSettings::bench());
    let clock = FakeClock::new();
    let dir = temp_dir("dry");
    let mut out = Vec::new();
    let r = run(
        &mut Dummy,
        &bench_file(&[("a", "a"), ("b", "b")]),
        air.clone(),
        clock,
        false,
        &dir,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    assert_eq!(air.opens("a") + air.opens("b"), 0);
    assert!(!dir.exists());
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("869.462 MHz"), "{text}");
    assert!(text.contains("one packet, 42 bytes"), "{text}");
    assert!(text.is_ascii());
}

#[tokio::test]
async fn guard_refuses_a_radio_on_the_uk_channel() {
    let air = FakeAir::new();
    air.add("a", FakeSettings::bench());
    air.add(
        "b",
        FakeSettings {
            freq_khz: 869_618,
            ..FakeSettings::bench()
        },
    );
    let clock = FakeClock::new();
    let dir = temp_dir("uk");
    let mut out = Vec::new();
    let r = drive(
        &clock,
        run(
            &mut Dummy,
            &bench_file(&[("a", "a"), ("b", "b")]),
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut out,
        ),
    )
    .await
    .unwrap();
    let Outcome::Refused(Refusal::Settings(lines)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("b: frequency 869618 kHz"), "{lines:?}");
    assert!(air.transmitted("a").is_empty());
    assert!(
        air.sent("a")
            .iter()
            .chain(air.sent("b").iter())
            .all(|f| f[0] != cmd::SEND_RAW_PACKET)
    );
    let summary = fs::read_to_string(dir.join("summary.txt")).unwrap();
    assert!(summary.contains("verdict REFUSED"), "{summary}");
    assert!(summary.contains("freq 869618 kHz"), "{summary}");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_dummy_scenario_writes_the_evidence_directory() {
    let air = FakeAir::new();
    air.add("a", FakeSettings::bench());
    air.add("b", FakeSettings::bench());
    let clock = FakeClock::new();
    let dir = temp_dir("dummy");
    let mut out = Vec::new();
    let r = drive(
        &clock,
        run(
            &mut Dummy,
            &bench_file(&[("a", "a"), ("b", "b")]),
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut out,
        ),
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::Ran(Verdict::Pass));
    assert_eq!(air.transmitted("a"), vec![RAW.to_vec()]);

    let frames = fs::read_to_string(dir.join("frames.txt")).unwrap();
    let raw_hex: String = RAW.iter().map(|b| format!("{b:02x}")).collect();
    // The send command out of a, and the rx log push into b, each with a timestamp.
    let out_line = frames
        .lines()
        .find(|l| l.contains(" a out 4100") && l.ends_with(&raw_hex))
        .expect("send frame");
    assert!(out_line.split(' ').next().unwrap().parse::<u64>().is_ok());
    assert!(
        frames
            .lines()
            .any(|l| l.contains(" b in 8828ce") && l.ends_with(&raw_hex))
    );

    let summary = fs::read_to_string(dir.join("summary.txt")).unwrap();
    assert!(
        summary.contains("airtime a sent 1 packets 0.54 s"),
        "{summary}"
    );
    assert!(
        summary.contains("airtime b sent 0 packets 0.00 s heard 1 packets"),
        "{summary}"
    );
    assert!(summary.contains("firmware v1.0-fake"), "{summary}");
    assert!(summary.ends_with("verdict PASS\n"), "{summary}");
    let notes = fs::read_to_string(dir.join("notes.txt")).unwrap();
    assert!(
        notes.contains("guard: all radios on the bench settings"),
        "{notes}"
    );
    for f in ["frames.txt", "notes.txt", "summary.txt"] {
        assert!(fs::read_to_string(dir.join(f)).unwrap().is_ascii());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn summary_records_the_hello_reply() {
    use meshkeep_host::bench::write_evidence;

    let bench = bench_file(&[("a", "companion")]);
    let mut nodes = Nodes::new(&bench, &[], FakeAir::new(), FakeClock::new());
    nodes.nodes[0].hello = Some(meshkeep_core::proto::client::HelloReply {
        protocol: 1,
        abi_version: 9,
        core_version: [11, 0, 0],
        capabilities: 0,
        command_version: 0x82,
        event_version: 0x82,
        max_transfer: 1024,
        roles: 1,
        faults: 0,
        clock: 0,
        journal_id: 0,
        first_sequence: 0,
        next_sequence: 0,
    });
    let dir = temp_dir("hello");
    fs::create_dir_all(&dir).unwrap();
    write_evidence(&dir, "hello", &nodes, &Outcome::Ran(Verdict::Pass)).unwrap();
    let summary = fs::read_to_string(dir.join("summary.txt")).unwrap();
    assert!(
        summary.contains("hello a protocol 1 abi 9 core 11.0.0 roles 0x01\n"),
        "{summary}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Changes a's power after the guard passed, so its next send must be refused.
struct Drift(FakeAir);

impl Scenario for Drift {
    fn name(&self) -> &'static str {
        "drift"
    }
    fn roles(&self) -> &'static [&'static str] {
        &["a"]
    }
    fn plan(&self) -> Vec<Planned> {
        Vec::new()
    }
    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        _clock: &C,
    ) -> Verdict {
        self.0.set_settings(
            "a",
            FakeSettings {
                tx_dbm: 10,
                ..FakeSettings::bench()
            },
        );
        match nodes.send_raw(0, &RAW).await {
            Ok(()) => Verdict::Fail("sent".into()),
            Err(e) => Verdict::Inconclusive(e.to_string()),
        }
    }
}

#[tokio::test]
async fn a_send_rereads_the_settings_first() {
    let air = FakeAir::new();
    air.add("a", FakeSettings::bench());
    let clock = FakeClock::new();
    let dir = temp_dir("drift");
    let r = drive(
        &clock,
        run(
            &mut Drift(air.clone()),
            &bench_file(&[("a", "a")]),
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut Vec::new(),
        ),
    )
    .await
    .unwrap();
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}")
    };
    assert!(why.contains("TX power 10 dBm"), "{why}");
    assert!(air.transmitted("a").is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn b4_passes_on_fake_stock_companions() {
    let air = FakeAir::new();
    air.add("heltec", FakeSettings::bench());
    air.add("wio", FakeSettings::bench());
    let clock = FakeClock::new();
    let dir = temp_dir("b4");
    let r = drive(
        &clock,
        run(
            &mut B4::new(1_765_929_600),
            &bench_file(&[("heltec", b4::SENDER), ("wio", b4::RECEIVER)]),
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
    let Outcome::Ran(Verdict::NotRun(why)) = r else {
        panic!("{r:?}\n{notes}")
    };
    assert!(
        why.contains("stock repeater check of the zero-hop packets"),
        "{why}\n{notes}"
    );
    let summary = fs::read_to_string(dir.join("summary.txt")).unwrap();
    assert!(summary.ends_with("verdict NOT RUN: stock repeater check of the zero-hop packets (no repeater on this bench)\n"), "{summary}");
    let sent = air.transmitted("heltec");
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[0].len(), 149);
    assert_eq!(&sent[0][..2], &[0x19, 0x00]);
    assert_eq!(&sent[1][..2], &[0x1a, 0x00]);
    assert_eq!(&sent[2][..2], &[0x3e, 0x00]);
    // The receiver was reopened for the offline part.
    assert_eq!(air.opens("wio"), 2);
    // Only the receiver is sent a channel.
    assert!(air.sent("heltec").iter().all(|f| f[0] != cmd::SET_CHANNEL));
    assert!(air.sent("wio").iter().any(|f| f[0] == cmd::SET_CHANNEL));
    assert!(
        notes.contains("live flood: pass, data_len 125, tag verified, path_len 0"),
        "{notes}"
    );
    assert!(
        notes.contains("zero-hop GRP_DATA: pass, data_len 55, tag verified, direct"),
        "{notes}"
    );
    assert!(notes.contains("offline queue: pass"), "{notes}");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn b4_dry_run_lists_four_packets() {
    let mut out = Vec::new();
    let r = run(
        &mut B4::new(7),
        &bench_file(&[("heltec", b4::SENDER), ("wio", b4::RECEIVER)]),
        FakeAir::new(),
        FakeClock::new(),
        false,
        &temp_dir("b4dry"),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::DryRun);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains(
            "1 heltec (sender): live flood GRP_DATA, record 125 bytes, 149 bytes, 1.43 s"
        ),
        "{text}"
    );
    assert!(
        text.contains("4 heltec (sender): flood GRP_DATA with the receiver disconnected"),
        "{text}"
    );
}

#[tokio::test]
async fn b4_fails_when_the_receiver_hears_nothing() {
    let air = FakeAir::new();
    air.add("heltec", FakeSettings::bench());
    air.add("wio", FakeSettings::bench());
    air.deafen("wio");
    let clock = FakeClock::new();
    let dir = temp_dir("b4deaf");
    let r = drive(
        &clock,
        run(
            &mut B4::new(9),
            &bench_file(&[("heltec", b4::SENDER), ("wio", b4::RECEIVER)]),
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut Vec::new(),
        ),
    )
    .await
    .unwrap();
    let Outcome::Ran(Verdict::Fail(why)) = r else {
        panic!("{r:?}")
    };
    assert!(why.contains("live flood: no channel data"), "{why}");
    assert!(
        why.contains("zero-hop RAW_CUSTOM: no raw data push"),
        "{why}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_depot_node_is_named_and_nothing_is_sent() {
    let air = FakeAir::new();
    air.add_depot("heltec");
    air.add("wio", FakeSettings::bench());
    let clock = FakeClock::new();
    let dir = temp_dir("depot");
    let r = drive(
        &clock,
        run(
            &mut B4::new(3),
            &bench_file(&[("heltec", b4::SENDER), ("wio", b4::RECEIVER)]),
            air.clone(),
            clock.clone(),
            true,
            &dir,
            &mut Vec::new(),
        ),
    )
    .await
    .unwrap();
    let Outcome::Ran(Verdict::Inconclusive(why)) = r else {
        panic!("{r:?}")
    };
    assert!(
        why.starts_with("heltec: device query unsupported, so not a stock companion"),
        "{why}"
    );
    assert!(air.transmitted("heltec").is_empty());
    assert!(
        air.sent("heltec")
            .iter()
            .chain(air.sent("wio").iter())
            .all(|f| f[0] != cmd::SEND_RAW_PACKET && f[0] != cmd::SET_CHANNEL)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_connector_blocks_every_disallowed_code_to_a_meshkeep_companion() {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use meshkeep_companion::Transport;
    use meshkeep_host::bench::{
        CMD_ADD_UPDATE_CONTACT, CMD_REBOOT, CMD_RESET_PATH, CMD_SEND_TXT_MSG, CMD_SET_ADVERT_NAME,
        Log, NodeSpec, Recorder,
    };

    async fn phase(armed: bool, may_set_channel: bool) -> (Vec<u8>, Vec<u8>) {
        let air = FakeAir::new();
        air.add_mkcompanion("heltec", FakeSettings::bench(), 0x41);
        let clock = FakeClock::new();
        let spec = NodeSpec {
            name: "heltec".into(),
            port: "/dev/fake-heltec".into(),
            role: "mkcompanion".into(),
        };
        let mut connector = air.clone();
        let link = Connector::open(&mut connector, &spec).await.unwrap();
        let log = Arc::new(Mutex::new(Log::default()));
        let mut rec = Recorder::new(
            link,
            0,
            log,
            Arc::new(AtomicBool::new(armed)),
            meshkeep_host::bench::Scope {
                may_set_channel,
                may_admin: true,
                may_reboot: true,
                may_meshkeep: true,
            },
            clock,
        );
        let mut allowed = Vec::new();
        for code in 0..=255u8 {
            let ok = rec.send(&[code]).await.is_ok();
            if ok {
                allowed.push(code);
            }
        }
        let sent: Vec<u8> = air.sent("heltec").iter().map(|f| f[0]).collect();
        (allowed, sent)
    }

    let reads = [
        cmd::APP_START,
        cmd::DEVICE_QUERY,
        cmd::SYNC_NEXT_MESSAGE,
        cmd::GET_CHANNEL,
        meshkeep_host::bench::CMD_GET_CONTACTS,
    ];
    let (allowed, sent) = phase(false, true).await;
    let mut want: Vec<u8> = reads.to_vec();
    want.sort_unstable();
    assert_eq!(allowed, want);
    assert_eq!(sent, want);

    let mut want: Vec<u8> = vec![
        cmd::APP_START,
        cmd::DEVICE_QUERY,
        cmd::SYNC_NEXT_MESSAGE,
        cmd::GET_CHANNEL,
        meshkeep_host::bench::CMD_GET_CONTACTS,
        cmd::SET_CHANNEL,
        cmd::SEND_RAW_PACKET,
        cmd::SEND_SELF_ADVERT,
        cmd::SEND_CHANNEL_TXT_MSG,
        cmd::SEND_TRACE_PATH,
        CMD_SEND_TXT_MSG,
        CMD_ADD_UPDATE_CONTACT,
        CMD_SET_ADVERT_NAME,
        CMD_RESET_PATH,
        CMD_REBOOT,
        meshkeep_core::proto::CMD_MESHKEEP,
    ];
    want.sort_unstable();
    let (allowed, sent) = phase(true, true).await;
    assert_eq!(allowed, want);
    assert_eq!(sent, want);

    let mut want: Vec<u8> = vec![
        cmd::APP_START,
        cmd::DEVICE_QUERY,
        cmd::SYNC_NEXT_MESSAGE,
        cmd::GET_CHANNEL,
        meshkeep_host::bench::CMD_GET_CONTACTS,
        cmd::SEND_RAW_PACKET,
        cmd::SEND_SELF_ADVERT,
        cmd::SEND_CHANNEL_TXT_MSG,
        cmd::SEND_TRACE_PATH,
        CMD_SEND_TXT_MSG,
        CMD_ADD_UPDATE_CONTACT,
        CMD_SET_ADVERT_NAME,
        CMD_RESET_PATH,
        CMD_REBOOT,
        meshkeep_core::proto::CMD_MESHKEEP,
    ];
    want.sort_unstable();
    let (allowed, sent) = phase(true, false).await;
    assert_eq!(allowed, want);
    assert_eq!(sent, want);
}

#[test]
fn bench_exit_codes_and_usage_document_not_run() {
    assert_eq!(Verdict::Pass.exit_code(), 0);
    assert_eq!(Verdict::Fail("x".into()).exit_code(), 1);
    assert_eq!(Verdict::Inconclusive("x".into()).exit_code(), 1);
    assert_eq!(Verdict::NotRun("x".into()).exit_code(), 3);
    let usage = meshkeep_host::bench::USAGE;
    assert!(
        usage.contains("exit codes: 0 PASS or dry run, 1 FAIL, INCONCLUSIVE or refused, 3 NOT RUN"),
        "{usage}"
    );
    assert!(usage.contains("--rts-seed <n>"), "{usage}");
}

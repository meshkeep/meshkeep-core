//! `mkhost radio` tests: the real `proto::Server` over a fake transport and
//! test backend, on a fake clock, with fixed seeds.

use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use meshkeep_companion::{Clock, FakeClock, Transport};
use meshkeep_core::api::{Command, Event, FORMAT_2};
use meshkeep_core::message::MessageId;
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::proto::journal::JournalStore;
use meshkeep_core::proto::{
    Backend, CFG_INVITE, CFG_REMOVE_CHANNEL, CMD_APP_START, CMD_DEVICE_QUERY, CMD_MESHKEEP, Config,
    DepotInfo, HelloInfo, JournalHandle, OP_COMMAND, OP_HELLO, OP_READ_EVENTS, OP_SET_CLOCK,
    PUSH_CODE_MESHKEEP, PUSH_EVENT, Rx, Server, StatusInfo, Transport as CoreTransport,
};
use meshkeep_core::{ChannelSecret, DepotId, Invite};
use rand_core::{CryptoRng, RngCore};

use super::*;

const SEED_JOURNAL: u64 = 0x5eed_0319_0000_0101;
const SEED_SERVER: u64 = 0x5eed_0319_0000_0102;
const SEED_SEND: u64 = 0x5eed_0319_0000_0103;
const WALL0: u32 = 1_800_000_000;

#[derive(Clone)]
struct Xorshift(u64);

impl RngCore for Xorshift {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Xorshift {}

#[derive(Default)]
struct MemJournal {
    files: [Vec<u8>; 2],
}

impl JournalStore for MemJournal {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        Ok(self.files[f].len() as u32)
    }

    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        let start = off as usize;
        let end = start.checked_add(buf.len()).ok_or(())?;
        let data = self.files[f].get(start..end).ok_or(())?;
        buf.copy_from_slice(data);
        Ok(())
    }

    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        self.files[f].extend_from_slice(bytes);
        Ok(())
    }

    fn reset(&mut self, file: u8) -> Result<(), ()> {
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        self.files[f].clear();
        Ok(())
    }
}

fn sample_id() -> MessageId {
    MessageId {
        sender_prefix: [1, 2, 3, 4],
        sender_epoch: 0x0102,
        sequence: 7,
        digest: [9; 8],
    }
}

fn sample_id_hex() -> String {
    "010203040201070000000909090909090909".into()
}

struct Node {
    status: StatusInfo,
    member_calls: Vec<(u8, Vec<u8>)>,
    commands: Vec<Vec<u8>>,
    journal: JournalHandle,
    fail_send: bool,
    emit_report: bool,
}

impl Backend for Node {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            abi_version: 9,
            capabilities: 3,
            command_version: FORMAT_2,
            event_version: FORMAT_2,
            roles: 1,
            faults: 0,
            clock: 0,
            journal_id: 0,
            first_sequence: 0,
            next_sequence: 0,
        }
    }

    fn status(&self) -> StatusInfo {
        self.status
    }

    fn depot_info(&self) -> DepotInfo {
        DepotInfo::default()
    }

    fn configure(&mut self, _now: meshkeep_core::Now, _kind: u8, _bytes: &[u8]) -> Result<(), i32> {
        Err(-5)
    }

    fn configure_member(
        &mut self,
        _now: meshkeep_core::Now,
        kind: u8,
        bytes: &[u8],
    ) -> Result<(), i32> {
        match kind {
            CFG_INVITE => {
                Invite::from_text(&String::from_utf8_lossy(bytes)).map_err(|_| -5)?;
                self.member_calls.push((kind, bytes.to_vec()));
                Ok(())
            }
            CFG_REMOVE_CHANNEL if bytes.len() == 1 => {
                self.member_calls.push((kind, bytes.to_vec()));
                Ok(())
            }
            _ => Err(-5),
        }
    }

    fn command(&mut self, _now: meshkeep_core::Now, cmd: &[u8]) -> Result<(), i32> {
        let d = Command::decode(cmd).map_err(|_| -5)?;
        self.commands.push(cmd.to_vec());
        match d {
            Command::Send { .. } => {
                if self.fail_send {
                    return Err(-5);
                }
                Ok(())
            }
            Command::ReportState { all, .. } => {
                if self.emit_report {
                    let ch = 0xa3u8;
                    let id = sample_id();
                    let events = [
                        Event::Channel {
                            channel: Some(ch),
                            invite_version: 1,
                            valid_from: WALL0 - 3600,
                            valid_until: WALL0 + 86_400,
                            depots: vec![DepotId([1, 2, 3, 4])],
                            name: "Test".into(),
                        },
                        Event::State {
                            channel: Some(ch),
                            id,
                            state: OutboxState::Stored(1),
                        },
                        Event::References {
                            channel: Some(ch),
                            references: vec![([0x11; 12], id)],
                        },
                        Event::ReportDone {
                            all,
                            channel: Some(if all { 0 } else { ch }),
                        },
                    ];
                    for e in &events {
                        self.journal.append(&e.encode()).unwrap();
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn depot_channel(&self, _index: u8) -> Option<meshkeep_core::proto::ChannelRead> {
        None
    }

    fn depot_announcements(&self, _index: u8, _out: &mut Vec<u8>) {}
}

struct Shared {
    server: Server,
    node: Node,
    rng: Xorshift,
    mono: u64,
    incoming: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    stock: bool,
    drop_command_replies: bool,
    heard_during_hello: bool,
    drop_push: Option<(u32, u8)>,
    eof_when_empty: bool,
    drop_reply_op: Option<u8>,
    read_events_calls: u32,
    gap_on_read_events: Option<u32>,
}

#[derive(Clone)]
struct FakeRadio(Arc<Mutex<Shared>>);

impl FakeRadio {
    fn new(stock: bool) -> Self {
        Self::new_with_journal_size(stock, 64 * 1024)
    }

    fn new_with_journal_size(stock: bool, journal_size: u32) -> Self {
        let mut jrng = Xorshift(SEED_JOURNAL);
        let journal =
            JournalHandle::open(Box::new(MemJournal::default()), journal_size, &mut jrng).unwrap();
        let mut server = Server::new(Config {
            depot: false,
            espnow: false,
            member: true,
        });
        server.start(meshkeep_core::Now::new(0, None));
        server.set_journal(journal.clone());
        let node = Node {
            status: StatusInfo::default(),
            member_calls: Vec::new(),
            commands: Vec::new(),
            journal,
            fail_send: false,
            emit_report: false,
        };
        FakeRadio(Arc::new(Mutex::new(Shared {
            server,
            node,
            rng: Xorshift(SEED_SERVER),
            mono: 0,
            incoming: VecDeque::new(),
            sent: Vec::new(),
            stock,
            drop_command_replies: false,
            heard_during_hello: false,
            drop_push: None,
            eof_when_empty: false,
            drop_reply_op: None,
            read_events_calls: 0,
            gap_on_read_events: None,
        })))
    }

    fn new_radio() -> Self {
        Self::new(false)
    }

    fn new_stock() -> Self {
        Self::new(true)
    }

    fn journal(&self) -> JournalHandle {
        self.0.lock().unwrap().node.journal.clone()
    }

    fn set_status(&self, status: StatusInfo) {
        self.0.lock().unwrap().node.status = status;
    }

    fn set_fail_send(&self, v: bool) {
        self.0.lock().unwrap().node.fail_send = v;
    }

    fn set_emit_report(&self, v: bool) {
        self.0.lock().unwrap().node.emit_report = v;
    }

    fn drop_command_replies(&self, v: bool) {
        self.0.lock().unwrap().drop_command_replies = v;
    }

    fn inject_heard_during_hello(&self, v: bool) {
        self.0.lock().unwrap().heard_during_hello = v;
    }

    fn drop_push_part(&self, seq: u32, part: u8) {
        self.0.lock().unwrap().drop_push = Some((seq, part));
    }

    fn set_eof_when_empty(&self, v: bool) {
        self.0.lock().unwrap().eof_when_empty = v;
    }

    fn drop_replies_for_op(&self, op: u8) {
        self.0.lock().unwrap().drop_reply_op = Some(op);
    }

    fn gap_on_read_events_call(&self, call: u32) {
        self.0.lock().unwrap().gap_on_read_events = Some(call);
    }

    fn member_calls(&self) -> Vec<(u8, Vec<u8>)> {
        self.0.lock().unwrap().node.member_calls.clone()
    }

    fn commands(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().node.commands.clone()
    }

    fn sent_frames(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().sent.clone()
    }
}

impl Transport for FakeRadio {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.sent.push(frame.to_vec());
        if s.stock {
            let reply = match frame.first().copied().unwrap_or(0) {
                CMD_DEVICE_QUERY => {
                    let mut v = vec![13, 3];
                    v.resize(82, 0);
                    v
                }
                CMD_APP_START => {
                    let mut v = vec![5];
                    v.resize(58, 0);
                    v
                }
                _ => vec![1, 1],
            };
            s.incoming.push_back(reply);
            return Ok(());
        }
        {
            let shared = &mut *s;
            shared.mono += 1000;
            let now = meshkeep_core::Now::new(shared.mono, None);
            let owned: Vec<u8>;
            let dispatch =
                if frame.len() >= 2 && frame[0] == CMD_MESHKEEP && frame[1] == OP_READ_EVENTS {
                    shared.read_events_calls += 1;
                    if shared.gap_on_read_events == Some(shared.read_events_calls) {
                        let id = shared.node.journal.info().id;
                        let mut v = frame.to_vec();
                        v[3..7].copy_from_slice(&id.wrapping_add(1).to_le_bytes());
                        owned = v;
                        &owned
                    } else {
                        frame
                    }
                } else {
                    frame
                };
            let rx = shared.server.rx(
                now,
                CoreTransport::Serial,
                1,
                dispatch,
                &mut shared.node,
                &mut shared.rng,
            );
            match frame.first().copied().unwrap_or(0) {
                CMD_DEVICE_QUERY => {
                    let mut v = vec![13, 3];
                    v.resize(82, 0);
                    shared.incoming.push_back(v);
                    return Ok(());
                }
                CMD_APP_START => {
                    let mut v = vec![5];
                    v.resize(58, 0);
                    shared.incoming.push_back(v);
                    return Ok(());
                }
                _ => {}
            }
            if rx == Rx::Stock {
                return Ok(());
            }
            while shared.server.poll_output().is_some() {
                shared.server.persist_done(now, true);
            }
            if shared.heard_during_hello
                && frame.len() >= 2
                && frame[0] == CMD_MESHKEEP
                && frame[1] == OP_HELLO
            {
                shared.incoming.push_back(vec![0x88, 0x00, 0x00, 0xaa]);
            }
            while let Some(r) = shared.server.poll() {
                let rframe = r.frame;
                if rframe.len() >= 2
                    && rframe[0] == RESP_CODE_MESHKEEP
                    && (shared.drop_reply_op == Some(rframe[1])
                        || (shared.drop_command_replies && rframe[1] == OP_COMMAND))
                {
                    continue;
                }
                if rframe.len() >= 8 && rframe[0] == PUSH_CODE_MESHKEEP && rframe[1] == PUSH_EVENT {
                    let seq = u32::from_le_bytes([rframe[2], rframe[3], rframe[4], rframe[5]]);
                    let part = rframe[6];
                    if shared.drop_push == Some((seq, part)) {
                        shared.drop_push = None;
                        continue;
                    }
                }
                shared.incoming.push_back(rframe);
            }
        }
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let (frame, eof) = {
                let mut s = self.0.lock().unwrap();
                (s.incoming.pop_front(), s.eof_when_empty)
            };
            if let Some(f) = frame {
                return Ok(f);
            }
            if eof {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "test link closed",
                ));
            }
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Clone)]
struct AutoClock {
    inner: FakeClock,
    slept: Arc<Mutex<Vec<u64>>>,
}

impl AutoClock {
    fn new() -> Self {
        Self {
            inner: FakeClock::new(),
            slept: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn slept(&self) -> Vec<u64> {
        self.slept.lock().unwrap().clone()
    }
}

impl Clock for AutoClock {
    fn sleep_ms(&self, ms: u64) -> impl Future<Output = ()> + Send {
        self.slept.lock().unwrap().push(ms);
        let fut = self.inner.sleep_ms(ms);
        self.inner.advance(ms);
        fut
    }
}

struct FakeTime(u32);

impl Time for FakeTime {
    fn mono_ms(&self) -> meshkeep_core::Millis {
        0
    }
    fn unix(&self) -> u32 {
        self.0
    }
}

fn invite() -> Invite {
    let mut depots = heapless::Vec::new();
    depots.push(DepotId([1, 2, 3, 4])).unwrap();
    Invite {
        version: 1,
        secret: ChannelSecret([7; 16]),
        valid_from: WALL0 - 3600,
        valid_until: WALL0 + 86_400,
        depots,
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Radio Test").unwrap(),
        espnow_channel: None,
    }
}

fn temp_file(text: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "mkhost-radio-test-{}-{}.txt",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&p, text).unwrap();
    p
}

async fn run(
    args: &[&str],
    radio: &FakeRadio,
    clock: AutoClock,
    rng_seed: u64,
) -> (Result<i32, CmdError>, Vec<String>) {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let parsed = parse_args(&owned).unwrap();
    let args = match parsed {
        Parsed::Run(a) => a,
        Parsed::Help => panic!("unexpected help"),
    };
    let time = FakeTime(WALL0);
    let mut rng = Xorshift(rng_seed);
    let mut buf = Vec::new();
    let r = execute(args, radio.clone(), clock, &time, &mut rng, &mut buf).await;
    let text = String::from_utf8(buf).unwrap();
    let lines = text.lines().map(String::from).collect();
    (r, lines)
}

fn assert_ascii(lines: &[String]) {
    for l in lines {
        assert!(l.is_ascii(), "not ascii: {l}");
        assert!(!l.contains('\n'));
    }
}

#[tokio::test]
async fn hello_happy_path_sets_clock_from_host_and_prints_facts() {
    let radio = FakeRadio::new_radio();
    let clock = AutoClock::new();
    let (code, lines) = run(
        &["hello", "--port", "test"],
        &radio,
        clock.clone(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert!(lines.contains(&"protocol 1".to_string()));
    assert!(lines.contains(&"abi 9".to_string()));
    assert!(lines.contains(&"command version 0x82".to_string()));
    assert!(lines.contains(&"event version 0x82".to_string()));
    assert!(lines.contains(&"roles 0x01".to_string()));
    let info = radio.journal().info();
    assert!(lines.contains(&format!("journal {:08x}", info.id)));
    let frames = radio.sent_frames();
    let set_clock = frames
        .iter()
        .find(|f| f.len() >= 3 && f[0] == CMD_MESHKEEP && f[1] == OP_SET_CLOCK)
        .expect("SET_CLOCK");
    assert_eq!(&set_clock[3..7], &WALL0.to_le_bytes());
    assert!(
        clock
            .slept()
            .iter()
            .all(|&ms| ms == meshkeep_core::proto::client::REPLY_TIMEOUT_MS)
    );
}

#[tokio::test]
async fn no_clock_skips_set_clock() {
    let radio = FakeRadio::new_radio();
    let (code, _) = run(
        &["hello", "--port", "test", "--no-clock"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    let frames = radio.sent_frames();
    assert!(
        !frames
            .iter()
            .any(|f| f.len() >= 2 && f[0] == CMD_MESHKEEP && f[1] == OP_SET_CLOCK)
    );
}

#[tokio::test]
async fn status_happy_path_prints_counters() {
    let radio = FakeRadio::new_radio();
    radio.set_status(StatusInfo {
        store_state: 0x12,
        store_epoch: 0x3456,
        held_packets: 0x0102_0304,
        oldest_held_s: 0x0506_0708,
        outbox_messages: 0x090a_0b0c,
        rx_taken: 0x0d0e_0f10,
        rx_ignored: 0x1112_1314,
        heap_budget: 0x1516_1718,
        heap_used: 0x191a_1b1c,
        heap_peak: 0x1d1e_1f20,
        last_error: -5,
        faults: 0x21,
    });
    let (code, lines) = run(
        &["status", "--port", "test"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert!(lines.contains(&"store state 18".to_string()));
    assert!(lines.contains(&"store epoch 13398".to_string()));
    assert!(lines.contains(&"held packets 16909060".to_string()));
    assert!(lines.contains(&format!("outbox messages {}", 0x090a_0b0c)));
    assert!(lines.contains(&"last error -5".to_string()));
    assert!(lines.contains(&"faults 0x21".to_string()));
}

#[tokio::test]
async fn join_happy_path_sends_invite() {
    let inv = invite();
    let ch = channel_hash(&inv.secret);
    let path = temp_file(&(inv.to_text() + "\n"));
    let radio = FakeRadio::new_radio();
    let arg = path.to_str().unwrap().to_string();
    let (code, lines) = run(
        &["join", "--port", "test", "--invite-file", &arg],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    let _ = fs::remove_file(&path);
    assert_eq!(code.unwrap(), 0);
    assert_eq!(lines, vec![format!("joined {ch:02x}")]);
    assert_eq!(
        radio.member_calls(),
        vec![(CFG_INVITE, inv.to_text().into_bytes())]
    );
}

#[tokio::test]
async fn leave_happy_path_removes_channel() {
    let radio = FakeRadio::new_radio();
    let (code, lines) = run(
        &["leave", "--port", "test", "--channel", "a3"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_eq!(lines, vec!["left a3"]);
    assert_eq!(radio.member_calls(), vec![(CFG_REMOVE_CHANNEL, vec![0xa3])]);
}

#[tokio::test]
async fn send_happy_path_with_given_reference() {
    let radio = FakeRadio::new_radio();
    let (code, lines) = run(
        &[
            "send",
            "--port",
            "test",
            "--channel",
            "a3",
            "--text",
            "hello world",
            "--ref",
            "00112233445566778899aabb",
        ],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert_eq!(lines, vec!["ref 00112233445566778899aabb", "ok"]);
    let commands = radio.commands();
    assert_eq!(
        Command::decode(&commands[0]).unwrap(),
        Command::Send {
            channel: Some(0xa3),
            reference: parse_ref("00112233445566778899aabb").unwrap(),
            text: "hello world",
        }
    );
}

#[tokio::test]
async fn send_happy_path_prints_random_reference() {
    let radio = FakeRadio::new_radio();
    let (code, lines) = run(
        &[
            "send",
            "--port",
            "test",
            "--channel",
            "a3",
            "--text",
            "hello",
        ],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    let mut want = [0u8; 12];
    Xorshift(SEED_SEND).fill_bytes(&mut want);
    assert_eq!(lines, vec![format!("ref {}", hex(&want)), "ok".into()]);
    let commands = radio.commands();
    assert_eq!(
        Command::decode(&commands[0]).unwrap(),
        Command::Send {
            channel: Some(0xa3),
            reference: want,
            text: "hello",
        }
    );
}

#[tokio::test]
async fn try_again_happy_path_sends_message_id() {
    let radio = FakeRadio::new_radio();
    let id_hex = sample_id_hex();
    let (code, lines) = run(
        &[
            "try-again",
            "--port",
            "test",
            "--channel",
            "a3",
            "--id",
            &id_hex,
        ],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_eq!(lines, vec!["ok"]);
    let commands = radio.commands();
    assert_eq!(
        Command::decode(&commands[0]).unwrap(),
        Command::TryAgain {
            channel: Some(0xa3),
            id: sample_id(),
        }
    );
}

#[tokio::test]
async fn watch_prints_events_and_resumes_from_printed_cursor_without_repeats() {
    let radio = FakeRadio::new_radio();
    let journal = radio.journal();
    let id = sample_id();
    journal
        .append(
            &Event::ChannelRemoved {
                channel: Some(0xa3),
            }
            .encode(),
        )
        .unwrap();
    journal
        .append(
            &Event::State {
                channel: Some(0xa3),
                id,
                state: OutboxState::Stored(1),
            }
            .encode(),
        )
        .unwrap();
    let info = journal.info();
    let from_arg = format!("{:08x}:0", info.id);
    let clock = AutoClock::new();
    let (code, lines) = run(
        &["watch", "--port", "test", "--from", &from_arg, "--for", "1"],
        &radio,
        clock.clone(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0], "seq 0 ch a3 channel removed");
    assert_eq!(
        lines[1],
        format!("seq 1 ch a3 state {}: stored 1", sample_id_hex())
    );
    assert_eq!(lines[2], format!("cursor {:08x}:2", info.id));
    assert!(clock.slept().contains(&1000));

    // A new event arrives after the first watch stopped.
    journal
        .append(
            &Event::ChannelRemoved {
                channel: Some(0xb4),
            }
            .encode(),
        )
        .unwrap();
    let cursor_arg = lines[2].strip_prefix("cursor ").unwrap().to_string();
    let (code2, lines2) = run(
        &[
            "watch",
            "--port",
            "test",
            "--from",
            &cursor_arg,
            "--for",
            "1",
        ],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code2.unwrap(), 0);
    assert_ascii(&lines2);
    assert_eq!(lines2.len(), 2);
    assert_eq!(lines2[0], "seq 2 ch b4 channel removed");
    assert_eq!(lines2[1], format!("cursor {:08x}:3", info.id));
}

#[tokio::test]
async fn report_happy_path_prints_until_report_done() {
    let radio = FakeRadio::new_radio();
    radio.set_emit_report(true);
    radio
        .journal()
        .append(
            &Event::ChannelRemoved {
                channel: Some(0x01),
            }
            .encode(),
        )
        .unwrap();
    let (code, lines) = run(
        &["report", "--port", "test"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert!(!lines.iter().any(|l| l.starts_with("seq 0 ")));
    assert!(lines[0].starts_with("seq 1 ch a3 channel "), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("state ") && l.ends_with(": stored 1"))
    );
    assert!(lines.iter().any(|l| l.contains("references 1")));
    assert_eq!(lines.last().unwrap(), "seq 4 ch 00 report done all 1");
    let commands = radio.commands();
    assert_eq!(
        Command::decode(&commands[0]).unwrap(),
        Command::ReportState {
            all: true,
            channel: Some(0),
        }
    );
}

#[tokio::test]
async fn stock_radio_prints_stock_line_and_exits_2() {
    let radio = FakeRadio::new_stock();
    let (code, lines) = run(
        &["hello", "--port", "test"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 2);
    assert_eq!(lines, vec!["stock firmware: no Meshkeep ops"]);
}

#[tokio::test]
async fn send_without_ok_reports_not_confirmed_and_exits_nonzero() {
    // The radio answers with an error status instead of OK.
    let radio = FakeRadio::new_radio();
    radio.set_fail_send(true);
    let (code, lines) = run(
        &[
            "send",
            "--port",
            "test",
            "--channel",
            "a3",
            "--text",
            "hi",
            "--ref",
            "00112233445566778899aabb",
        ],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 1);
    assert_eq!(lines[0], "ref 00112233445566778899aabb");
    assert!(lines[1].starts_with("not confirmed: "), "{lines:?}");

    // No reply at all: the exchange times out and the send is not confirmed.
    let radio2 = FakeRadio::new_radio();
    radio2.drop_command_replies(true);
    let clock = AutoClock::new();
    let (code2, lines2) = run(
        &[
            "send",
            "--port",
            "test",
            "--channel",
            "a3",
            "--text",
            "hi",
            "--ref",
            "00112233445566778899aabb",
        ],
        &radio2,
        clock.clone(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code2.unwrap(), 1);
    assert!(lines2.iter().any(|l| l.starts_with("not confirmed: ")));
    assert!(
        clock
            .slept()
            .iter()
            .filter(|&&ms| ms == meshkeep_core::proto::client::REPLY_TIMEOUT_MS)
            .count()
            >= 4
    );
}

#[tokio::test]
async fn heard_push_during_hello_is_ignored() {
    let radio = FakeRadio::new_radio();
    radio.inject_heard_during_hello(true);
    let (code, lines) = run(
        &["hello", "--port", "test"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert!(lines.contains(&"command version 0x82".to_string()));
}

#[tokio::test]
async fn watch_without_from_starts_at_current_end() {
    let radio = FakeRadio::new_radio();
    radio
        .journal()
        .append(
            &Event::ChannelRemoved {
                channel: Some(0xa3),
            }
            .encode(),
        )
        .unwrap();
    let info = radio.journal().info();
    let (code, lines) = run(
        &["watch", "--port", "test", "--for", "1"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_eq!(lines, vec![format!("cursor {:08x}:{}", info.id, info.next)]);
}

#[tokio::test]
async fn watch_resyncs_after_lost_push_part_without_repeats() {
    let radio = FakeRadio::new_radio();
    let journal = radio.journal();
    let big = Event::Heard {
        channel: Some(0xa3),
        received: WALL0,
        payload: vec![0x5a; 300],
    };
    assert!(big.encode().len() > 165);
    journal.append(&big.encode()).unwrap();
    journal
        .append(
            &Event::State {
                channel: Some(0xa3),
                id: sample_id(),
                state: OutboxState::Stored(1),
            }
            .encode(),
        )
        .unwrap();
    radio.drop_push_part(0, 1);
    let info = journal.info();
    let from_arg = format!("{:08x}:0", info.id);
    let (code, lines) = run(
        &["watch", "--port", "test", "--from", &from_arg, "--for", "1"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("seq 0 ")).count(),
        1,
        "{lines:?}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("seq 1 ")).count(),
        1,
        "{lines:?}"
    );
    assert_eq!(
        lines.last().unwrap(),
        &format!("cursor {:08x}:{}", info.id, info.next)
    );
}

#[tokio::test]
async fn watch_gap_prints_where_it_restarts() {
    let radio = FakeRadio::new_with_journal_size(false, 4096);
    let journal = radio.journal();
    for i in 0..400u32 {
        journal
            .append(
                &Event::ChannelRemoved {
                    channel: Some((i & 0xff) as u8),
                }
                .encode(),
            )
            .unwrap();
    }
    let info = journal.info();
    assert!(info.first > 0, "journal did not rotate: {info:?}");
    let (code, lines) = run(
        &[
            "watch",
            "--port",
            "test",
            "--from",
            "00000000:0",
            "--for",
            "1",
        ],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert_eq!(
        lines[0],
        format!("gap: journal {:08x} from {}", info.id, info.first)
    );
    assert!(
        lines[1].starts_with(&format!("seq {} ", info.first)),
        "{lines:?}"
    );
    assert_eq!(
        lines.len(),
        (info.next - info.first) as usize + 2,
        "{lines:?}"
    );
    assert_eq!(
        lines.last().unwrap(),
        &format!("cursor {:08x}:{}", info.id, info.next)
    );
}

#[tokio::test]
async fn watch_link_error_prints_cursor() {
    let radio = FakeRadio::new_radio();
    radio
        .journal()
        .append(
            &Event::ChannelRemoved {
                channel: Some(0xa3),
            }
            .encode(),
        )
        .unwrap();
    let info = radio.journal().info();
    radio.set_eof_when_empty(true);
    let (result, lines) = run(
        &["watch", "--port", "test"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(lines, vec![format!("cursor {:08x}:{}", info.id, info.next)]);
}

#[tokio::test]
async fn watch_prints_cursor_on_cancel() {
    let radio = FakeRadio::new_radio();
    radio
        .journal()
        .append(
            &Event::ChannelRemoved {
                channel: Some(0xa3),
            }
            .encode(),
        )
        .unwrap();
    let info = radio.journal().info();
    let clock = AutoClock::new();
    let time = FakeTime(WALL0);
    let mut r = match Radio::connect(radio.clone(), clock, false, &time).await {
        Ok(r) => r,
        Err(_) => panic!("connect failed"),
    };
    let mut buf = Vec::new();
    let code = match r.op_watch_with_cancel(None, None, &mut buf, async {}).await {
        Ok(c) => c,
        Err(_) => panic!("watch failed"),
    };
    assert_eq!(code, 0);
    let text = String::from_utf8(buf).unwrap();
    let lines: Vec<String> = text.lines().map(String::from).collect();
    assert_eq!(lines, vec![format!("cursor {:08x}:{}", info.id, info.next)]);
}

#[tokio::test]
async fn watch_first_read_events_error_prints_from_journal_cursor() {
    let radio = FakeRadio::new_radio();
    radio.drop_replies_for_op(OP_READ_EVENTS);
    let (result, lines) = run(
        &["watch", "--port", "test", "--from", "abcd1234:7"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(lines, vec!["cursor abcd1234:7"]);
}

#[tokio::test]
async fn watch_gap_during_resync_prints_gap_line() {
    let radio = FakeRadio::new_radio();
    let journal = radio.journal();
    journal
        .append(
            &Event::ChannelRemoved {
                channel: Some(0xa3),
            }
            .encode(),
        )
        .unwrap();
    let big = Event::Heard {
        channel: Some(0xa3),
        received: WALL0,
        payload: vec![0x5a; 300],
    };
    assert!(big.encode().len() > 165);
    journal.append(&big.encode()).unwrap();
    radio.drop_push_part(1, 0);
    radio.gap_on_read_events_call(2);
    let info = journal.info();
    let from_arg = format!("{:08x}:0", info.id);
    let (code, lines) = run(
        &["watch", "--port", "test", "--from", &from_arg, "--for", "1"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    assert_eq!(code.unwrap(), 0);
    assert_ascii(&lines);
    assert_eq!(lines[0], "seq 0 ch a3 channel removed");
    assert_eq!(
        lines[1],
        format!("gap: journal {:08x} from {}", info.id, info.first)
    );
    assert!(lines.iter().skip(2).any(|l| l.starts_with("seq 1 ")));
    assert_eq!(
        lines.last().unwrap(),
        &format!("cursor {:08x}:{}", info.id, info.next)
    );
}

#[tokio::test]
async fn report_times_out_without_report_done() {
    let radio = FakeRadio::new_radio();
    radio.set_emit_report(true);
    radio.drop_push_part(4, 0);
    radio
        .journal()
        .append(
            &Event::ChannelRemoved {
                channel: Some(0x01),
            }
            .encode(),
        )
        .unwrap();
    let (result, lines) = run(
        &["report", "--port", "test"],
        &radio,
        AutoClock::new(),
        SEED_SEND,
    )
    .await;
    let e = result.unwrap_err().to_string();
    assert!(e.contains("ReportDone"), "{e}");
    assert!(lines.iter().any(|l| l.contains("state ")), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("report done")));
}

#[test]
fn help_text_lists_every_op() {
    let args = vec!["--help".to_string()];
    assert!(matches!(parse_args(&args).unwrap(), Parsed::Help));
    for op in [
        "hello",
        "status",
        "join",
        "leave",
        "send",
        "try-again",
        "watch",
        "report",
    ] {
        assert!(HELP.contains(op), "help missing {op}");
    }
}

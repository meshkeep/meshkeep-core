//! End to end on a scripted companion and a fake clock: no real device, address or wait.

use std::cell::Cell;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use meshkeep_companion::{FakeClock, Transport, codes};
use meshkeep_core::link::{self, Announce, LinkHeader, LinkKind};
use meshkeep_core::record::{Content, RecordHeader};
use meshkeep_core::sync::{SyncInput, SyncOutput};
use meshkeep_core::{
    PT_GRP_DATA, PT_RAW_CUSTOM, Path, PathBook, RawPacket, Route, StoreEpoch, content_hash,
};

use super::*;

const D1: DepotId = DepotId([0xd1, 1, 1, 1]);
const E1: StoreEpoch = StoreEpoch(0x1111);
const OWN: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
const WALL0: u32 = 1_800_000_000;
const SECRET: [u8; 16] = [7; 16];

#[derive(Default)]
struct Shared {
    incoming: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    /// Secret already in each slot, for `get_channel`.
    slots: Vec<[u8; 16]>,
    /// Frames for `sync_next_message`, as a companion's offline queue holds them.
    queued: VecDeque<Vec<u8>>,
    /// An empty queue waits instead of failing, as a quiet serial line does.
    quiet: bool,
}

/// A companion that answers commands the way the firmware does and lets the test inject pushes.
#[derive(Clone, Default)]
struct ScriptRadio(Arc<Mutex<Shared>>);

impl ScriptRadio {
    fn new() -> Self {
        let r = Self::default();
        r.0.lock().unwrap().slots = vec![[0; 16]; 4];
        r
    }

    /// Queues a channel record as the companion's offline queue holds it
    /// (`RESP_CODE_CHANNEL_DATA_RECV`).
    fn queue_record(&self, p: &RawPacket) {
        let data = channel::open(&keys(), &p.payload).unwrap();
        let mut f = vec![codes::resp::CHANNEL_DATA_RECV, 40, 0, 0, 0, 0xff];
        f.extend_from_slice(&channel::DATA_TYPE.to_le_bytes());
        f.push(data.len() as u8);
        f.extend_from_slice(&data);
        self.0.lock().unwrap().queued.push_back(f);
    }

    fn push_rx(&self, raw: &[u8]) {
        let mut f = vec![codes::push::LOG_RX_DATA, 40, 0xc8];
        f.extend_from_slice(raw);
        self.0.lock().unwrap().incoming.push_back(f);
    }

    /// Raw packets the client asked the radio to send.
    fn raw_sent(&self) -> Vec<RawPacket> {
        self.0
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|f| f[0] == codes::cmd::SEND_RAW_PACKET)
            .map(|f| RawPacket::decode(&f[2..]).unwrap())
            .collect()
    }

    fn commands(&self, code: u8) -> usize {
        self.0
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|f| f[0] == code)
            .count()
    }
}

impl Transport for ScriptRadio {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.sent.push(frame.to_vec());
        let reply: Vec<u8> = match frame[0] {
            codes::cmd::APP_START => {
                let mut f = vec![0u8; 58];
                f[0] = codes::resp::SELF_INFO;
                f[4..8].copy_from_slice(&OWN);
                f
            }
            codes::cmd::DEVICE_QUERY => {
                let mut f = vec![0u8; 82];
                f[0] = codes::resp::DEVICE_INFO;
                f[1] = 9;
                f[3] = s.slots.len() as u8;
                f
            }
            codes::cmd::GET_CHANNEL => match s.slots.get(frame[1] as usize) {
                Some(secret) => {
                    let mut f = vec![0u8; 50];
                    f[0] = codes::resp::CHANNEL_INFO;
                    f[1] = frame[1];
                    f[34..].copy_from_slice(secret);
                    if *secret != [0u8; 16] {
                        // A used slot has a name.
                        f[2] = b'x';
                    }
                    f
                }
                None => vec![codes::resp::ERR, 2],
            },
            codes::cmd::SET_CHANNEL => {
                let mut secret = [0u8; 16];
                secret.copy_from_slice(&frame[34..50]);
                s.slots[frame[1] as usize] = secret;
                vec![codes::resp::OK]
            }
            codes::cmd::SYNC_NEXT_MESSAGE => s
                .queued
                .pop_front()
                .unwrap_or_else(|| vec![codes::resp::NO_MORE_MESSAGES]),
            _ => vec![codes::resp::OK],
        };
        s.incoming.push_back(reply);
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        let (frame, quiet) = {
            let mut s = self.0.lock().unwrap();
            (s.incoming.pop_front(), s.quiet)
        };
        match frame {
            Some(f) => Ok(f),
            None if quiet => std::future::pending().await,
            None => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
        }
    }
}

/// Fake host time, shared with the test so it can move the clocks.
#[derive(Clone)]
struct FakeTime(Rc<Cell<(u64, u32)>>);

impl FakeTime {
    fn new(wall: u32) -> Self {
        Self(Rc::new(Cell::new((1_000, wall))))
    }

    fn advance_s(&self, s: u32) {
        let (m, w) = self.0.get();
        self.0.set((m + u64::from(s) * 1000, w + s));
    }

    fn set_wall(&self, w: u32) {
        let (m, _) = self.0.get();
        self.0.set((m, w));
    }
}

impl Time for FakeTime {
    fn mono_ms(&self) -> Millis {
        self.0.get().0
    }
    fn unix(&self) -> u32 {
        self.0.get().1
    }
}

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
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn invite() -> Invite {
    let mut depots = heapless::Vec::new();
    depots.push(D1).unwrap();
    Invite {
        version: 1,
        secret: ChannelSecret(SECRET),
        valid_from: WALL0 - 3600,
        valid_until: WALL0 + 86_400,
        depots,
        region: heapless::String::new(),
        event_name: heapless::String::try_from("Test Event").unwrap(),
        espnow_channel: None,
    }
}

fn keys() -> MemberKeys {
    MemberKeys::derive(&ChannelSecret(SECRET))
}

/// Removes the directories made by this test's thread when the thread ends, so reruns and
/// parallel tests never share or inherit one.
struct Cleanup(std::cell::RefCell<Vec<PathBuf>>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in self.0.borrow().iter() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

thread_local! {
    static CLEANUP: Cleanup = const { Cleanup(std::cell::RefCell::new(Vec::new())) };
}

fn unique_dir(prefix: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&d);
    CLEANUP.with(|c| c.0.borrow_mut().push(d.clone()));
    d
}

fn temp(name: &str) -> StateDir {
    let p = unique_dir(&format!("mkhost-test-{name}"));
    fs::create_dir_all(&p).unwrap();
    StateDir::new(p)
}

/// A state directory with the invite stored and the depot's epoch already confirmed.
fn joined(name: &str) -> StateDir {
    let dir = temp(name);
    dir.write("invite.txt", invite().to_text().as_bytes())
        .unwrap();
    let mut sync = MemberSync::new(keys(), D1, SyncTimers::default());
    let mut paths = PathBook::new();
    let mut rng = Xorshift(0x5eed_0002_cafe_f00d);
    let out = sync.handle(
        1_000,
        SyncInput::EpochConfirmed {
            epoch: E1,
            depot_time: 5000,
        },
        &mut paths,
        &mut rng,
    );
    let value = out
        .iter()
        .find_map(|o| match o {
            SyncOutput::Persist { value } => Some(value.clone()),
            _ => None,
        })
        .expect("sync record");
    dir.write(&format!("sync/{}", hex(&D1.0)), &value).unwrap();
    dir
}

async fn start(
    dir: &StateDir,
    radio: &ScriptRadio,
    time: &FakeTime,
) -> Client<ScriptRadio, FakeClock, Xorshift> {
    start_result(dir, radio, time).await.unwrap()
}

/// `Client::start` with the line quiet while it drains, and the fake clock moved on so
/// the drain ends.
async fn start_result(
    dir: &StateDir,
    radio: &ScriptRadio,
    time: &FakeTime,
) -> Result<Client<ScriptRadio, FakeClock, Xorshift>> {
    let clock = FakeClock::new();
    radio.0.lock().unwrap().quiet = true;
    let (r, ()) = tokio::join!(
        Client::start(
            StateDir::new(dir.root()),
            radio.clone(),
            clock.clone(),
            Box::new(time.clone()),
            Xorshift(0x5eed_0001_d00d_beef),
        ),
        async {
            for _ in 0..3 {
                tokio::task::yield_now().await;
                clock.advance(500);
            }
        }
    );
    radio.0.lock().unwrap().quiet = false;
    r
}

fn empty_path() -> Path {
    Path::from_wire(0, &[]).unwrap()
}

/// A flood as a repeater passes it on.
fn echo(p: &RawPacket) -> Vec<u8> {
    RawPacket {
        route: Route::Flood,
        payload_type: p.payload_type,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload: p.payload.clone(),
    }
    .encode()
    .unwrap()
    .to_vec()
}

/// A zero-hop announcement from the depot listing one held packet.
fn announce(counter: u32, held: &RawPacket) -> Vec<u8> {
    let hash = content_hash(&held.payload);
    let mut prefixes = heapless::Vec::new();
    prefixes.push(hash.prefix()).unwrap();
    let ann = Announce {
        depot_time: 5100,
        oldest_age: 0,
        held: 1,
        newest_index: 1,
        fingerprint: 0,
        via: empty_path(),
        prefixes,
    };
    let hdr = LinkHeader {
        kind: LinkKind::Announce,
        depot: D1,
        epoch: E1,
        n: counter.to_le_bytes(),
    };
    let payload = link::seal(&keys().link(D1), &hdr, 0, &ann.encode_body(), true, 0).unwrap();
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: empty_path(),
        payload: payload.iter().copied().collect(),
    }
    .encode()
    .unwrap()
    .to_vec()
}

fn floods(radio: &ScriptRadio) -> Vec<RawPacket> {
    radio
        .raw_sent()
        .into_iter()
        .filter(|p| p.payload_type == PT_GRP_DATA && p.route == Route::Flood)
        .collect()
}

fn text_record(prefix: [u8; 4], seq: u32, text: &str) -> RawPacket {
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: prefix,
        sender_epoch: 0x0102,
        sequence: seq,
        timestamp: WALL0,
    };
    let content = Content::Text(heapless::String::try_from(text).unwrap());
    let rec = record::build(&keys(), &hdr, &content).unwrap();
    let payload = channel::seal(&keys(), &rec).unwrap();
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload: payload.iter().copied().collect(),
    }
}

fn all_lines(c: &mut Client<ScriptRadio, FakeClock, Xorshift>) -> Vec<String> {
    c.take_lines()
}

#[tokio::test]
async fn send_floods_once_echo_is_sent_announcement_is_stored() {
    let dir = joined("send");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    c.send("hello").await.unwrap();
    assert_eq!(all_lines(&mut c), vec!["state me/0 queued"]);
    let sent = floods(&radio);
    assert_eq!(sent.len(), 1, "one flood");

    radio.push_rx(&echo(&sent[0]));
    c.pump().await.unwrap();
    assert_eq!(all_lines(&mut c), vec!["state me/0 sent"]);
    assert_eq!(floods(&radio).len(), 1, "still one flood");

    radio.push_rx(&announce(1, &sent[0]));
    c.pump().await.unwrap();
    assert_eq!(all_lines(&mut c), vec!["state me/0 stored 1"]);
    assert_eq!(c.history_lines(), vec!["msg me/0 hello [stored 1]"]);
    assert_eq!(floods(&radio).len(), 1, "never flooded twice");
}

#[tokio::test]
async fn records_queued_while_the_host_was_away_are_taken_at_start() {
    let dir = joined("queued");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    radio.queue_record(&text_record(
        [0x11, 0x22, 0x33, 0x44],
        0,
        "while you were out",
    ));
    radio.queue_record(&text_record([0x11, 0x22, 0x33, 0x44], 1, "and this"));
    let mut c = start(&dir, &radio, &time).await;
    assert_eq!(
        c.history_lines(),
        vec![
            "msg 11223344/0 while you were out",
            "msg 11223344/1 and this"
        ]
    );
    assert_eq!(radio.commands(codes::cmd::SYNC_NEXT_MESSAGE), 3);

    // The same record again, from the radio log, shows once.
    radio.push_rx(
        &text_record([0x11, 0x22, 0x33, 0x44], 1, "and this")
            .encode()
            .unwrap(),
    );
    c.pump().await.unwrap();
    assert_eq!(c.history_lines().len(), 2);
}

#[tokio::test]
async fn restart_restores_state() {
    let dir = joined("restart");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    c.send("hello").await.unwrap();
    let sent = floods(&radio);
    radio.push_rx(&echo(&sent[0]));
    c.pump().await.unwrap();
    c.take_lines();
    drop(c);

    // A later run, a new connection, the same state directory.
    time.advance_s(30);
    let radio2 = ScriptRadio::new();
    let mut c = start(&dir, &radio2, &time).await;
    assert_eq!(c.take_lines(), vec!["state me/0 sent"]);
    assert_eq!(c.history_lines(), vec!["msg me/0 hello [sent]"]);
    assert!(
        floods(&radio2).is_empty(),
        "a flooded message is not flooded again"
    );

    radio2.push_rx(&announce(1, &sent[0]));
    c.pump().await.unwrap();
    assert_eq!(c.take_lines(), vec!["state me/0 stored 1"]);

    // The next message continues the sender stream.
    c.send("again").await.unwrap();
    assert_eq!(
        c.history_lines(),
        vec!["msg me/0 hello [stored 1]", "msg me/1 again [queued]"]
    );
    // It goes once the turnaround after the announcement is over.
    time.advance_s(1);
    c.tick().await.unwrap();
    assert_eq!(floods(&radio2).len(), 1);
}

#[tokio::test]
async fn send_outside_validity_window_is_refused() {
    let dir = joined("window");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    time.set_wall(WALL0 + 86_400 + 1);
    let e = c.send("late").await.unwrap_err().to_string();
    assert!(e.starts_with("refused: outside invite window"), "{e}");
    assert!(!e.contains('\n'));
    assert!(radio.raw_sent().is_empty());
    time.set_wall(WALL0 - 3601);
    assert!(c.send("early").await.is_err());
    assert!(radio.raw_sent().is_empty());
}

#[tokio::test]
async fn heard_messages_and_gaps_are_printed_and_kept() {
    let dir = joined("gaps");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    let other = [1, 2, 3, 4];
    radio.push_rx(&text_record(other, 0, "first").encode().unwrap());
    radio.push_rx(&text_record(other, 3, "fourth").encode().unwrap());
    // The same packet heard again through another repeater adds nothing.
    radio.push_rx(&text_record(other, 3, "fourth").encode().unwrap());
    c.pump().await.unwrap();
    let lines = c.take_lines();
    assert_eq!(
        lines,
        vec![
            "msg 01020304/0 first",
            "msg 01020304/3 fourth",
            "gap 01020304/1 missing",
            "gap 01020304/2 missing",
        ]
    );
    let expect = vec![
        "msg 01020304/0 first",
        "gap 01020304/1-2 missing",
        "msg 01020304/3 fourth",
    ];
    assert_eq!(c.history_lines(), expect);
    // `history` reads the same from disk with no radio.
    assert_eq!(history(&dir).unwrap(), expect);
    assert!(lines.iter().all(|l| l.is_ascii()));
}

#[tokio::test]
async fn status_shows_checked_epoch_and_path_per_depot() {
    let dir = joined("status");
    assert_eq!(
        status(&dir).unwrap(),
        vec!["depot d1010101 checked never epoch 1111 path -"]
    );
    dir.write(&format!("checked/{}", hex(&D1.0)), &WALL0.to_le_bytes())
        .unwrap();
    dir.write(&format!("path/{}", hex(&D1.0)), &[0x12, 0x34])
        .unwrap();
    assert_eq!(
        status(&dir).unwrap(),
        vec![format!(
            "depot d1010101 checked {} epoch 1111 path 1234",
            fmt_utc(WALL0)
        )]
    );
}

#[tokio::test]
async fn join_loads_the_channel_into_a_free_slot_and_stores_the_invite() {
    let dir = temp("join");
    let radio = ScriptRadio::new();
    radio.0.lock().unwrap().slots[0] = [9; 16];
    let time = FakeTime::new(WALL0);
    let lines = join(
        &dir,
        radio.clone(),
        FakeClock::new(),
        &time,
        &mut Xorshift(0x5eed_0003_1234_5678),
        &invite().to_text(),
    )
    .await
    .unwrap();
    assert_eq!(radio.0.lock().unwrap().slots[1], SECRET);
    assert_eq!(radio.commands(codes::cmd::SET_CHANNEL), 1);
    assert_eq!(dir.read("meta").unwrap(), b"slot=1\n");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("joined Test Event slot 1 depots 1 valid "));
    assert_eq!(dir.load_invite().unwrap().secret.0, SECRET, "invite stored");
    assert!(read_stream(&dir).is_some());

    // A reissued invite on the same channel keeps the outbox and slot.
    let mut reissued = invite();
    reissued.version += 1;
    reissued.depots.push(DepotId([0xd2, 2, 2, 2])).unwrap();
    dir.write("outbox/pending", b"unconfirmed").unwrap();
    join(
        &dir,
        radio.clone(),
        FakeClock::new(),
        &time,
        &mut Xorshift(1),
        &reissued.to_text(),
    )
    .await
    .unwrap();
    assert_eq!(dir.load_invite().unwrap().depots, reissued.depots);
    assert_eq!(dir.read("outbox/pending").unwrap(), b"unconfirmed");
    assert_eq!(radio.commands(codes::cmd::SET_CHANNEL), 1);
}

#[tokio::test]
async fn join_preserves_state_if_channel_is_different_or_unknown() {
    let mut other = invite();
    other.secret = ChannelSecret([0xb5; 16]);
    for old in [Some(other.to_text()), Some("damaged".to_string()), None] {
        let dir = temp("join-preserve");
        if let Some(text) = &old {
            dir.write("invite.txt", text.as_bytes()).unwrap();
        }
        dir.write("outbox/pending", b"unconfirmed").unwrap();
        dir.write("log", b"history").unwrap();
        let radio = ScriptRadio::new();
        let result = join(
            &dir,
            radio.clone(),
            FakeClock::new(),
            &FakeTime::new(WALL0),
            &mut Xorshift(1),
            &invite().to_text(),
        )
        .await;
        assert_eq!(dir.read("outbox/pending").unwrap(), b"unconfirmed");
        assert_eq!(dir.read("log").unwrap(), b"history");
        assert_eq!(dir.read("invite.txt"), old.map(String::into_bytes));
        assert!(radio.0.lock().unwrap().sent.is_empty());
        assert!(result.unwrap_err().to_string().contains("--state"));
    }
}

#[test]
fn join_propagates_an_invite_read_error() {
    let dir = temp("join-read-error");
    fs::create_dir(dir.path("invite.txt")).unwrap();
    assert!(matches!(dir.check_join(&invite()), Err(Error::Io(_))));
}

#[tokio::test]
async fn join_without_a_stream_avoids_the_epochs_in_the_outbox() {
    let dir = temp("join-epoch");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let seed = 0x5eed_0003_1234_5678;
    let text = invite().to_text();
    join(
        &dir,
        radio.clone(),
        FakeClock::new(),
        &time,
        &mut Xorshift(seed),
        &text,
    )
    .await
    .unwrap();
    let first = read_stream(&dir).unwrap().epoch;
    // The stream file is lost; a message of that epoch is still in the outbox.
    fs::remove_file(dir.path("stream")).unwrap();
    let mut id = [0u8; 14];
    id[..2].copy_from_slice(&first.to_le_bytes());
    dir.write(&format!("outbox/{}", hex(&id)), b"x").unwrap();
    join(
        &dir,
        radio,
        FakeClock::new(),
        &time,
        &mut Xorshift(seed),
        &text,
    )
    .await
    .unwrap();
    assert_ne!(read_stream(&dir).unwrap().epoch, first);
}

#[test]
fn utc_format_is_plain_ascii() {
    assert_eq!(fmt_utc(0), "1970-01-01 00:00Z");
    assert_eq!(fmt_utc(1_800_000_000), "2027-01-15 08:00Z");
}

fn long_pieces(prefix: [u8; 4], seq: u32, text: &str) -> Vec<RawPacket> {
    let hdr = RecordHeader {
        version: 1,
        kind: 2,
        attempt: 0,
        sender_prefix: prefix,
        sender_epoch: 0x0102,
        sequence: seq,
        timestamp: WALL0,
    };
    meshkeep_core::fec::coded::encode_long(&keys(), &hdr, text)
        .unwrap()
        .iter()
        .map(|rec| RawPacket {
            route: Route::Flood,
            payload_type: PT_GRP_DATA,
            path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
            payload: channel::seal(&keys(), rec)
                .unwrap()
                .iter()
                .copied()
                .collect(),
        })
        .collect()
}

#[tokio::test]
async fn a_long_message_from_another_member_is_decoded_and_shown_once() {
    let dir = joined("long");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    let text: String = (0..300)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    let pieces = long_pieces([1, 2, 3, 4], 0, &text);
    assert_eq!(pieces.len(), 5);
    // One piece is lost; the other four are heard, one of them twice.
    for p in [&pieces[0], &pieces[2], &pieces[2], &pieces[3], &pieces[4]] {
        radio.push_rx(&p.encode().unwrap());
    }
    c.pump().await.unwrap();
    assert_eq!(c.take_lines(), vec![format!("msg 01020304/0 {text}")]);
    assert_eq!(c.history_lines(), vec![format!("msg 01020304/0 {text}")]);
    drop(c);

    // After a restart the message is still there, from the heard log, and not printed again.
    let radio2 = ScriptRadio::new();
    let mut c = start(&dir, &radio2, &time).await;
    assert!(c.take_lines().is_empty());
    assert_eq!(c.history_lines(), vec![format!("msg 01020304/0 {text}")]);
    assert_eq!(
        history(&dir).unwrap(),
        vec![format!("msg 01020304/0 {text}")]
    );
}

#[tokio::test]
async fn a_malformed_companion_frame_is_noted_and_watching_continues() {
    let dir = joined("badframe");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    radio
        .0
        .lock()
        .unwrap()
        .incoming
        .push_back(vec![codes::push::LOG_RX_DATA]);
    radio.push_rx(&text_record([1, 2, 3, 4], 0, "after").encode().unwrap());
    c.pump().await.unwrap();
    assert_eq!(
        c.take_lines(),
        vec!["note bad frame from companion", "msg 01020304/0 after"]
    );
}

#[tokio::test]
async fn member_text_is_escaped_before_printing() {
    assert_eq!(clean("a\nb\x1b[31m c\u{e9}"), "a\\x0ab\\x1b[31m c\\u{e9}");
    let dir = joined("escape");
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    radio.push_rx(
        &text_record([1, 2, 3, 4], 0, "hi\x1b[2J\nthere")
            .encode()
            .unwrap(),
    );
    c.pump().await.unwrap();
    let lines = c.take_lines();
    assert_eq!(lines, vec!["msg 01020304/0 hi\\x1b[2J\\x0athere"]);
    assert!(
        c.history_lines()
            .iter()
            .all(|l| l.is_ascii() && !l.contains('\x1b'))
    );
}

#[tokio::test]
async fn a_failed_state_write_stops_the_transmit_and_reports_a_fault() {
    let dir = joined("fault");
    // A file where the outbox directory should be makes every record write fail.
    fs::write(dir.root().join("outbox"), b"x").unwrap();
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let mut c = start(&dir, &radio, &time).await;
    let e = c.send("hello").await.unwrap_err().to_string();
    assert!(e.starts_with("fault: state write failed"), "{e}");
    assert!(!e.contains('\n'));
    assert!(radio.raw_sent().is_empty(), "nothing went on air");
    assert!(c.send("again").await.is_err());
    assert!(radio.raw_sent().is_empty());

    // Once the directory can be written, the next retry saves both and they go out.
    fs::remove_file(dir.root().join("outbox")).unwrap();
    time.advance_s(10);
    c.tick().await.unwrap();
    assert_eq!(floods(&radio).len(), 2);
    assert_eq!(dir.list("outbox").len(), 2);
}

#[tokio::test]
async fn state_from_a_newer_version_is_refused_and_left_alone() {
    let dir = joined("newer");
    let newer = [9u8, 1, 2, 3, 4, 5, 6];
    dir.write("stream", &newer).unwrap();
    let radio = ScriptRadio::new();
    let time = FakeTime::new(WALL0);
    let r = start_result(&dir, &radio, &time).await;
    let e = r.err().expect("refused").to_string();
    assert_eq!(e, "refused: state was written by a newer mkhost; update it");
    assert_eq!(dir.read("stream").unwrap(), newer);
    assert!(radio.raw_sent().is_empty());
}

#[tokio::test]
async fn a_stale_answer_on_the_line_does_not_poison_the_start() {
    let dir = joined("stale");
    let radio = ScriptRadio::new();
    // What a killed mkhost left behind: the answer to its last command.
    radio
        .0
        .lock()
        .unwrap()
        .incoming
        .push_back(vec![codes::resp::OK]);
    let time = FakeTime::new(WALL0);
    let clock = FakeClock::new();
    radio.0.lock().unwrap().quiet = true;
    let (drained, ()) = tokio::join!(drain_serial(radio.clone(), clock.clone()), async {
        for _ in 0..3 {
            tokio::task::yield_now().await;
            clock.advance(500);
        }
    });
    radio.0.lock().unwrap().quiet = false;
    let radio = drained.expect("drains");
    start_result(&dir, &radio, &time).await.expect("starts");
    assert_eq!(radio.commands(codes::cmd::APP_START), 1);
}

#[test]
fn send_joins_its_words() {
    let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (_, _, cmd) = parse(args(&["send", "hello", "world", "--wait", "5"])).unwrap();
    let Cmd::Send { text, wait_s } = cmd else {
        panic!("not a send");
    };
    assert_eq!((text.as_str(), wait_s), ("hello world", 5));
    assert!(parse(args(&["send"])).is_err());
}

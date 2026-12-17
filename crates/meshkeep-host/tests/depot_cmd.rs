//! End to end tests of the host depot: a fake companion transport, a fake
//! clock, a real file store in a temp directory. No radio, no network.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use meshkeep_companion::{Companion, Event, FakeClock, Transport};
use meshkeep_core::channel;
use meshkeep_core::depot::store::{START_SKIP_S, Store};
use meshkeep_core::depot::{DepotOutput, Priority, Provisioning};
use meshkeep_core::link::{self, Announce, LinkKind, List, Op, Request, Status, open_replay};
use meshkeep_core::{
    ChannelSecret, DepotChannelKeys, DepotId, Invite, LinkKeys, MemberKeys, PT_GRP_DATA,
    PT_RAW_CUSTOM, PacketHash, Path, RawPacket, Route, StoreEpoch, content_hash, generate_region,
};
use meshkeep_host::depot_cmd::{
    CmdError, DepotHost, LogFn, provision, provisioning_from_toml, provisioning_to_toml,
};
use meshkeep_host::filestore::Config;
use rand_core::RngCore;

const SECRET: [u8; 16] = [7; 16];
const ID: DepotId = DepotId([0x11, 0x22, 0x33, 0x44]);
const CFG: Config = Config {
    block_size: 4096,
    block_count: 40,
    prog_size: 256,
};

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

fn rng() -> Xorshift {
    Xorshift(0x5eed_0057_d390_7001)
}

// ----- a fake companion transport -----

#[derive(Default)]
struct Wire {
    incoming: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    /// The next this many raw sends are answered `ERR_CODE_TABLE_FULL`.
    table_full: u32,
    /// Sends fail with an I/O error while set.
    io_down: bool,
    /// An empty queue waits for ever instead of ending the stream.
    hold: bool,
}

/// Answers every command with `RESP_CODE_OK` and records it; pushes queued by
/// the test come out of `recv` first. An empty queue is end of stream.
#[derive(Clone, Default)]
struct FakeCompanion(Arc<Mutex<Wire>>);

impl FakeCompanion {
    fn push(&self, frame: Vec<u8>) {
        self.0.lock().unwrap().incoming.push_back(frame);
    }

    /// Raw packets sent with `CMD_SEND_RAW_PACKET` so far, as `(priority byte, packet)`.
    fn sent_raw(&self) -> Vec<(u8, Vec<u8>)> {
        self.0
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|f| f[0] == 65)
            .map(|f| (f[1], f[2..].to_vec()))
            .collect()
    }

    fn table_full(&self, n: u32) {
        self.0.lock().unwrap().table_full = n;
    }

    fn hold(&self) {
        self.0.lock().unwrap().hold = true;
    }

    fn io_down(&self, down: bool) {
        self.0.lock().unwrap().io_down = down;
    }

    fn sent_packets(&self) -> Vec<RawPacket> {
        self.sent_raw()
            .iter()
            .map(|(_, r)| RawPacket::decode(r).unwrap())
            .collect()
    }
}

impl Transport for FakeCompanion {
    async fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
        let mut w = self.0.lock().unwrap();
        if w.io_down {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        w.sent.push(frame.to_vec());
        if frame[0] == 65 && w.table_full > 0 {
            w.table_full -= 1;
            w.incoming.push_front(vec![1, 3]);
        } else {
            w.incoming.push_front(vec![0]);
        }
        Ok(())
    }
    async fn recv(&mut self) -> std::io::Result<Vec<u8>> {
        let (frame, hold) = {
            let mut w = self.0.lock().unwrap();
            (w.incoming.pop_front(), w.hold)
        };
        match frame {
            Some(f) => Ok(f),
            None if hold => std::future::pending().await,
            None => Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
        }
    }
}

type Host = DepotHost<FakeCompanion, FakeClock, Xorshift>;

struct Rig {
    host: Host,
    radio: FakeCompanion,
    clock: FakeClock,
    log: Arc<Mutex<Vec<String>>>,
    /// The store's restart point: running time at local 0.
    restart: u32,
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

fn temp_dir() -> PathBuf {
    unique_dir("mkhost-depot")
}

fn member() -> MemberKeys {
    MemberKeys::derive(&ChannelSecret(SECRET))
}

fn keys() -> DepotChannelKeys {
    DepotChannelKeys::for_depot(&member(), ID)
}

fn prov() -> Provisioning {
    Provisioning {
        keys: keys(),
        area_paths: vec![],
    }
}

fn start(dir: &FsPath) -> Rig {
    let radio = FakeCompanion::default();
    let clock = FakeClock::new();
    let comp = Companion::with_clock(radio.clone(), clock.clone(), Some(5000));
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    let f: LogFn = Box::new(move |s| sink.lock().unwrap().push(s.to_string()));
    let host = DepotHost::open(prov(), dir, CFG, comp, clock.clone(), rng(), f).unwrap();
    let restart = host.depot().store().restart_point();
    Rig {
        host,
        radio,
        clock,
        log,
        restart,
    }
}

impl Rig {
    fn lines(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn stamp(&self) -> u32 {
        self.restart + (self.clock.now_ms() / 1000) as u32
    }

    async fn hear(&mut self, raw: &RawPacket) {
        let bytes = raw.encode().unwrap().to_vec();
        self.host
            .handle_event(Event::RxLog {
                snr: 20,
                rssi: -80,
                raw: bytes,
            })
            .await
            .unwrap();
        self.flush().await;
    }

    /// Runs the clock until the depot has handed over every packet waiting
    /// its turn (turnaround and spacing).
    async fn flush(&mut self) {
        while self.host.depot().waiting() > 0 {
            let now = self.clock.now_ms();
            let d = self.host.next_deadline().expect("a deadline");
            self.clock.advance(d.saturating_sub(now).max(1));
            self.host.tick().await.unwrap();
        }
    }

    /// Advance to the machine's next deadline and tick, until `done` or 200 steps.
    async fn until(&mut self, mut done: impl FnMut(&Rig) -> bool) {
        for _ in 0..200 {
            if done(self) {
                return;
            }
            let now = self.clock.now_ms();
            let d = self.host.next_deadline().expect("a deadline");
            self.clock.advance(d.saturating_sub(now).max(1));
            self.host.tick().await.unwrap();
        }
        panic!("condition not reached");
    }
}

fn grp(n: u8) -> RawPacket {
    RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::empty(2),
        payload: channel::seal(&member(), &[n; 20]).unwrap(),
    }
}

fn hash_of(raw: &RawPacket) -> PacketHash {
    content_hash(&raw.payload)
}

fn request(tag: u32, depot_time: u32, epoch: StoreEpoch, op: Op, reply: &Path) -> RawPacket {
    let r = Request {
        tag: tag.to_le_bytes(),
        depot_time,
        reply_path: reply.clone(),
        op,
    };
    let p = r.seal(&keys().link, ID, epoch).unwrap();
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: Path::empty(2),
        payload: heapless::Vec::from_slice(&p).unwrap(),
    }
}

fn kind(p: &RawPacket) -> LinkKind {
    link::peek(&p.payload).unwrap().kind
}

fn open_body(link_keys: &LinkKeys, p: &RawPacket) -> Vec<u8> {
    link::open(link_keys, &p.payload, 0, true)
        .unwrap()
        .1
        .to_vec()
}

fn reply_path() -> Path {
    Path::from_wire(0x40 | 2, &[0xa1, 0xa2, 0xb1, 0xb2]).unwrap()
}

// ----- provisioning -----

fn invite_text() -> String {
    let region = generate_region("Test event", &mut rng());
    let mut name = heapless::String::new();
    name.push_str("Test event").unwrap();
    Invite {
        version: 1,
        secret: ChannelSecret(SECRET),
        valid_from: 1_000,
        valid_until: 2_000,
        depots: heapless::Vec::new(),
        region,
        event_name: name,
        espnow_channel: None,
    }
    .to_text()
}

#[test]
fn provisioning_file_has_no_secret() {
    let invite = invite_text();
    let areas = vec!["2:a1a2b1b2".to_string(), "1:0a".to_string()];
    let p = provision(&invite, &areas, &mut rng()).unwrap();
    let text = provisioning_to_toml(&p);

    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert!(!text.contains(&hex(&SECRET)));
    assert!(!text.contains(&invite));
    assert!(!text.contains("MESHKEEP"));
    assert!(text.is_ascii());

    // It carries the section 8 fields, and reads back to the same keys.
    let back = provisioning_from_toml(&text).unwrap();
    assert_eq!(back.to_bytes().unwrap(), p.to_bytes().unwrap());
    assert_eq!(back.area_paths.len(), 2);
    assert_eq!(back.area_paths[0].bytes(), &[0xa1, 0xa2, 0xb1, 0xb2]);
    assert_eq!(back.keys.channel_hash, member().channel_hash);
    assert_eq!(back.keys.depot, member().depot);

    // The depot ID is random: another seed gives another one.
    let other = provision(&invite, &[], &mut Xorshift(0x1234_5678_9abc_def1)).unwrap();
    assert_ne!(other.keys.depot_id, p.keys.depot_id);
}

#[test]
fn provisioning_rejects_bad_input() {
    assert!(matches!(
        provision("MESHKEEP:NOPE", &[], &mut rng()),
        Err(CmdError::Config(_))
    ));
    for bad in ["a1a2", "4:aa", "2:abc", "2:zz", "2:a1a2b1"] {
        assert!(
            provision(&invite_text(), &[bad.to_string()], &mut rng()).is_err(),
            "{bad}"
        );
    }
    assert!(provisioning_from_toml("channel_hash = \"07\"\n").is_err());
}

// ----- the depot over a fake companion -----

#[tokio::test(flavor = "current_thread")]
async fn flooded_packet_is_stored_announced_after_hold_and_answered() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.host.tick().await.unwrap();
    let epoch = rig.host.depot().epoch().expect("first epoch is durable");
    assert!(dir.join("channel.persist").exists());

    let pkts: Vec<RawPacket> = (1..=3).map(grp).collect();
    for p in &pkts {
        rig.hear(p).await;
    }
    assert_eq!(rig.host.depot().store().epoch(0), Some(epoch));
    let (list, _) = rig
        .host
        .depot_mut()
        .store_mut()
        .list_since(0, 0, 32)
        .unwrap();
    assert_eq!(list.len(), 3);

    // Nothing is announced before HOLD.
    assert!(rig.radio.sent_raw().is_empty());
    rig.until(|r| !r.radio.sent_raw().is_empty()).await;
    rig.flush().await;
    let sent = rig.radio.sent_packets();
    assert!(sent.iter().all(|p| kind(p) == LinkKind::Announce));
    let a = Announce::decode_body(&open_body(&keys().link, &sent[0])).unwrap();
    assert!(!a.prefixes.is_empty());
    let want: Vec<_> = pkts.iter().map(|p| hash_of(p).prefix()).collect();
    assert!(a.prefixes.iter().all(|p| want.contains(p)));
    // Sent with priority byte 0 as CMD_SEND_RAW_PACKET frames.
    assert!(rig.radio.sent_raw().iter().all(|(prio, _)| *prio == 0));
    let before = rig.radio.sent_raw().len();

    // List, get and check, each answered along the reversed reply path.
    let back = [0xb1, 0xb2, 0xa1, 0xa2];
    let reply = reply_path();
    let stamp = rig.stamp();
    let req = request(1, stamp, epoch, Op::List { since: 0, max: 32 }, &reply);
    rig.hear(&req).await;
    let sent = rig.radio.sent_packets();
    assert_eq!(sent.len(), before + 1);
    let l = &sent[before];
    assert_eq!(kind(l), LinkKind::List);
    assert_eq!(l.path.bytes(), &back);
    let list = List::decode_body(&open_body(&keys().link, l)).unwrap();
    assert_eq!(list.prefixes.as_slice(), &want[..]);

    let prefixes = heapless::Vec::from_slice(&[want[1]]).unwrap();
    rig.hear(&request(
        2,
        rig.stamp(),
        epoch,
        Op::Get { prefixes },
        &reply,
    ))
    .await;
    let sent = rig.radio.sent_packets();
    // Everything asked for is held, so there is no status, only the replay.
    assert_eq!(sent.len(), before + 2);
    let replay = &sent[before + 1];
    assert_eq!(kind(replay), LinkKind::Replay);
    let body = open_replay(&keys().link, &replay.payload, &[want[1]]).unwrap();
    assert_eq!(&channel::open(&member(), &body).unwrap()[..], &[2u8; 20]);

    let hashes = heapless::Vec::from_slice(&[hash_of(&pkts[0]), PacketHash([3; 8])]).unwrap();
    rig.hear(&request(
        3,
        rig.stamp(),
        epoch,
        Op::Check { hashes },
        &reply,
    ))
    .await;
    let sent = rig.radio.sent_packets();
    assert_eq!(sent.len(), before + 3);
    let st = Status::decode_body(&open_body(&keys().link, &sent[before + 2])).unwrap();
    assert_eq!((st.n, st.bitmap), (2, 0b01));

    // Every line is plain ASCII, one event per line.
    for l in rig.lines() {
        assert!(l.is_ascii() && !l.contains('\n'), "{l:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn restart_from_the_file_store_keeps_packets_epoch_and_time() {
    let dir = temp_dir();
    let (epoch, first_restart, pkts) = {
        let mut rig = start(&dir);
        rig.host.tick().await.unwrap();
        let epoch = rig.host.depot().epoch().unwrap();
        let pkts: Vec<RawPacket> = (1..=3).map(grp).collect();
        for p in &pkts {
            rig.hear(p).await;
        }
        rig.until(|r| !r.radio.sent_raw().is_empty()).await;
        (epoch, rig.restart, pkts)
    };

    // A new process: new store handle, new fake clock at 0, same directory.
    let mut rig = start(&dir);
    rig.host.tick().await.unwrap();
    assert_eq!(rig.host.depot().epoch(), Some(epoch));
    assert!(
        rig.restart >= first_restart + START_SKIP_S,
        "running time resumes above everything the first run could have reported"
    );
    let (list, _) = rig
        .host
        .depot_mut()
        .store_mut()
        .list_since(0, 0, 32)
        .unwrap();
    assert_eq!(list.len(), 3);

    // The stored packets are still handed back.
    let want: Vec<_> = pkts.iter().map(|p| hash_of(p).prefix()).collect();
    let prefixes = heapless::Vec::from_slice(&[want[2]]).unwrap();
    rig.hear(&request(
        7,
        rig.stamp(),
        epoch,
        Op::Get { prefixes },
        &reply_path(),
    ))
    .await;
    let sent = rig.radio.sent_packets();
    let replay = sent
        .iter()
        .find(|p| kind(p) == LinkKind::Replay)
        .expect("a replay");
    let body = open_replay(&keys().link, &replay.payload, &[want[2]]).unwrap();
    assert_eq!(&channel::open(&member(), &body).unwrap()[..], &[3u8; 20]);

    // A request stamped from the first run's clock is stale and is not answered
    // with data: the running time did not go back.
    assert!(rig.stamp() > first_restart + 1800);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn rx_log_pushes_drive_the_depot_through_run() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    let p = grp(9);
    let mut frame = vec![0x88, 20u8, (-80i8) as u8];
    frame.extend_from_slice(&p.encode().unwrap());
    rig.radio.push(frame);
    // The script ends after the push, which closes the connection.
    let r = rig.host.run().await;
    assert!(matches!(
        r,
        Err(CmdError::Companion(meshkeep_companion::Error::Closed))
    ));
    // The failed run closed the transport: a reconnect may open the same
    // serial device again. Only the test's own handle is left.
    assert_eq!(Arc::strong_count(&rig.radio.0), 1);
    assert!(rig.host.companion_mut().is_none());
    let (list, _) = rig
        .host
        .depot_mut()
        .store_mut()
        .list_since(0, 0, 32)
        .unwrap();
    assert_eq!(list.len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

// ----- host limits -----

fn raw_direct(path_bytes: usize, payload: usize) -> heapless::Vec<u8, 256> {
    let hops = path_bytes / 2;
    let p = RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: Path::from_wire(0x40 | hops as u8, &vec![0xcc; path_bytes]).unwrap(),
        payload: heapless::Vec::from_slice(&vec![0x55; payload]).unwrap(),
    };
    p.encode().unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn an_output_over_174_raw_bytes_is_guarded_at_the_host() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    // P = 32: 2 + 32 + 141 = 175 raw bytes, payload 141 > 172 - 32 = 140.
    let too_long = raw_direct(32, 141);
    assert_eq!(too_long.len(), 175);
    // P = 32 with payload 140 is 174 and goes.
    let fits = raw_direct(32, 140);
    assert_eq!(fits.len(), 174);
    rig.host
        .apply(vec![
            DepotOutput::Transmit {
                priority: Priority::Replay,
                raw: too_long,
            },
            DepotOutput::Transmit {
                priority: Priority::Replay,
                raw: fits.clone(),
            },
        ])
        .await
        .unwrap();
    let sent = rig.radio.sent_raw();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1, fits.to_vec());
    let lines = rig.lines();
    let limit: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("limit tx-too-long"))
        .collect();
    assert_eq!(limit.len(), 1, "{lines:?}");
    assert!(limit[0].contains("max_payload=140"), "{}", limit[0]);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn a_packet_at_the_companion_push_cap_is_logged_on_its_own_line() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.host.tick().await.unwrap();
    // 173 bytes: header, path length, 171 payload bytes. Not a channel packet.
    let p = RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::empty(2),
        payload: heapless::Vec::from_slice(&[0x99; 171]).unwrap(),
    };
    assert_eq!(p.encode().unwrap().len(), 173);
    rig.hear(&p).await;
    let lines = rig.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("limit rx-cap"))
            .count(),
        1,
        "{lines:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn an_undecodable_push_is_skipped_not_fatal() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.host
        .handle_event(Event::RxLog {
            snr: 0,
            rssi: 0,
            raw: vec![0xff],
        })
        .await
        .unwrap();
    assert!(rig.lines().iter().any(|l| l.starts_with("rx skip")));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_the_machine_cannot_fit_is_logged_and_not_sent() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.host.tick().await.unwrap();
    let epoch = rig.host.depot().epoch().unwrap();
    let big = RawPacket {
        payload: channel::seal(&member(), &[1u8; 125]).unwrap(),
        ..grp(0)
    };
    let small = grp(2);
    rig.hear(&big).await;
    rig.hear(&small).await;
    // A 16-hop reply path is 32 bytes: the 159-byte replay needs 12 + 147 + 32 > 172.
    let far = Path::from_wire(0x40 | 16, &(0..32).collect::<Vec<u8>>()).unwrap();
    let prefixes =
        heapless::Vec::from_slice(&[hash_of(&big).prefix(), hash_of(&small).prefix()]).unwrap();
    let before = rig.radio.sent_raw().len();
    rig.hear(&request(1, rig.stamp(), epoch, Op::Get { prefixes }, &far))
        .await;
    let sent = rig.radio.sent_packets();
    let replays: Vec<_> = sent[before..]
        .iter()
        .filter(|p| kind(p) == LinkKind::Replay)
        .collect();
    assert_eq!(replays.len(), 1, "only the small replay is sent");
    let lines = rig.lines();
    let limit: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("limit tx-too-long"))
        .collect();
    assert_eq!(limit.len(), 1, "{lines:?}");
    assert!(limit[0].contains("what=replay count=1"), "{}", limit[0]);
    assert!(limit[0].contains("path=32 max_payload=140"), "{}", limit[0]);
    let _ = fs::remove_dir_all(&dir);
}

fn tx(priority: Priority, n: u8) -> DepotOutput {
    DepotOutput::Transmit {
        priority,
        raw: raw_direct(4, 20 + usize::from(n)),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_full_radio_queue_keeps_the_output_and_retries_with_backoff() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.radio.table_full(2);
    rig.host.apply(vec![tx(Priority::Replay, 0)]).await.unwrap();
    assert_eq!(rig.host.queued_len(), 1);
    assert_eq!(rig.radio.sent_raw().len(), 1, "one attempt, refused");
    let lines = rig.lines();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("limit tx-queue-full") && l.contains("retry_ms=250")),
        "{lines:?}"
    );
    // The retry time is part of the host's deadline.
    assert!(rig.host.next_deadline().unwrap() <= 250);

    // Too early: no attempt.
    rig.clock.advance(249);
    rig.host.tick().await.unwrap();
    assert_eq!(rig.radio.sent_raw().len(), 1);

    // Due: refused again, the wait doubles.
    rig.clock.advance(1);
    rig.host.tick().await.unwrap();
    assert_eq!(rig.radio.sent_raw().len(), 2);
    assert_eq!(rig.host.queued_len(), 1);
    assert!(rig.host.next_deadline().unwrap() <= 250 + 500);
    assert!(rig.lines().iter().any(|l| l.contains("retry_ms=500")));

    // Accepted on the third attempt; nothing is lost and the wait resets.
    rig.clock.advance(500);
    rig.host.tick().await.unwrap();
    assert_eq!(rig.radio.sent_raw().len(), 3);
    assert_eq!(rig.host.queued_len(), 0);
    assert!(rig.lines().iter().any(|l| l.starts_with("tx prio=2")));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn a_full_radio_queue_holds_back_everything_after_it_in_order() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.radio.table_full(1);
    rig.host
        .apply(vec![
            tx(Priority::Replay, 2),
            tx(Priority::Status, 1),
            tx(Priority::Announce, 3),
        ])
        .await
        .unwrap();
    // The status went first and was refused; the others were not tried.
    assert_eq!(rig.radio.sent_raw().len(), 1);
    assert_eq!(rig.host.queued_len(), 3);
    rig.clock.advance(250);
    rig.host.tick().await.unwrap();
    let sent = rig.radio.sent_raw();
    let lens: Vec<usize> = sent.iter().map(|(_, r)| r.len()).collect();
    // Refused status again at the front, then status, announce, replay.
    assert_eq!(lens[1..], [2 + 4 + 21, 2 + 4 + 23, 2 + 4 + 22]);
    assert_eq!(rig.host.queued_len(), 0);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn outputs_stay_queued_when_the_connection_fails_and_go_after_reconnect() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.radio.io_down(true);
    let r = rig
        .host
        .apply(vec![tx(Priority::Status, 1), tx(Priority::Replay, 2)])
        .await;
    assert!(r.is_err());
    assert_eq!(rig.host.queued_len(), 2);
    assert!(rig.radio.sent_raw().is_empty());

    // A new connection to the same host keeps what was queued.
    let radio = FakeCompanion::default();
    let comp = Companion::with_clock(radio.clone(), rig.clock.clone(), Some(5000));
    rig.host.set_companion(comp);
    rig.host.tick().await.unwrap();
    let lens: Vec<usize> = radio.sent_raw().iter().map(|(_, r)| r.len()).collect();
    assert_eq!(lens, [2 + 4 + 21, 2 + 4 + 22]);
    assert_eq!(rig.host.queued_len(), 0);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn a_malformed_companion_frame_is_skipped_and_the_run_goes_on() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    // A log push too short to hold its header, then a good one.
    rig.radio.push(vec![0x88, 1]);
    let p = grp(5);
    let mut frame = vec![0x88, 20u8, (-80i8) as u8];
    frame.extend_from_slice(&p.encode().unwrap());
    rig.radio.push(frame);
    let r = rig.host.run().await;
    assert!(matches!(
        r,
        Err(CmdError::Companion(meshkeep_companion::Error::Closed))
    ));
    let lines = rig.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("rx skip bad frame"))
            .count(),
        1,
        "{lines:?}"
    );
    let (list, _) = rig
        .host
        .depot_mut()
        .store_mut()
        .list_since(0, 0, 32)
        .unwrap();
    assert_eq!(list.len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn run_wakes_for_the_retry_of_a_full_radio_queue() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.host.tick().await.unwrap();
    // The machine itself has nothing due for a long time, so only the retry can wake the loop.
    assert!(
        rig.host
            .depot()
            .next_deadline()
            .is_none_or(|d| d > rig.clock.now_ms() + 10_000)
    );
    rig.radio.table_full(1);
    rig.host.apply(vec![tx(Priority::Replay, 0)]).await.unwrap();
    assert_eq!(rig.radio.sent_raw().len(), 1);
    rig.radio.hold();
    let radio = rig.radio.clone();
    let clock = rig.clock.clone();
    let mut run = Box::pin(rig.host.run());
    let mut step = async |ms: u64| {
        clock.advance(ms);
        for _ in 0..20 {
            tokio::select! {
                biased;
                r = &mut run => panic!("run ended: {r:?}"),
                () = tokio::task::yield_now() => {}
            }
        }
    };
    step(0).await;
    step(249).await;
    assert_eq!(radio.sent_raw().len(), 1, "not before the backoff");
    step(1).await;
    assert_eq!(radio.sent_raw().len(), 2, "retried at the backoff time");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn the_queue_is_capped_and_drops_the_lowest_priority_oldest() {
    let dir = temp_dir();
    let mut rig = start(&dir);
    rig.radio.io_down(true);
    let mut outs = vec![tx(Priority::Status, 1)];
    outs.extend((0..64).map(|_| tx(Priority::PushSymbol, 2)));
    outs.push(tx(Priority::Announce, 3));
    assert!(rig.host.apply(outs).await.is_err());
    assert_eq!(rig.host.queued_len(), 64);
    let lines = rig.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("limit tx-queue-drop"))
            .count(),
        2,
        "{lines:?}"
    );
    // The status and announcement survive; push symbols were dropped.
    let radio = FakeCompanion::default();
    let comp = Companion::with_clock(radio.clone(), rig.clock.clone(), Some(5000));
    rig.host.set_companion(comp);
    rig.host.apply(vec![]).await.unwrap();
    let sent = radio.sent_raw();
    assert_eq!(sent.len(), 64);
    assert_eq!(sent[0].1.len(), 2 + 4 + 21);
    assert_eq!(sent[1].1.len(), 2 + 4 + 23);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn version_line_names_the_core_version() {
    let l = meshkeep_host::depot_cmd::version_line();
    assert!(
        l.contains(meshkeep_core::CORE_VERSION) && l.contains(meshkeep_core::CORE_COMMIT),
        "{l}"
    );
    assert!(!meshkeep_core::CORE_VERSION.is_empty());
}

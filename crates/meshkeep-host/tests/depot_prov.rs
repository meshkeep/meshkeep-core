//! `mkhost depot` provisioning against the real `proto::Server`, through a fake serial port that
//! runs the server inline. No radio, no real time: the clock completes a sleep on its second
//! poll, so a reply that never comes is a timeout the moment the port has nothing more to read.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use meshkeep_companion::Clock;
use meshkeep_core::depot::DepotChannelRecord;
use meshkeep_core::proto::client::{
    Build, REPLY_TIMEOUT_MS, RESET_RECONNECT_INTERVAL_MS, RESET_RECONNECT_TRIES,
};
use meshkeep_core::proto::{
    Backend, ChannelRead, Config, DepotInfo, HelloInfo, Server, StatusInfo, Transport,
};
use meshkeep_core::{ChannelSecret, DepotId, Invite, Now, channel_hash, depot::depot_record};
use meshkeep_host::depot_cmd::CmdError;
use meshkeep_host::depot_prov::{Password, Session, cmd_depot_prov, is_prov_command, reset};
use rand_core::{CryptoRng, RngCore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PW: &str = "correct horse";
/// The seed the organiser's RNG starts from in every test, chosen before any test was written.
const SEED: u64 = 0x00c0_ffee_0000_0191;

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

/// The first four bytes the seeded RNG gives, as `add` draws a depot ID.
fn first_draw() -> [u8; 4] {
    let mut b = [0u8; 4];
    Xorshift(SEED).fill_bytes(&mut b);
    b
}

// ---------------------------------------------------------------------------
// A clock whose sleeps end on their second poll, and remember what was asked.

#[derive(Clone, Default)]
struct TickClock {
    asked: Arc<Mutex<Vec<u64>>>,
}

struct Tick(bool);

impl Future for Tick {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

impl Clock for TickClock {
    fn sleep_ms(&self, ms: u64) -> impl Future<Output = ()> + Send {
        self.asked.lock().unwrap().push(ms);
        Tick(false)
    }
}

// ---------------------------------------------------------------------------
// A depot node that applies the provisioning rules of wire format section 8.

struct Held {
    rec: DepotChannelRecord,
    epoch: u16,
}

#[derive(Default)]
struct Node {
    held: Vec<Held>,
    next_epoch: u16,
}

impl Backend for Node {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            abi_version: 3,
            command_version: 0x81,
            event_version: 0x81,
            ..HelloInfo::default()
        }
    }
    fn status(&self) -> StatusInfo {
        StatusInfo::default()
    }
    fn depot_info(&self) -> DepotInfo {
        DepotInfo {
            channels: self.held.len() as u8,
            store_bytes: 4096,
            store_used: 32,
            running_s: 7,
            ..DepotInfo::default()
        }
    }
    fn configure(&mut self, _now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        match kind {
            1 => {
                let rec = DepotChannelRecord::from_bytes(bytes).map_err(|_| -5)?;
                if let Some(h) = self
                    .held
                    .iter_mut()
                    .find(|h| h.rec.keys.depot_id == rec.keys.depot_id)
                {
                    // Held under this D: same channel and keys replaces the paths; another
                    // channel is refused.
                    if !h.rec.same_keys(&rec.keys) {
                        return Err(-5);
                    }
                    h.rec = rec;
                    return Ok(());
                }
                if self.held.iter().any(|h| {
                    h.rec.keys.channel_hash == rec.keys.channel_hash
                        && h.rec.keys.depot == rec.keys.depot
                }) {
                    return Err(-5);
                }
                if self.held.len() >= 9 {
                    return Err(-8);
                }
                self.next_epoch += 1;
                self.held.push(Held {
                    rec,
                    epoch: 0x1000 + self.next_epoch,
                });
                Ok(())
            }
            4 if bytes.len() == 4 => {
                self.held.retain(|h| h.rec.keys.depot_id.0 != bytes);
                Ok(())
            }
            _ => Err(-5),
        }
    }
    fn depot_channel(&self, index: u8) -> Option<ChannelRead> {
        let h = self.held.get(usize::from(index))?;
        Some(ChannelRead {
            hash: h.rec.keys.channel_hash,
            depot_id: h.rec.keys.depot_id.0,
            epoch: h.epoch,
            held: 0,
            oldest_s: 0,
            path_count: h.rec.area_paths.len() as u8,
            digest: h.rec.paths_digest(),
        })
    }
    fn depot_announcements(&self, _index: u8, _out: &mut Vec<u8>) {}
}

// ---------------------------------------------------------------------------
// The fake serial port.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    Pass,
    /// The depot does the work and the reply is lost on the way.
    Drop,
    /// The reply arrives with its first byte damaged.
    Garble,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Companion,
    Repeater,
}

const CFG: Config = Config {
    depot: true,
    espnow: true,
    member: false,
};

struct State {
    kind: Kind,
    server: Server,
    node: Node,
    rng: Xorshift,
    mono: u64,
    inbuf: Vec<u8>,
    out: VecDeque<u8>,
    /// What the next Meshkeep replies suffer, in order; then none.
    script: VecDeque<Fault>,
    /// Every payload the host wrote.
    log: Vec<Vec<u8>>,
    /// The depot reboots as soon as it has answered a wipe.
    reboot_on_wipe: bool,
    /// Frames the depot ignores from now on: it is erasing.
    silent: u32,
    /// What `silent` becomes after a wipe.
    silent_after_wipe: u32,
    /// The wipe's answer comes only once the silence ends (the erase-first fallback).
    late_ok: bool,
    late: Option<Vec<u8>>,
    /// A depot whose store or core failed: `HELLO` and every other Meshkeep op are
    /// `UNKNOWN_OP`, `DEPOT_RESET` is answered `stopped_reset_status` (and, if `OK`, the depot
    /// starts normally at its reboot).
    stopped: bool,
    stopped_reset_status: u8,
    /// The stopped depot fails to start again after its reset.
    stays_stopped: bool,
}

#[derive(Clone)]
struct Pipe(Arc<Mutex<State>>);

fn started() -> Server {
    let mut s = Server::new(CFG);
    s.start(Now::new(0, None));
    s
}

impl Pipe {
    fn new(kind: Kind) -> Self {
        Pipe(Arc::new(Mutex::new(State {
            kind,
            server: started(),
            node: Node::default(),
            rng: Xorshift(0x5eed_0000_0000_0042),
            mono: 0,
            inbuf: Vec::new(),
            out: VecDeque::new(),
            script: VecDeque::new(),
            log: Vec::new(),
            reboot_on_wipe: true,
            silent: 0,
            silent_after_wipe: 0,
            late_ok: false,
            late: None,
            stopped: false,
            stopped_reset_status: 0,
            stays_stopped: false,
        })))
    }

    fn script(&self, faults: &[Fault]) {
        self.0.lock().unwrap().script = faults.iter().copied().collect();
    }

    fn held(&self) -> Vec<([u8; 4], u16, usize)> {
        let s = self.0.lock().unwrap();
        s.node
            .held
            .iter()
            .map(|h| (h.rec.keys.depot_id.0, h.epoch, h.rec.area_paths.len()))
            .collect()
    }

    /// Payloads the host wrote that are `CONFIGURE` frames: how often the record was sent.
    fn configure_frames(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|p| p.len() > 3 && p[0] == 0xD0 && p[1] == 0x04)
            .count()
    }
}

impl State {
    fn emit(&mut self, payload: &[u8]) {
        if self.kind == Kind::Repeater {
            self.out.extend(b"  -> ok\r\n12:00:01 rx > noise\r\n");
        }
        self.out.push_back(b'>');
        self.out.extend((payload.len() as u16).to_le_bytes());
        self.out.extend(payload);
        if self.kind == Kind::Repeater {
            self.out.extend(b"12:00:02 tx done\r\n");
        }
    }

    fn handle(&mut self, payload: &[u8]) {
        self.log.push(payload.to_vec());
        if self.silent > 0 {
            self.silent -= 1;
            if self.silent == 0 {
                // Erased: the late answer goes out, then the depot reboots.
                if let Some(f) = self.late.take() {
                    self.emit(&f);
                }
                self.server = started();
            }
            return;
        }
        if self.stopped && payload[0] == 0xD0 && payload.len() >= 3 {
            let (op, tag) = (payload[1], payload[2]);
            let mut status = 5; // UNKNOWN_OP
            if op == 0x0B && &payload[3..] == b"WIPE" {
                status = self.stopped_reset_status;
                if status == 0 {
                    self.node.held.clear();
                    self.stopped = self.stays_stopped;
                    self.server = started();
                }
            }
            self.emit(&[0x50, op, tag, status]);
            return;
        }
        self.mono += 1000;
        let now = Now::new(self.mono, None);
        let rx = self.server.rx(
            now,
            Transport::Serial,
            1,
            payload,
            &mut self.node,
            &mut self.rng,
        );
        match (payload[0], self.kind) {
            (22, Kind::Companion) => {
                let mut v = vec![13u8, 3];
                v.resize(82, 0);
                self.emit(&v);
                return;
            }
            (22, Kind::Repeater) => {
                self.emit(&[1, 1]);
                return;
            }
            (1, _) => {
                let mut v = vec![5u8];
                v.resize(58, 0);
                self.emit(&v);
                return;
            }
            _ => {}
        }
        if rx == meshkeep_core::proto::Rx::Stock {
            return;
        }
        while self.server.poll_output().is_some() {
            self.server.persist_done(now, true);
        }
        while let Some(r) = self.server.poll() {
            let mut frame = r.frame;
            if r.wipe {
                self.node.held.clear();
                self.silent = self.silent_after_wipe;
                if self.late_ok && self.silent > 0 {
                    self.late = Some(frame);
                    continue;
                }
                if self.reboot_on_wipe && self.silent == 0 {
                    self.server = started();
                }
            }
            match self.script.pop_front().unwrap_or(Fault::Pass) {
                Fault::Pass => self.emit(&frame),
                Fault::Drop => {}
                Fault::Garble => {
                    frame[0] = 0x77;
                    self.emit(&frame);
                }
            }
        }
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut s = self.0.lock().unwrap();
        s.inbuf.extend_from_slice(buf);
        while s.inbuf.len() >= 3 {
            assert_eq!(s.inbuf[0], b'<', "host frames start with <");
            let len = usize::from(s.inbuf[1]) | (usize::from(s.inbuf[2]) << 8);
            if s.inbuf.len() < 3 + len {
                break;
            }
            let payload: Vec<u8> = s.inbuf[3..3 + len].to_vec();
            s.inbuf.drain(..3 + len);
            s.handle(&payload);
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        if s.out.is_empty() {
            // Nothing to read: the caller's timeout is what wakes it.
            return Poll::Pending;
        }
        let n = buf.remaining().min(s.out.len());
        let chunk: Vec<u8> = s.out.drain(..n).collect();
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------

type Sess = Session<Pipe, TickClock>;

async fn connect(pipe: &Pipe, clock: &TickClock) -> Sess {
    Session::connect(pipe.clone(), clock.clone()).await.unwrap()
}

/// `mkhost depot reset` on the pipe, reopening the same pipe after a reboot.
async fn reset_on(pipe: &Pipe, clock: &TickClock) -> Result<Vec<String>, CmdError> {
    let again = pipe.clone();
    reset(pipe.clone(), clock.clone(), move || {
        let p = again.clone();
        async move { Ok(p) }
    })
    .await
}

fn pw() -> Password {
    Password::new(PW.as_bytes().to_vec())
}

fn invite(secret: [u8; 16], version: u16, depots: &[[u8; 4]]) -> Invite {
    let mut inv = Invite {
        version,
        secret: ChannelSecret(secret),
        valid_from: 1_000,
        valid_until: 2_000_000_000,
        depots: heapless::Vec::new(),
        region: heapless::String::new(),
        event_name: heapless::String::new(),
        espnow_channel: None,
    };
    inv.event_name.push_str("Fell run").unwrap();
    for d in depots {
        inv.depots.push(DepotId(*d)).unwrap();
    }
    inv
}

/// An area path: path_len (one-byte hashes, `n` hops) then the hops.
fn path(n: u8, fill: u8) -> Vec<u8> {
    let mut v = vec![n];
    v.extend(std::iter::repeat_n(fill, usize::from(n)));
    v
}

fn invite_in(lines: &[String]) -> Invite {
    let l = lines
        .iter()
        .find_map(|l| l.strip_prefix("invite "))
        .unwrap();
    Invite::from_text(l).unwrap()
}

fn all_ascii(lines: &[String]) {
    for l in lines {
        assert!(l.is_ascii(), "{l}");
        assert!(!l.contains(PW));
        assert!(!l.contains('\n'));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn claim_add_list_readd_remove_settings_reset() {
    for kind in [Kind::Companion, Kind::Repeater] {
        let pipe = Pipe::new(kind);
        let clock = TickClock::default();
        let mut rng = Xorshift(SEED);
        let inv0 = invite([7; 16], 3, &[[1, 1, 1, 1]]);

        // A fresh depot: no password, no channels.
        let mut s = connect(&pipe, &clock).await;
        assert_eq!(
            s.build,
            if kind == Kind::Companion {
                Build::Companion
            } else {
                Build::Repeater
            }
        );
        let info = s.info().await.unwrap();
        assert_eq!(info.len(), 1);
        assert!(
            info[0].starts_with("password not set, channels 0/9"),
            "{info:?}"
        );
        assert!(info[0].contains("ESP-NOW on channel 1"));
        // Listing before the password exists says so rather than failing obscurely.
        let e = s.list(&pw()).await.unwrap_err().to_string();
        assert!(e.contains("claim"), "{e}");
        assert_eq!(s.claim(&pw()).await.unwrap(), ["depot claimed"]);
        let e = s.claim(&pw()).await.unwrap_err().to_string();
        assert!(e.contains("already"), "{e}");
        s.end().await.unwrap();

        // A new visit: the unlock is gone, the password still works.
        let mut s = connect(&pipe, &clock).await;
        assert_eq!(s.list(&pw()).await.unwrap(), ["no channels"]);

        // Add: a depot ID from the RNG, the invite reissued one version up with it pinned.
        let d = first_draw();
        let lines = s
            .add(&pw(), &inv0.to_text(), &[], false, &mut rng)
            .await
            .unwrap();
        all_ascii(&lines);
        assert_eq!(lines.len(), 2);
        let epoch = pipe.held()[0].1;
        assert_eq!(
            lines[0],
            format!("depot {} added, epoch {epoch}, 0 area paths", hex(&d))
        );
        let inv1 = invite_in(&lines);
        assert_eq!(inv1.version, 4);
        assert_eq!(inv1.depots.as_slice(), [DepotId([1, 1, 1, 1]), DepotId(d)]);
        assert_eq!(inv1.secret.0, [7; 16]);
        assert_eq!(pipe.held(), [(d, epoch, 0)]);

        // List shows it, with the hash of the channel.
        let l = s.list(&pw()).await.unwrap();
        assert_eq!(
            l,
            [format!(
                "depot {} hash {:02x} epoch {epoch} held 0 oldest 0 s area paths 0 digest {}",
                hex(&d),
                channel_hash(&ChannelSecret([7; 16])),
                hex(&DepotChannelRecord::from_bytes(
                    &depot_record(&ChannelSecret([7; 16]), DepotId(d), &[]).unwrap()
                )
                .unwrap()
                .paths_digest())
            )]
        );

        // Re-add with area paths, the invite as reissued: the epoch is kept, the paths are
        // replaced, and there is no new invite because the depot is already pinned.
        let paths = [path(2, 0xA1), path(32, 0xB2)];
        let lines = s
            .add(&pw(), &inv1.to_text(), &paths, false, &mut rng)
            .await
            .unwrap();
        assert_eq!(
            lines,
            [format!(
                "depot {} updated, epoch {epoch}, 2 area paths",
                hex(&d)
            )]
        );
        assert_eq!(pipe.held(), [(d, epoch, 2)]);

        // Settings: either one alone, then both.
        assert_eq!(
            s.settings(&pw(), Some(false), None).await.unwrap(),
            ["ESP-NOW off channel 1"]
        );
        assert_eq!(
            s.settings(&pw(), None, Some(6)).await.unwrap(),
            ["ESP-NOW off channel 6"]
        );
        assert_eq!(
            s.settings(&pw(), Some(true), Some(13)).await.unwrap(),
            ["ESP-NOW on channel 13"]
        );
        assert!(s.settings(&pw(), None, Some(14)).await.is_err());
        assert!(s.settings(&pw(), None, None).await.is_err());

        // Remove, twice: the second finds nothing and still reports done.
        assert_eq!(
            s.remove(&pw(), d).await.unwrap(),
            [format!("depot {} removed", hex(&d))]
        );
        assert_eq!(
            s.remove(&pw(), d).await.unwrap(),
            [format!("depot {} not held", hex(&d))]
        );
        assert_eq!(pipe.held(), []);
        s.end().await.unwrap();

        // The visit ended with HELLO: a depot op needs the password again.
        let configure_before = pipe.configure_frames();
        let mut s = connect(&pipe, &clock).await;
        assert_eq!(
            pipe.0.lock().unwrap().log.last().unwrap()[1],
            0x01,
            "HELLO last"
        );
        s.add(&pw(), &inv0.to_text(), &[], false, &mut rng)
            .await
            .unwrap();
        assert!(pipe.configure_frames() > configure_before);

        // Reset: no password, the depot is blank again and claimable.
        drop(s);
        assert_eq!(
            reset_on(&pipe, &clock).await.unwrap(),
            ["depot wiped, rebooting"]
        );
        assert_eq!(pipe.held(), []);
        let mut s = connect(&pipe, &clock).await;
        assert!(s.info().await.unwrap()[0].starts_with("password not set, channels 0/9"));
        s.claim(&pw()).await.unwrap();
        s.end().await.unwrap();

        // Every wait asked for 2 s.
        assert!(
            clock
                .asked
                .lock()
                .unwrap()
                .iter()
                .all(|&m| m == REPLY_TIMEOUT_MS)
        );
        assert_eq!(REPLY_TIMEOUT_MS, 2000);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test(flavor = "current_thread")]
async fn a_wrong_password_is_denied_and_never_echoed() {
    let pipe = Pipe::new(Kind::Companion);
    let clock = TickClock::default();
    let mut s = connect(&pipe, &clock).await;
    s.claim(&pw()).await.unwrap();
    s.end().await.unwrap();
    let mut s = connect(&pipe, &clock).await;
    let wrong = Password::new(b"battery staple".to_vec());
    let e = s.list(&wrong).await.unwrap_err().to_string();
    assert!(e.contains("DENIED"), "{e}");
    assert!(!e.contains("battery") && !e.contains(PW));
    assert!(s.check_password(&pw()).await.is_ok());
    // A password out of range cannot claim.
    let pipe = Pipe::new(Kind::Companion);
    let mut s = connect(&pipe, &clock).await;
    let e = s
        .claim(&Password::new(b"short".to_vec()))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("8 to 63"), "{e}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_garbled_reply_is_recovered_by_resend() {
    for kind in [Kind::Companion, Kind::Repeater] {
        let pipe = Pipe::new(kind);
        let clock = TickClock::default();
        let mut s = connect(&pipe, &clock).await;
        s.claim(&pw()).await.unwrap();
        s.end().await.unwrap();

        // The reply to DEPOT_INFO is damaged, then the one to UNLOCK.
        let mut s = connect(&pipe, &clock).await;
        pipe.script(&[Fault::Garble, Fault::Pass, Fault::Garble]);
        assert_eq!(s.list(&pw()).await.unwrap(), ["no channels"]);
        assert_eq!(
            pipe.0
                .lock()
                .unwrap()
                .log
                .iter()
                .filter(|p| p[1] == 0x07)
                .count(),
            // One DEPOT_INFO in connect's earlier visit pair, then the resend here.
            3
        );
    }
}

/// A record of three parts: 8 area paths of 32 hops.
fn long_paths() -> Vec<Vec<u8>> {
    (0..8u8).map(|i| path(32, 0x40 + i)).collect()
}

#[tokio::test(flavor = "current_thread")]
async fn a_lost_reply_is_resent_with_no_double_effect() {
    // DEPOT_INFO, UNLOCK, DEPOT_CHANNEL, then the three CONFIGURE parts, then the read-back.
    let cases: [(&str, Vec<Fault>); 3] = [
        (
            "lost CONTINUE of the middle part",
            vec![
                Fault::Pass,
                Fault::Pass,
                Fault::Pass,
                Fault::Pass,
                Fault::Drop,
            ],
        ),
        (
            "lost answer of the last part, after the depot applied it",
            vec![
                Fault::Pass,
                Fault::Pass,
                Fault::Pass,
                Fault::Pass,
                Fault::Pass,
                Fault::Drop,
            ],
        ),
        (
            "lost answer of the first part",
            vec![Fault::Pass, Fault::Pass, Fault::Pass, Fault::Drop],
        ),
    ];
    for (name, script) in cases {
        for kind in [Kind::Companion, Kind::Repeater] {
            let pipe = Pipe::new(kind);
            let clock = TickClock::default();
            let mut s = connect(&pipe, &clock).await;
            s.claim(&pw()).await.unwrap();
            s.end().await.unwrap();
            let mut s = connect(&pipe, &clock).await;
            let mut rng = Xorshift(SEED);
            pipe.script(&script);
            let before = pipe.configure_frames();
            let lines = s
                .add(
                    &pw(),
                    &invite([9; 16], 1, &[]).to_text(),
                    &long_paths(),
                    false,
                    &mut rng,
                )
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(pipe.configure_frames() - before > 3, "{name}: resent");
            // One channel, one epoch, all eight paths, the invite pins its depot ID.
            let held = pipe.held();
            assert_eq!(held.len(), 1, "{name}");
            assert_eq!(held[0].0, first_draw(), "{name}");
            assert_eq!(held[0].1, 0x1001, "{name}: epoch drawn once");
            assert_eq!(held[0].2, 8, "{name}");
            assert_eq!(invite_in(&lines).depots.as_slice(), [DepotId(first_draw())]);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_lost_claim_reply_leaves_one_password() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    let mut s = connect(&pipe, &clock).await;
    // DEPOT_INFO, then SET_PASSWORD whose OK is lost.
    pipe.script(&[Fault::Pass, Fault::Drop]);
    assert_eq!(s.claim(&pw()).await.unwrap(), ["depot claimed"]);
    s.end().await.unwrap();
    let mut s = connect(&pipe, &clock).await;
    assert_eq!(s.list(&pw()).await.unwrap(), ["no channels"]);
}

#[tokio::test(flavor = "current_thread")]
async fn no_reply_at_all_gives_up_with_a_message() {
    let pipe = Pipe::new(Kind::Companion);
    let clock = TickClock::default();
    let mut s = connect(&pipe, &clock).await;
    pipe.script(&[Fault::Drop; 16]);
    let e = s.info().await.unwrap_err().to_string();
    assert_eq!(e, "DEPOT_INFO: no reply from the radio");
    // Four sends, so four 2 s waits.
    assert!(
        clock
            .asked
            .lock()
            .unwrap()
            .iter()
            .filter(|&&m| m == 2000)
            .count()
            >= 4
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_unpinned_depot_id_left_by_an_earlier_attempt_is_reused() {
    let pipe = Pipe::new(Kind::Companion);
    let clock = TickClock::default();
    let mut s = connect(&pipe, &clock).await;
    s.claim(&pw()).await.unwrap();
    s.end().await.unwrap();

    // An earlier attempt added the channel under D1 and never reached the invite.
    let d1 = [0xD1, 0xD1, 0xD1, 0xD1];
    let secret = ChannelSecret([7; 16]);
    {
        let mut st = pipe.0.lock().unwrap();
        st.node.next_epoch = 4;
        let rec = DepotChannelRecord::from_bytes(
            &depot_record(&secret, DepotId(d1), &[path(1, 9).as_slice()]).unwrap(),
        )
        .unwrap();
        st.node.held.push(Held { rec, epoch: 0x1004 });
    }
    let mut s = connect(&pipe, &clock).await;
    let mut rng = Xorshift(SEED);
    // The held channel has an area path: without paths the add is refused and nothing is sent.
    let before = pipe.configure_frames();
    let e = s
        .add(
            &pw(),
            &invite([7; 16], 1, &[]).to_text(),
            &[],
            false,
            &mut rng,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("--clear-paths") && e.contains("1 area paths"),
        "{e}"
    );
    assert_eq!(pipe.configure_frames(), before);
    assert_eq!(pipe.held(), [(d1, 0x1004, 1)]);
    let lines = s
        .add(
            &pw(),
            &invite([7; 16], 1, &[]).to_text(),
            &[],
            true,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(
        lines[0],
        format!("depot {} updated, epoch {}, 0 area paths", hex(&d1), 0x1004)
    );
    assert_eq!(invite_in(&lines).depots.as_slice(), [DepotId(d1)]);
    // One channel, same epoch, paths now empty; and the RNG was not used.
    assert_eq!(pipe.held(), [(d1, 0x1004, 0)]);
    assert_eq!(rng.0, SEED);
}

/// A second secret with the same channel hash as `base`.
fn colliding_secret(base: [u8; 16]) -> [u8; 16] {
    let h = channel_hash(&ChannelSecret(base));
    (0u32..)
        .map(|i| {
            let mut s = [0x55u8; 16];
            s[..4].copy_from_slice(&i.to_le_bytes());
            s
        })
        .find(|s| *s != base && channel_hash(&ChannelSecret(*s)) == h)
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn a_depot_id_held_for_another_channel_with_the_same_hash_draws_a_new_one() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    let mut s = connect(&pipe, &clock).await;
    s.claim(&pw()).await.unwrap();
    s.end().await.unwrap();

    let other = colliding_secret([7; 16]);
    let d2 = [0xD2, 0xD2, 0xD2, 0xD2];
    {
        let mut st = pipe.0.lock().unwrap();
        let rec = DepotChannelRecord::from_bytes(
            &depot_record(&ChannelSecret(other), DepotId(d2), &[]).unwrap(),
        )
        .unwrap();
        st.node.next_epoch = 1;
        st.node.held.push(Held { rec, epoch: 0x1001 });
    }
    let mut s = connect(&pipe, &clock).await;
    let mut rng = Xorshift(SEED);
    let lines = s
        .add(
            &pw(),
            &invite([7; 16], 1, &[]).to_text(),
            &[],
            false,
            &mut rng,
        )
        .await
        .unwrap();
    let d = first_draw();
    assert_ne!(d, d2);
    assert!(
        lines[0].starts_with(&format!("depot {} added", hex(&d))),
        "{lines:?}"
    );
    // The other channel is untouched and ours sits beside it.
    let held = pipe.held();
    assert_eq!(held.len(), 2);
    assert_eq!(held[0], (d2, 0x1001, 0));
    assert_eq!(held[1].0, d);
    assert_eq!(invite_in(&lines).depots.as_slice(), [DepotId(d)]);
}

#[tokio::test(flavor = "current_thread")]
async fn add_refuses_when_the_invite_has_eight_depots_and_the_depot_is_full() {
    let pipe = Pipe::new(Kind::Companion);
    let clock = TickClock::default();
    let mut s = connect(&pipe, &clock).await;
    s.claim(&pw()).await.unwrap();
    s.end().await.unwrap();
    let mut s = connect(&pipe, &clock).await;
    let mut rng = Xorshift(SEED);

    let eight: Vec<[u8; 4]> = (1..=8u8).map(|i| [i; 4]).collect();
    let e = s
        .add(
            &pw(),
            &invite([3; 16], 1, &eight).to_text(),
            &[],
            false,
            &mut rng,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("8 depots"), "{e}");
    assert_eq!(pipe.held(), []);

    // Nine channels held: the tenth is refused as full.
    for i in 0..9u8 {
        let secret = ChannelSecret([0x30 + i; 16]);
        let rec = DepotChannelRecord::from_bytes(
            &depot_record(&secret, DepotId([i + 1, 9, 9, 9]), &[]).unwrap(),
        )
        .unwrap();
        pipe.0
            .lock()
            .unwrap()
            .node
            .held
            .push(Held { rec, epoch: 1 });
    }
    let e = s
        .add(
            &pw(),
            &invite([0x77; 16], 1, &[]).to_text(),
            &[],
            false,
            &mut rng,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("MK_ERR_FULL"), "{e}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_radio_without_the_depot_role_is_refused() {
    // A member-only build: the server answers HELLO with roles 0.
    let pipe = Pipe::new(Kind::Companion);
    {
        let mut st = pipe.0.lock().unwrap();
        st.server = Server::new(Config {
            depot: false,
            espnow: false,
            member: false,
        });
    }
    let e = Session::connect(pipe.clone(), TickClock::default())
        .await
        .err()
        .unwrap();
    assert!(e.to_string().contains("no depot role"), "{e}");
}

#[test]
fn argument_errors_come_before_the_port_is_opened() {
    let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(is_prov_command(&a(&["list", "--port", "x"])));
    assert!(!is_prov_command(&a(&["--config", "x"])));
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let usage = |args: &[&str]| match rt.block_on(cmd_depot_prov(&a(args))) {
        Err(CmdError::Usage(s)) => s,
        other => panic!("{args:?}: {other:?}"),
    };
    assert!(usage(&["reset", "--port", "/dev/null"]).contains("--yes"));
    assert!(usage(&["info", "--port", "/dev/null", "--password", "x"]).contains("unexpected"));
    assert!(usage(&["remove", "--port", "/dev/null", "--depot-id", "zz"]).contains("8 hex"));
    assert!(usage(&["add", "--port", "/dev/null"]).contains("--invite"));
    assert!(usage(&["settings", "--port", "/dev/null", "--espnow", "maybe"]).contains("on or off"));
}

/// A claimed depot holding one channel, and the session closed.
async fn claimed_with_a_channel(pipe: &Pipe, clock: &TickClock) {
    let mut s = connect(pipe, clock).await;
    s.claim(&pw()).await.unwrap();
    let mut rng = Xorshift(SEED);
    s.add(
        &pw(),
        &invite([9; 16], 1, &[]).to_text(),
        &[],
        false,
        &mut rng,
    )
    .await
    .unwrap();
    s.end().await.unwrap();
    assert_eq!(pipe.held().len(), 1);
}

async fn blank(pipe: &Pipe, clock: &TickClock) -> String {
    let mut s = connect(pipe, clock).await;
    let l = s.info().await.unwrap()[0].clone();
    s.end().await.unwrap();
    l
}

#[tokio::test(flavor = "current_thread")]
async fn a_lost_reset_answer_then_no_session_is_confirmed_after_reconnecting() {
    let pipe = Pipe::new(Kind::Companion);
    let clock = TickClock::default();
    claimed_with_a_channel(&pipe, &clock).await;
    // The OK is lost; the depot has rebooted, so the resend gets NO_SESSION.
    pipe.script(&[Fault::Pass, Fault::Drop]); // HELLO answered, the OK lost
    assert_eq!(
        reset_on(&pipe, &clock).await.unwrap(),
        ["depot wiped and back"]
    );
    assert!(
        blank(&pipe, &clock)
            .await
            .starts_with("password not set, channels 0/9")
    );
    assert!(
        clock
            .asked
            .lock()
            .unwrap()
            .contains(&RESET_RECONNECT_INTERVAL_MS)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_lost_reset_answer_then_silence_while_erasing_is_confirmed() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    claimed_with_a_channel(&pipe, &clock).await;
    // The OK is lost, then the depot ignores everything while it erases: the three resends
    // and the first reconnect's handshake.
    pipe.script(&[Fault::Pass, Fault::Drop]); // HELLO answered, the OK lost
    pipe.0.lock().unwrap().silent_after_wipe = 7;
    assert_eq!(
        reset_on(&pipe, &clock).await.unwrap(),
        ["depot wiped and back"]
    );
    assert_eq!(pipe.held(), []);
}

#[tokio::test(flavor = "current_thread")]
async fn an_erase_first_reset_whose_ok_comes_too_late_is_confirmed() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    claimed_with_a_channel(&pipe, &clock).await;
    {
        let mut st = pipe.0.lock().unwrap();
        st.silent_after_wipe = 5;
        st.late_ok = true;
    }
    assert_eq!(
        reset_on(&pipe, &clock).await.unwrap(),
        ["depot wiped and back"]
    );
    assert!(
        blank(&pipe, &clock)
            .await
            .starts_with("password not set, channels 0/9")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_depot_that_never_comes_back_is_reported_after_the_tries() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    claimed_with_a_channel(&pipe, &clock).await;
    pipe.0.lock().unwrap().silent_after_wipe = u32::MAX;
    pipe.script(&[Fault::Pass, Fault::Drop]); // HELLO answered, the OK lost
    let e = reset_on(&pipe, &clock).await.unwrap_err().to_string();
    assert!(e.contains("not confirmed"), "{e}");
    let waits = clock
        .asked
        .lock()
        .unwrap()
        .iter()
        .filter(|&&m| m == RESET_RECONNECT_INTERVAL_MS)
        .count();
    assert_eq!(waits, usize::from(RESET_RECONNECT_TRIES));
}

#[tokio::test(flavor = "current_thread")]
async fn a_stopped_depot_takes_a_reset_without_a_session() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    claimed_with_a_channel(&pipe, &clock).await;
    pipe.0.lock().unwrap().stopped = true;
    // Every other command stops at HELLO.
    let e = Session::connect(pipe.clone(), clock.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("UNKNOWN_OP"), "{e}");
    // Confirmed after the reboot, like a reset in progress.
    assert_eq!(
        reset_on(&pipe, &clock).await.unwrap(),
        ["depot wiped and back"]
    );
    // DEPOT_RESET went straight after HELLO, with no other Meshkeep op; then the reconnect's
    // HELLO, DEPOT_INFO and HELLO.
    let ops: Vec<u8> = pipe
        .0
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|p| p.len() > 1 && p[0] == 0xD0)
        .map(|p| p[1])
        .collect();
    let at = ops.iter().position(|&o| o == 0x0B).unwrap();
    assert_eq!(ops[at - 1..], [0x01, 0x0B, 0x01, 0x07, 0x01]);
    assert!(
        blank(&pipe, &clock)
            .await
            .starts_with("password not set, channels 0/9")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_reset_that_could_not_wipe_is_an_error() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    {
        let mut st = pipe.0.lock().unwrap();
        st.stopped = true;
        st.stopped_reset_status = 0x87; // MK_ERR_STORAGE
    }
    let e = reset_on(&pipe, &clock).await.unwrap_err().to_string();
    assert!(e.contains("DEPOT_RESET refused"), "{e}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_companion_build_answering_unknown_op_is_not_a_stopped_depot() {
    let pipe = Pipe::new(Kind::Companion);
    pipe.0.lock().unwrap().stopped = true;
    let e = reset_on(&pipe, &TickClock::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("HELLO refused"), "{e}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_stopped_depot_that_still_does_not_start_is_reported() {
    let pipe = Pipe::new(Kind::Repeater);
    let clock = TickClock::default();
    {
        let mut st = pipe.0.lock().unwrap();
        st.stopped = true;
        st.stays_stopped = true;
    }
    let e = reset_on(&pipe, &clock).await.unwrap_err().to_string();
    assert!(e.contains("still does not start"), "{e}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_lost_depot_info_while_reconnecting_is_retried() {
    let pipe = Pipe::new(Kind::Companion);
    let clock = TickClock::default();
    claimed_with_a_channel(&pipe, &clock).await;
    // HELLO answered, the OK lost, the resend's NO_SESSION answered; then on the first
    // reconnect HELLO is answered and every DEPOT_INFO answer is lost.
    pipe.script(&[
        Fault::Pass,
        Fault::Drop,
        Fault::Pass,
        Fault::Pass,
        Fault::Drop,
        Fault::Drop,
        Fault::Drop,
        Fault::Drop,
    ]);
    assert_eq!(
        reset_on(&pipe, &clock).await.unwrap(),
        ["depot wiped and back"]
    );
    let waits = clock
        .asked
        .lock()
        .unwrap()
        .iter()
        .filter(|&&m| m == RESET_RECONNECT_INTERVAL_MS)
        .count();
    assert_eq!(waits, 2);
}

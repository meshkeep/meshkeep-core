//! `mkhost depot info|claim|unlock|list|add|remove|settings|reset`: provision a firmware depot
//! over USB serial with the Meshkeep sub-protocol (wire format section 8).
//!
//! The codec is `meshkeep_core::proto::client`; this module does the I/O, with an injected clock
//! for the 2 s reply timeout. The password never goes through argv or any output, and the
//! channel secret only ever leaves in the reissued invite the organiser asked for.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write as _};

use meshkeep_companion::{Clock, SERIAL_BAUD};
use meshkeep_core::depot::{DepotChannelRecord, depot_record};
use meshkeep_core::proto::client::{
    Build, ChannelReply, Client, Deframer, DepotInfoReply, Exchange, Failure, HelloOutcome,
    HelloReply, Mode, REPLY_TIMEOUT_MS, RESET_RECONNECT_INTERVAL_MS, RESET_RECONNECT_TRIES,
    ResetOutcome, Response, STATUS_ERR_FULL, STATUS_ERR_INPUT, Step, app_start_frame,
    device_query_frame, op_name, reset_confirmed, serial_frame, status_name,
};
use meshkeep_core::proto::{
    CMD_DEVICE_QUERY, DENIED, F_MAX, LOCKED, NOT_ALLOWED, OK, OP_DEPOT_RESET, OP_HELLO,
    PASSWORD_MAX, PASSWORD_MIN,
};
use meshkeep_core::{DepotId, Invite, channel_hash};
use rand_core::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::depot_cmd::{CmdError, OsRng, flag_values, hex, one_flag, unhex};

/// Highest core event encoding this client claims to read in `HELLO`.
const EVENT_VERSION: u8 = 0x81;
/// Tries at drawing a depot ID not already in use.
const DRAW_TRIES: u32 = 64;

/// Printed once when an invite, which holds the channel secret, is given on the command line.
pub const INVITE_ARGV_WARNING: &str = "mkhost: --invite exposes the channel secret to other users and shell history: prefer --invite-file";

fn err(s: impl Into<String>) -> CmdError {
    CmdError::Config(s.into())
}

/// A password in memory; overwritten when dropped.
pub struct Password(Vec<u8>);

impl Password {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// The serial link: bytes in and out, the deframer for the build, and the clock.
pub struct Port<S, C> {
    io: S,
    clock: C,
    de: Deframer,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send, C: Clock> Port<S, C> {
    pub fn new(io: S, clock: C) -> Self {
        Self {
            io,
            clock,
            de: Deframer::new(Mode::Probe),
        }
    }

    async fn write_payload(&mut self, payload: &[u8]) -> Result<(), CmdError> {
        // The frame may hold a password or keys: wipe the serial copy once it is out.
        let mut wire = Zeroizing::new(serial_frame(payload));
        self.io.write_all(&wire).await?;
        self.io.flush().await?;
        wire.zeroize();
        Ok(())
    }

    async fn read_frame(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(f) = self.de.next_frame() {
                return Ok(f);
            }
            let mut buf = [0u8; 256];
            // read is cancel-safe: a dropped read loses no bytes.
            let n = self.io.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.de.push(&buf[..n]);
        }
    }

    /// Waits one reply timeout for a frame the exchange wants.
    async fn wait(&mut self, ex: &mut Exchange) -> Result<Step, CmdError> {
        let clock = self.clock.clone();
        let sleep = clock.sleep_ms(REPLY_TIMEOUT_MS);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                r = self.read_frame() => match ex.on_frame(&r?) {
                    Step::Wait => {}
                    s => return Ok(s),
                },
                () = &mut sleep => {
                    // A partly received frame is not going to finish.
                    self.de.reset();
                    return Ok(ex.on_timeout());
                }
            }
        }
    }

    /// Runs one exchange to its final reply, whatever its status.
    pub async fn run(&mut self, mut ex: Exchange) -> Result<Response, CmdError> {
        let mut step = ex.start();
        loop {
            match step {
                Step::Send(f) => {
                    let f = Zeroizing::new(f);
                    self.write_payload(&f).await?;
                    step = self.wait(&mut ex).await?;
                }
                Step::Done(r) => return Ok(r),
                Step::Failed(Failure::NoReply) => {
                    return Err(err(format!(
                        "{}: no reply from the radio",
                        op_name(ex.op())
                    )));
                }
                Step::Failed(Failure::LostReply) => {
                    return Err(err(format!(
                        "{}: reply lost after sending; the radio may have taken it",
                        op_name(ex.op())
                    )));
                }
                Step::Failed(Failure::Sequence) => {
                    return Err(err(format!("{}: transfer kept failing", op_name(ex.op()))));
                }
                Step::Wait => step = self.wait(&mut ex).await?,
            }
        }
    }

    /// Runs one exchange; `None` if no reply came after the resends or the link failed.
    async fn run_or_silence(&mut self, mut ex: Exchange) -> Option<Response> {
        let mut step = ex.start();
        loop {
            match step {
                Step::Send(f) => {
                    let f = Zeroizing::new(f);
                    self.write_payload(&f).await.ok()?;
                    step = self.wait(&mut ex).await.ok()?;
                }
                Step::Done(r) => return Some(r),
                Step::Failed(_) => return None,
                Step::Wait => step = self.wait(&mut ex).await.ok()?,
            }
        }
    }

    /// Sends a stock frame and waits for an answer `pick` accepts, resending on timeout.
    async fn stock<T>(
        &mut self,
        frame: &[u8],
        what: &str,
        pick: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<T, CmdError> {
        for _ in 0..meshkeep_core::proto::client::MAX_SENDS {
            self.write_payload(frame).await?;
            let clock = self.clock.clone();
            let sleep = clock.sleep_ms(REPLY_TIMEOUT_MS);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    biased;
                    r = self.read_frame() => if let Some(v) = pick(&r?) {
                        return Ok(v);
                    },
                    () = &mut sleep => {
                        self.de.reset();
                        break;
                    }
                }
            }
        }
        Err(err(format!("{what}: no reply, is this a Meshkeep radio?")))
    }

    /// The stock handshake: `DEVICE_INFO` shows a companion build, `RESP_CODE_ERR` a repeater.
    async fn handshake(&mut self) -> Result<Build, CmdError> {
        self.de.set_mode(Mode::Probe);
        debug_assert_eq!(device_query_frame()[0], CMD_DEVICE_QUERY);
        let build = self
            .stock(&device_query_frame(), "handshake", Build::from_handshake)
            .await?;
        self.de.set_mode(build.deframer_mode());
        if build == Build::Companion {
            // The stock app also starts its session: SELF_INFO, or an error, answers.
            self.stock(&app_start_frame("mkhost"), "handshake", |f| {
                matches!(f.first(), Some(&5 | &1)).then_some(())
            })
            .await?;
        }
        Ok(build)
    }
}

fn refused(op: u8, status: u8) -> CmdError {
    let note = match status {
        DENIED => " (wrong password, or guessing is held off for 60 s)",
        NOT_ALLOWED => " (not allowed on this link)",
        LOCKED => " (locked)",
        STATUS_ERR_FULL => " (the depot holds the most channels it can)",
        _ => "",
    };
    err(format!(
        "{} refused: {}{note}",
        op_name(op),
        status_name(status)
    ))
}

fn ok(r: Response) -> Result<Response, CmdError> {
    if r.status == OK {
        Ok(r)
    } else {
        Err(refused(r.op, r.status))
    }
}

fn parse_err(op: u8) -> CmdError {
    err(format!("{}: reply not understood", op_name(op)))
}

/// A depot ID as 8 hex digits.
pub fn depot_hex(d: [u8; 4]) -> String {
    hex(&d)
}

/// Checks an invite and area paths without touching the depot.
pub fn check_add(invite_text: &str, area_paths: &[Vec<u8>]) -> Result<Invite, CmdError> {
    let invite = Invite::from_text(invite_text).map_err(|_| err("invite is not valid"))?;
    let refs: Vec<&[u8]> = area_paths.iter().map(Vec::as_slice).collect();
    depot_record(&invite.secret, DepotId([0; 4]), &refs)
        .map_err(|_| err("area paths are not valid: up to 8, each path_len then its bytes"))?;
    Ok(invite)
}

/// One provisioning visit to a depot.
pub struct Session<S, C> {
    port: Port<S, C>,
    client: Client,
    pub build: Build,
    pub hello: HelloReply,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send, C: Clock> Session<S, C> {
    /// The stock handshake, then `HELLO`. Needs a radio with the depot role.
    pub async fn connect(io: S, clock: C) -> Result<Self, CmdError> {
        let mut port = Port::new(io, clock);
        let build = port.handshake().await?;
        let mut client = Client::new(F_MAX, 1);
        let r = ok(port.run(client.hello(EVENT_VERSION)).await?)?;
        let hello = HelloReply::parse(&r.body).ok_or_else(|| parse_err(r.op))?;
        if !hello.depot() {
            return Err(err("this radio has no depot role"));
        }
        Ok(Self {
            port,
            client,
            build,
            hello,
        })
    }

    /// `HELLO` again: drops the unlock. Every visit ends with it.
    pub async fn end(&mut self) -> Result<(), CmdError> {
        ok(self.port.run(self.client.hello(EVENT_VERSION)).await?).map(|_| ())
    }

    async fn info_raw(&mut self) -> Result<DepotInfoReply, CmdError> {
        let r = ok(self.port.run(self.client.depot_info()).await?)?;
        DepotInfoReply::parse(&r.body).ok_or_else(|| parse_err(r.op))
    }

    async fn unlock(&mut self, pw: &Password) -> Result<(), CmdError> {
        if !self.info_raw().await?.password_set {
            return Err(err("depot has no password yet: run claim"));
        }
        ok(self.port.run(self.client.unlock(pw.as_bytes())).await?).map(|_| ())
    }

    async fn channel(&mut self, index: u8) -> Result<ChannelReply, CmdError> {
        let r = ok(self.port.run(self.client.depot_channel(index)).await?)?;
        ChannelReply::parse(&r.body).ok_or_else(|| parse_err(r.op))
    }

    /// Every depot channel, in slot order.
    async fn channels(&mut self) -> Result<Vec<meshkeep_core::proto::ChannelRead>, CmdError> {
        let first = self.channel(0).await?;
        let mut out: Vec<_> = first.entry.into_iter().collect();
        for i in 1..first.channels {
            out.extend(self.channel(i).await?.entry);
        }
        Ok(out)
    }

    pub async fn info(&mut self) -> Result<Vec<String>, CmdError> {
        let i = self.info_raw().await?;
        let h = &self.hello;
        let mut s = format!(
            "password {}, channels {}/{}, store state {} ({} of {} bytes used), up {} s",
            if i.password_set { "set" } else { "not set" },
            i.channels,
            i.max_channels,
            i.store_state,
            i.store_used,
            i.store_bytes,
            i.running_s,
        );
        if i.espnow_channel == 0 {
            s.push_str(", no ESP-NOW");
        } else {
            let _ = write!(
                s,
                ", ESP-NOW {} channel {}",
                if i.espnow == 0 { "off" } else { "on" },
                i.espnow_channel
            );
        }
        if i.faults != 0 {
            let _ = write!(s, ", faults {:#04x}", i.faults);
        }
        let _ = write!(
            s,
            ", core {}.{}.{}, {} build",
            h.core_version[0],
            h.core_version[1],
            h.core_version[2],
            match self.build {
                Build::Companion => "companion",
                Build::Repeater => "repeater",
            }
        );
        Ok(vec![s])
    }

    pub async fn claim(&mut self, pw: &Password) -> Result<Vec<String>, CmdError> {
        if !(PASSWORD_MIN..=PASSWORD_MAX).contains(&pw.as_bytes().len())
            || std::str::from_utf8(pw.as_bytes()).is_err()
        {
            return Err(err(format!(
                "password is {PASSWORD_MIN} to {PASSWORD_MAX} bytes of UTF-8"
            )));
        }
        if self.info_raw().await?.password_set {
            return Err(err("depot already has a password: use unlock"));
        }
        ok(self
            .port
            .run(self.client.set_password(pw.as_bytes()))
            .await?)?;
        Ok(vec!["depot claimed".into()])
    }

    pub async fn check_password(&mut self, pw: &Password) -> Result<Vec<String>, CmdError> {
        self.unlock(pw).await?;
        Ok(vec!["password accepted".into()])
    }

    pub async fn list(&mut self, pw: &Password) -> Result<Vec<String>, CmdError> {
        self.unlock(pw).await?;
        let chans = self.channels().await?;
        if chans.is_empty() {
            return Ok(vec!["no channels".into()]);
        }
        Ok(chans
            .iter()
            .map(|c| {
                format!(
                    "depot {} hash {:02x} epoch {} held {} oldest {} s area paths {} digest {}",
                    depot_hex(c.depot_id),
                    c.hash,
                    c.epoch,
                    c.held,
                    c.oldest_s,
                    c.path_count,
                    hex(&c.digest)
                )
            })
            .collect())
    }

    /// Adds the invite's channel, or replaces its area paths if the depot holds it already, and
    /// returns the invite to hand out: reissued with the depot ID unless it already pins it.
    pub async fn add(
        &mut self,
        pw: &Password,
        invite_text: &str,
        area_paths: &[Vec<u8>],
        clear_paths: bool,
        rng: &mut impl RngCore,
    ) -> Result<Vec<String>, CmdError> {
        let invite = check_add(invite_text, area_paths)?;
        let refs: Vec<&[u8]> = area_paths.iter().map(Vec::as_slice).collect();
        let hash = channel_hash(&invite.secret);
        let pinned = |d: [u8; 4]| invite.depots.iter().any(|x| x.0 == d);
        let record_for = |d: [u8; 4]| {
            depot_record(&invite.secret, DepotId(d), &refs)
                .map(Zeroizing::new)
                .map_err(|_| err("area paths are not valid: up to 8, each path_len then its bytes"))
        };
        // The depot reports only a digest of its area paths, so a record without paths would
        // silently drop the ones it holds.
        let guard = |c: &meshkeep_core::proto::ChannelRead| {
            if c.path_count > 0 && area_paths.is_empty() && !clear_paths {
                Err(err(format!(
                    "depot holds {} area paths: give --area-path, or --clear-paths to drop them",
                    c.path_count
                )))
            } else {
                Ok(())
            }
        };

        self.unlock(pw).await?;
        let held = self.channels().await?;

        let mut chosen: Option<[u8; 4]> = None;
        let mut sent = false;
        // The depot holds a depot ID the invite already pins: this channel again.
        if let Some(c) = held.iter().find(|c| c.hash == hash && pinned(c.depot_id)) {
            guard(c)?;
            chosen = Some(c.depot_id);
        }
        // Left by an earlier attempt that never reached the invite, or another channel that
        // shares the hash: the record is accepted only for this channel.
        if chosen.is_none() {
            for c in held
                .iter()
                .filter(|c| c.hash == hash && !pinned(c.depot_id))
            {
                guard(c)?;
                let r = self
                    .port
                    .run(
                        self.client
                            .configure_depot_channel(&record_for(c.depot_id)?),
                    )
                    .await?;
                match r.status {
                    OK => {
                        chosen = Some(c.depot_id);
                        sent = true;
                        break;
                    }
                    STATUS_ERR_INPUT => {}
                    s => return Err(refused(r.op, s)),
                }
            }
        }
        let d = match chosen {
            Some(d) => d,
            None => {
                if invite.depots.len() >= 8 {
                    return Err(err("invite already lists 8 depots"));
                }
                let mut drawn = None;
                for _ in 0..DRAW_TRIES {
                    let mut b = [0u8; 4];
                    rng.fill_bytes(&mut b);
                    if !pinned(b) && !held.iter().any(|c| c.depot_id == b) {
                        drawn = Some(b);
                        break;
                    }
                }
                drawn.ok_or_else(|| err("could not draw a free depot ID"))?
            }
        };
        let record = record_for(d)?;
        if !sent {
            ok(self
                .port
                .run(self.client.configure_depot_channel(&record))
                .await?)?;
        }

        // Read it back: the depot's digest of the area paths must be ours.
        let want = DepotChannelRecord::from_bytes(&record)
            .map_err(|_| err("record not valid"))?
            .paths_digest();
        let after = self.channels().await?;
        let c = after
            .iter()
            .find(|c| c.depot_id == d)
            .ok_or_else(|| err("depot does not list the channel after adding it"))?;
        if c.digest != want || usize::from(c.path_count) != area_paths.len() {
            return Err(err("depot reports different area paths from the ones sent"));
        }
        let mut out = vec![format!(
            "depot {} {}, epoch {}, {} area paths",
            depot_hex(d),
            if held.iter().any(|h| h.depot_id == d) {
                "updated"
            } else {
                "added"
            },
            c.epoch,
            c.path_count
        )];
        if !pinned(d) {
            let next = invite
                .with_depot(DepotId(d))
                .map_err(|_| err("invite already lists 8 depots"))?;
            out.push(format!("invite {}", next.to_text()));
        }
        Ok(out)
    }

    pub async fn remove(&mut self, pw: &Password, d: [u8; 4]) -> Result<Vec<String>, CmdError> {
        self.unlock(pw).await?;
        let was_held = self.channels().await?.iter().any(|c| c.depot_id == d);
        ok(self
            .port
            .run(self.client.configure_depot_remove(DepotId(d)))
            .await?)?;
        Ok(vec![if was_held {
            format!("depot {} removed", depot_hex(d))
        } else {
            format!("depot {} not held", depot_hex(d))
        }])
    }

    pub async fn settings(
        &mut self,
        pw: &Password,
        espnow: Option<bool>,
        channel: Option<u8>,
    ) -> Result<Vec<String>, CmdError> {
        if espnow.is_none() && channel.is_none() {
            return Err(CmdError::Usage("give --espnow, --channel or both".into()));
        }
        if channel.is_some_and(|c| !(1..=13).contains(&c)) {
            return Err(CmdError::Usage("--channel is 1 to 13".into()));
        }
        self.unlock(pw).await?;
        let now = self.info_raw().await?;
        if now.espnow_channel == 0 {
            return Err(err("this depot has no ESP-NOW"));
        }
        let on = espnow.map_or(now.espnow, u8::from);
        ok(self
            .port
            .run(self.client.depot_settings(on, channel))
            .await?)?;
        let i = self.info_raw().await?;
        Ok(vec![format!(
            "ESP-NOW {} channel {}",
            if i.espnow == 0 { "off" } else { "on" },
            i.espnow_channel
        )])
    }
}

/// The stock handshake and `HELLO`, for a reset: a depot, or a depot that failed to start.
async fn reset_hello<S, C>(port: &mut Port<S, C>, client: &mut Client) -> Result<bool, CmdError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Clock,
{
    let build = port.handshake().await?;
    let r = port.run(client.hello(EVENT_VERSION)).await?;
    match HelloOutcome::from_reply(build, &r) {
        HelloOutcome::Depot(_) => Ok(false),
        HelloOutcome::StoppedDepot => Ok(true),
        HelloOutcome::NoDepotRole => Err(err("this radio has no depot role")),
        HelloOutcome::Refused(s) => Err(refused(OP_HELLO, s)),
        HelloOutcome::Unreadable => Err(parse_err(OP_HELLO)),
    }
}

/// `DEPOT_RESET`: wipes every channel, the password and the store (wire format section 8). USB
/// only; no password. A depot that failed to start answers `HELLO` with `UNKNOWN_OP` and is
/// sent the reset without a session. After `OK` the depot erases and reboots. No reply,
/// `NO_SESSION` or a dropped link means the reset may be under way, and a stopped depot may
/// fail to start again: then the port is closed, and `reopen` is tried for about 90 s until
/// `DEPOT_INFO` shows a blank depot.
pub async fn reset<S, C, F, Fut>(io: S, clock: C, mut reopen: F) -> Result<Vec<String>, CmdError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Clock,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<S>>,
{
    let mut port = Port::new(io, clock.clone());
    let mut client = Client::new(F_MAX, 1);
    let stopped = reset_hello(&mut port, &mut client).await?;
    let reply = port.run_or_silence(client.depot_reset()).await;
    match ResetOutcome::from_reply(reply.as_ref()) {
        // A stopped depot is confirmed too: it may fail to start again.
        ResetOutcome::Wiped if !stopped => return Ok(vec!["depot wiped, rebooting".into()]),
        ResetOutcome::Wiped | ResetOutcome::InProgress => {}
        ResetOutcome::Refused(st) => return Err(refused(OP_DEPOT_RESET, st)),
    }
    drop(port);
    for _ in 0..RESET_RECONNECT_TRIES {
        clock.sleep_ms(RESET_RECONNECT_INTERVAL_MS).await;
        let Ok(io) = reopen().await else { continue };
        let mut port = Port::new(io, clock.clone());
        let mut client = Client::new(F_MAX, 1);
        // Still erasing or rebooting: try again.
        let Ok(stopped) = reset_hello(&mut port, &mut client).await else {
            continue;
        };
        if stopped {
            return Err(err(
                "depot reset, but it still does not start: check its store",
            ));
        }
        // A lost or refused answer is retried within the window, as a failed handshake is.
        let Some(info) = port
            .run_or_silence(client.depot_info())
            .await
            .filter(Response::ok)
            .and_then(|r| DepotInfoReply::parse(&r.body))
        else {
            continue;
        };
        // The closing HELLO drops nothing on a blank depot; its answer does not decide.
        let _ = port.run_or_silence(client.hello(EVENT_VERSION)).await;
        if !reset_confirmed(&info) {
            return Err(err(
                "the depot came back with a password or channels: reset not done",
            ));
        }
        return Ok(vec!["depot wiped and back".into()]);
    }
    Err(err(
        "no answer from the depot within 90 s: reset not confirmed",
    ))
}

// ---------------------------------------------------------------------------
// Command line

const SUBCOMMANDS: [&str; 8] = [
    "info", "claim", "unlock", "list", "add", "remove", "settings", "reset",
];

/// `mkhost depot` with one of these first is a provisioning command; anything else runs a host
/// depot.
pub fn is_prov_command(args: &[String]) -> bool {
    args.first()
        .is_some_and(|a| SUBCOMMANDS.contains(&a.as_str()))
}

fn check_flags(args: &[String], values: &[&str], switches: &[&str]) -> Result<(), CmdError> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if switches.contains(&a.as_str()) {
            continue;
        }
        if values.contains(&a.as_str()) {
            if it.next().is_none_or(|v| v.starts_with("--")) {
                return Err(CmdError::Usage(format!("{a} needs a value")));
            }
            continue;
        }
        return Err(CmdError::Usage(format!("unexpected argument {a:?}")));
    }
    Ok(())
}

fn opt_flag(args: &[String], name: &str) -> Result<Option<String>, CmdError> {
    match flag_values(args, name).len() {
        0 => Ok(None),
        _ => one_flag(args, name).map(Some),
    }
}

/// The password, from `--password-file` or the terminal; `confirm` asks twice on a terminal.
pub fn read_password(file: Option<&str>, confirm: bool) -> Result<Password, CmdError> {
    if let Some(path) = file {
        let mut b = std::fs::read(path)?;
        while matches!(b.last(), Some(b'\n' | b'\r')) {
            b.pop();
        }
        return Ok(Password::new(b));
    }
    let tty = io::stdin().is_terminal();
    let first = read_line_hidden("password: ", tty)?;
    if confirm && tty {
        let again = read_line_hidden("again: ", tty)?;
        if first.0 != again.0 {
            return Err(CmdError::Usage("passwords differ".into()));
        }
    }
    Ok(first)
}

fn stty(args: &[&str]) -> Option<String> {
    use std::process::{Command, Stdio};
    let out = Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn read_line_hidden(prompt: &str, tty: bool) -> Result<Password, CmdError> {
    use std::io::Read;
    let saved = if tty { stty(&["-g"]) } else { None };
    if tty {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
    }
    // Raw-ish mode on a terminal: no echo, no line buffering, Ctrl-C as a byte, so it acts at
    // once and the saved state can be put back before exiting.
    let raw = saved.is_some();
    if raw {
        stty(&["-echo", "-icanon", "-isig", "min", "1"]);
    }
    let mut line: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(128));
    let mut interrupted = false;
    let mut result = Ok(());
    let stdin = io::stdin();
    let mut input = stdin.lock();
    loop {
        let mut b = [0u8; 1];
        match input.read(&mut b) {
            Ok(0) => break,
            Ok(_) => match b[0] {
                b'\n' | b'\r' => break,
                0x03 if raw => {
                    interrupted = true;
                    break;
                }
                0x04 if raw => break,
                0x08 | 0x7f if raw => {
                    // Drop one character, which may be several UTF-8 bytes.
                    while let Some(c) = line.pop() {
                        if c & 0xC0 != 0x80 {
                            break;
                        }
                    }
                }
                c => line.push(c),
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    if let Some(s) = saved {
        stty(&[&s]);
    }
    if tty {
        eprintln!();
    }
    if interrupted {
        std::process::exit(130);
    }
    result?;
    while matches!(line.last(), Some(b'\r')) {
        line.pop();
    }
    Ok(Password::new(std::mem::take(&mut *line)))
}

fn parse_depot_hex(s: &str) -> Result<[u8; 4], CmdError> {
    let bad = || CmdError::Usage("--depot-id is 8 hex digits".into());
    let b = unhex(s).map_err(|_| bad())?;
    <[u8; 4]>::try_from(b.as_slice()).map_err(|_| bad())
}

fn open_serial(path: &str) -> Result<tokio_serial::SerialStream, CmdError> {
    use tokio_serial::SerialPortBuilderExt;
    tokio_serial::new(path, SERIAL_BAUD)
        .open_native_async()
        .map_err(|e| CmdError::Io(io::Error::other(e.to_string())))
}

/// What a command needs of the password.
enum Need {
    None,
    Existing,
    New,
}

/// `mkhost depot <info|claim|unlock|list|add|remove|settings|reset> --port <serial> ...`
pub async fn cmd_depot_prov(args: &[String]) -> Result<(), CmdError> {
    let (sub, rest) = args.split_first().ok_or_else(|| err("missing command"))?;
    let (values, switches, need): (&[&str], &[&str], Need) = match sub.as_str() {
        "info" => (&["--port"], &[], Need::None),
        "reset" => (&["--port"], &["--yes"], Need::None),
        "claim" => (&["--port", "--password-file"], &[], Need::New),
        "unlock" | "list" => (&["--port", "--password-file"], &[], Need::Existing),
        "add" => (
            &[
                "--port",
                "--password-file",
                "--invite",
                "--invite-file",
                "--area-path",
            ],
            &["--clear-paths"],
            Need::Existing,
        ),
        "remove" => (
            &["--port", "--password-file", "--depot-id"],
            &[],
            Need::Existing,
        ),
        "settings" => (
            &["--port", "--password-file", "--espnow", "--channel"],
            &[],
            Need::Existing,
        ),
        _ => return Err(CmdError::Usage(format!("unknown depot command {sub:?}"))),
    };
    check_flags(rest, values, switches)?;
    let port = one_flag(rest, "--port")?;

    // Everything that can be wrong with the arguments is checked before the port is opened.
    let mut invite = None;
    let mut areas = Vec::new();
    let mut depot_id = None;
    let (mut espnow, mut channel) = (None, None);
    match sub.as_str() {
        "reset" if !rest.iter().any(|a| a == "--yes") => {
            return Err(CmdError::Usage(
                "reset wipes every channel and the password: add --yes".into(),
            ));
        }
        "add" => {
            invite = Some(
                match (
                    opt_flag(rest, "--invite")?,
                    opt_flag(rest, "--invite-file")?,
                ) {
                    (Some(t), None) => {
                        eprintln!("{INVITE_ARGV_WARNING}");
                        t
                    }
                    (None, Some(f)) => std::fs::read_to_string(f)?,
                    _ => {
                        return Err(CmdError::Usage(
                            "give one of --invite or --invite-file".into(),
                        ));
                    }
                },
            );
            for a in flag_values(rest, "--area-path") {
                areas.push(unhex(&a).map_err(|_| {
                    CmdError::Usage("--area-path is hex: path_len then the path".into())
                })?);
            }
            check_add(invite.as_deref().unwrap_or_default(), &areas)?;
        }
        "remove" => depot_id = Some(parse_depot_hex(&one_flag(rest, "--depot-id")?)?),
        "settings" => {
            espnow = match opt_flag(rest, "--espnow")?.as_deref() {
                None => None,
                Some("on") => Some(true),
                Some("off") => Some(false),
                Some(_) => return Err(CmdError::Usage("--espnow is on or off".into())),
            };
            channel = opt_flag(rest, "--channel")?
                .map(|c| {
                    c.parse::<u8>()
                        .map_err(|_| CmdError::Usage("--channel is 1 to 13".into()))
                })
                .transpose()?;
        }
        _ => {}
    }
    let password = match need {
        Need::None => None,
        Need::Existing => Some(read_password(
            opt_flag(rest, "--password-file")?.as_deref(),
            false,
        )?),
        Need::New => Some(read_password(
            opt_flag(rest, "--password-file")?.as_deref(),
            true,
        )?),
    };

    let clock = crate::clock::MonotonicClock::new();
    if sub == "reset" {
        let path = port.clone();
        let lines = reset(open_serial(&port)?, clock, move || {
            let path = path.clone();
            async move { open_serial(&path).map_err(|e| io::Error::other(e.to_string())) }
        })
        .await?;
        for line in lines {
            println!("{line}");
        }
        return Ok(());
    }
    let mut s = Session::connect(open_serial(&port)?, clock).await?;
    let pw = || password.as_ref().expect("password read for this command");
    let result = match sub.as_str() {
        "info" => s.info().await,
        "claim" => s.claim(pw()).await,
        "unlock" => s.check_password(pw()).await,
        "list" => s.list(pw()).await,
        "add" => {
            let mut rng = OsRng::new()?;
            s.add(
                pw(),
                invite.as_deref().unwrap_or_default(),
                &areas,
                rest.iter().any(|a| a == "--clear-paths"),
                &mut rng,
            )
            .await
        }
        "remove" => s.remove(pw(), depot_id.unwrap_or_default()).await,
        _ => s.settings(pw(), espnow, channel).await,
    };
    // Every visit ends with HELLO, which drops the unlock.
    let ended = s.end().await;
    for line in result? {
        println!("{line}");
    }
    ended
}

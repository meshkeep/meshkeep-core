//! `mkhost radio`: drive a Meshkeep companion over USB serial or TCP.
//!
//! Each invocation runs the stock handshake (`DEVICE_QUERY`, `APP_START`),
//! `HELLO`, `SET_CLOCK` from the injected host clock unless `--no-clock` is
//! given, and then one op. A stock radio prints one line and exits 2.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::future::Future;
use std::io::{self, Write};
use std::pin::pin;

use meshkeep_companion::codes::{push, resp};
use meshkeep_companion::{Clock, Transport};
use meshkeep_core::api::{Command, Event, FORMAT_2};
use meshkeep_core::depot::DepotState;
use meshkeep_core::member::ReceiveSource;
use meshkeep_core::message::MessageId;
use meshkeep_core::outbox::{OutboxState, Refusal};
use meshkeep_core::proto::client::{
    Build, Client, EventReader, Exchange, Failure, HelloReply, MAX_SENDS, REPLY_TIMEOUT_MS,
    ReadEventsReply, Step, app_start_frame, device_query_frame, op_name, status_name,
};
use meshkeep_core::proto::{
    F_MAX, GAP, OK, OP_READ_EVENTS, PUSH_CODE_MESHKEEP, RESP_CODE_MESHKEEP,
};
use meshkeep_core::{Error as CoreError, Invite, Millis, channel_hash};
use rand_core::RngCore;

use crate::client_cmd::clean;
use crate::clock::{MonotonicClock, Time};
use crate::depot_cmd::{CmdError, Link, OsRng, hex, unhex};

/// Whole-report limit: how long `report` waits in total for `ReportDone`
/// after sending `ReportState`. Not a per-frame timeout.
const REPORT_TIMEOUT_MS: Millis = 5_000;

/// `mkhost radio --help`.
pub const HELP: &str = "\
mkhost radio: drive a Meshkeep companion over USB serial or TCP

usage: mkhost radio <op> --port <serial or host:port> [--no-clock]

ops:
  hello
  status
  join --invite-file <file>
  leave --channel <hex>
  send --channel <hex> --text <text> [--ref <hex>]
  try-again --channel <hex> --id <hex>
  watch [--from <journal hex>:<cursor>] [--for <seconds>]
  report

Each op runs the stock handshake, HELLO and SET_CLOCK (unless --no-clock), then the op.
watch prints its resume cursor on exit; without --from it starts at the current end.
A stock radio prints `stock firmware: no Meshkeep ops` and exits 2.";

enum Op {
    Hello,
    Status,
    Join {
        invite: Invite,
    },
    Leave {
        channel: u8,
    },
    Send {
        channel: u8,
        text: String,
        reference: Option<[u8; 12]>,
    },
    TryAgain {
        channel: u8,
        id: MessageId,
    },
    Watch {
        from: Option<(u32, u32)>,
        for_s: Option<u64>,
    },
    Report,
}

struct RadioArgs {
    port: String,
    no_clock: bool,
    op: Op,
}

enum Parsed {
    Help,
    Run(RadioArgs),
}

fn parse_hex_n(s: &str, n: usize) -> Result<Vec<u8>, CmdError> {
    let t = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if t.len() != n * 2 {
        return Err(CmdError::Config(format!(
            "expected {n} bytes of hex, got {s:?}"
        )));
    }
    unhex(t)
}

fn parse_channel(s: &str) -> Result<u8, CmdError> {
    let t = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if t.is_empty() || t.len() > 2 {
        return Err(CmdError::Config(format!("bad channel hash: {s:?}")));
    }
    u8::from_str_radix(t, 16).map_err(|_| CmdError::Config(format!("bad channel hash: {s:?}")))
}

fn parse_ref(s: &str) -> Result<[u8; 12], CmdError> {
    let v = parse_hex_n(s, 12)?;
    let mut r = [0u8; 12];
    r.copy_from_slice(&v);
    Ok(r)
}

fn parse_id(s: &str) -> Result<MessageId, CmdError> {
    let v = parse_hex_n(s, 18)?;
    Ok(MessageId {
        sender_prefix: [v[0], v[1], v[2], v[3]],
        sender_epoch: u16::from_le_bytes([v[4], v[5]]),
        sequence: u32::from_le_bytes([v[6], v[7], v[8], v[9]]),
        digest: [v[10], v[11], v[12], v[13], v[14], v[15], v[16], v[17]],
    })
}

fn parse_from(s: &str) -> Result<(u32, u32), CmdError> {
    let (j, c) = s
        .split_once(':')
        .ok_or_else(|| CmdError::Config(format!("expected <journal>:<cursor>, got {s:?}")))?;
    let jt = j
        .strip_prefix("0x")
        .or_else(|| j.strip_prefix("0X"))
        .unwrap_or(j);
    let journal = u32::from_str_radix(jt, 16)
        .map_err(|_| CmdError::Config(format!("bad journal id: {s:?}")))?;
    let cursor: u32 = c
        .parse()
        .map_err(|_| CmdError::Config(format!("bad cursor: {s:?}")))?;
    Ok((journal, cursor))
}

fn next_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, CmdError> {
    *i += 1;
    let v = args
        .get(*i)
        .cloned()
        .ok_or_else(|| CmdError::Usage(format!("missing value for {flag}")))?;
    *i += 1;
    Ok(v)
}

fn set_once<T>(slot: &mut Option<T>, val: T, name: &str) -> Result<(), CmdError> {
    if slot.is_some() {
        return Err(CmdError::Usage(format!("{name} given twice")));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_args(args: &[String]) -> Result<Parsed, CmdError> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Parsed::Help);
    }
    if args.is_empty() {
        return Err(CmdError::Usage(
            "usage: mkhost radio <hello|status|join|leave|send|try-again|watch|report> --port <serial or host:port> [--no-clock]".into(),
        ));
    }
    let cmd = args[0].as_str();
    if cmd == "help" {
        return Ok(Parsed::Help);
    }
    if !matches!(
        cmd,
        "hello" | "status" | "join" | "leave" | "send" | "try-again" | "watch" | "report"
    ) {
        return Err(CmdError::Usage(format!("unknown radio op: {cmd}")));
    }
    let mut port = None;
    let mut no_clock = false;
    let mut invite_file = None;
    let mut channel = None;
    let mut text = None;
    let mut reference = None;
    let mut id = None;
    let mut from = None;
    let mut for_s = None;
    let mut i = 1;
    while i < args.len() {
        let a = args[i].clone();
        match a.as_str() {
            "--port" => {
                let v = next_value(args, &mut i, "--port")?;
                set_once(&mut port, v, "--port")?;
            }
            "--no-clock" => {
                no_clock = true;
                i += 1;
            }
            "--invite-file" if cmd == "join" => {
                let v = next_value(args, &mut i, "--invite-file")?;
                set_once(&mut invite_file, v, "--invite-file")?;
            }
            "--channel" if matches!(cmd, "leave" | "send" | "try-again") => {
                let v = next_value(args, &mut i, "--channel")?;
                set_once(&mut channel, parse_channel(&v)?, "--channel")?;
            }
            "--text" if cmd == "send" => {
                let v = next_value(args, &mut i, "--text")?;
                set_once(&mut text, v, "--text")?;
            }
            "--ref" if cmd == "send" => {
                let v = next_value(args, &mut i, "--ref")?;
                set_once(&mut reference, parse_ref(&v)?, "--ref")?;
            }
            "--id" if cmd == "try-again" => {
                let v = next_value(args, &mut i, "--id")?;
                set_once(&mut id, parse_id(&v)?, "--id")?;
            }
            "--from" if cmd == "watch" => {
                let v = next_value(args, &mut i, "--from")?;
                set_once(&mut from, parse_from(&v)?, "--from")?;
            }
            "--for" if cmd == "watch" => {
                let v = next_value(args, &mut i, "--for")?;
                let secs: u64 = v
                    .parse()
                    .map_err(|_| CmdError::Config(format!("bad seconds: {v:?}")))?;
                set_once(&mut for_s, secs, "--for")?;
            }
            _ => return Err(CmdError::Usage(format!("unexpected argument: {a}"))),
        }
    }
    let port = port.ok_or_else(|| CmdError::Usage("missing --port".into()))?;
    let op = match cmd {
        "hello" => Op::Hello,
        "status" => Op::Status,
        "join" => {
            let path =
                invite_file.ok_or_else(|| CmdError::Usage("join needs --invite-file".into()))?;
            let text = std::fs::read_to_string(&path)?;
            let invite = Invite::from_text(&text)
                .map_err(|_| CmdError::Config(format!("invite is not valid: {path}")))?;
            Op::Join { invite }
        }
        "leave" => {
            let channel = channel.ok_or_else(|| CmdError::Usage("leave needs --channel".into()))?;
            Op::Leave { channel }
        }
        "send" => {
            let channel = channel.ok_or_else(|| CmdError::Usage("send needs --channel".into()))?;
            let text = text.ok_or_else(|| CmdError::Usage("send needs --text".into()))?;
            Op::Send {
                channel,
                text,
                reference,
            }
        }
        "try-again" => {
            let channel =
                channel.ok_or_else(|| CmdError::Usage("try-again needs --channel".into()))?;
            let id = id.ok_or_else(|| CmdError::Usage("try-again needs --id".into()))?;
            Op::TryAgain { channel, id }
        }
        "watch" => Op::Watch { from, for_s },
        "report" => Op::Report,
        _ => unreachable!(),
    };
    Ok(Parsed::Run(RadioArgs { port, no_clock, op }))
}

fn state_word(s: OutboxState) -> String {
    match s {
        OutboxState::Queued => "queued".into(),
        OutboxState::Sent => "sent".into(),
        OutboxState::Waiting => "waiting".into(),
        OutboxState::Checking => "checking".into(),
        OutboxState::Held => "held".into(),
        OutboxState::Stored(n) => format!("stored {n}"),
        OutboxState::Retired { expired: true } => "expired".into(),
        OutboxState::Retired { expired: false } => "retired".into(),
        OutboxState::Discarded => "discarded".into(),
    }
}

fn refusal_word(r: Refusal) -> &'static str {
    match r {
        Refusal::TooLong => "text too long",
        Refusal::Full => "outbox full",
        Refusal::StreamSpent => "sender stream spent",
    }
}

fn source_word(s: ReceiveSource) -> &'static str {
    match s {
        ReceiveSource::Live => "live",
        ReceiveSource::Depot => "depot",
        ReceiveSource::CompanionQueue => "queue",
    }
}

fn depot_state_word(s: DepotState) -> &'static str {
    match s {
        DepotState::Running => "running",
        DepotState::Full => "full",
        DepotState::Stuck => "stuck",
    }
}

fn id_hex(id: &MessageId) -> String {
    let mut b = Vec::with_capacity(18);
    b.extend_from_slice(&id.sender_prefix);
    b.extend_from_slice(&id.sender_epoch.to_le_bytes());
    b.extend_from_slice(&id.sequence.to_le_bytes());
    b.extend_from_slice(&id.digest);
    hex(&b)
}

fn ch_text(c: Option<u8>) -> String {
    match c {
        Some(b) => format!("{b:02x}"),
        None => "--".into(),
    }
}

fn depots_hex(ds: &[meshkeep_core::DepotId]) -> String {
    if ds.is_empty() {
        return "-".into();
    }
    let mut s = String::new();
    for (i, d) in ds.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{}", hex(&d.0));
    }
    s
}

fn event_line(seq: u32, ev: &Event) -> String {
    let ch = match ev {
        Event::Queued { channel, .. }
        | Event::State { channel, .. }
        | Event::Refused { channel, .. }
        | Event::DepotNotStoring { channel, .. }
        | Event::DepotStoring { channel, .. }
        | Event::Heard { channel, .. }
        | Event::Message { channel, .. }
        | Event::Gap { channel, .. }
        | Event::InviteUpdate { channel, .. }
        | Event::CheckedAt { channel, .. }
        | Event::DepotState { channel, .. }
        | Event::EarlierOnDepot { channel, .. }
        | Event::Channel { channel, .. }
        | Event::ChannelRemoved { channel }
        | Event::References { channel, .. }
        | Event::ReportDone { channel, .. } => *channel,
        Event::StorageFault | Event::StorageRecovered => None,
    };
    let mut s = format!("seq {seq} ch {}", ch_text(ch));
    match ev {
        Event::Queued {
            id,
            reference,
            sender_ts,
            text,
            ..
        } => {
            let _ = write!(
                s,
                " queued {} ref {} ts {sender_ts}: {}",
                id_hex(id),
                hex(reference),
                clean(text)
            );
        }
        Event::State { id, state, .. } => {
            let _ = write!(s, " state {}: {}", id_hex(id), state_word(*state));
        }
        Event::Refused {
            reference, reason, ..
        } => {
            let _ = write!(
                s,
                " refused ref {}: {}",
                hex(reference),
                refusal_word(*reason)
            );
        }
        Event::DepotNotStoring { depot, .. } => {
            let _ = write!(s, " depot {} not storing", hex(&depot.0));
        }
        Event::DepotStoring { depot, .. } => {
            let _ = write!(s, " depot {} storing", hex(&depot.0));
        }
        Event::Heard {
            received, payload, ..
        } => {
            let _ = write!(s, " heard {received} {}", hex(payload));
        }
        Event::Message {
            id,
            sender_ts,
            source,
            rx,
            text,
            ..
        } => {
            let _ = write!(
                s,
                " message {} ts {sender_ts} source {}",
                id_hex(id),
                source_word(*source)
            );
            if let Some(m) = rx {
                let _ = write!(s, " rx {} {}", m.snr_x4, m.rssi);
            }
            let _ = write!(s, ": {}", clean(text));
        }
        Event::Gap {
            sender_prefix,
            epoch,
            sequence,
            ..
        } => {
            let _ = write!(
                s,
                " gap {} epoch {:04x} sequence {sequence}",
                hex(sender_prefix),
                epoch
            );
        }
        Event::InviteUpdate {
            version,
            valid_until,
            depots,
            ..
        } => {
            let _ = write!(
                s,
                " invite update version {version} valid until {valid_until} depots {}",
                depots_hex(depots)
            );
        }
        Event::CheckedAt { depot, unix, .. } => match unix {
            Some(u) => {
                let _ = write!(s, " depot {} checked at {u}", hex(&depot.0));
            }
            None => {
                let _ = write!(s, " depot {} checked at never", hex(&depot.0));
            }
        },
        Event::StorageFault => s.push_str(" storage fault"),
        Event::StorageRecovered => s.push_str(" storage recovered"),
        Event::DepotState { state, .. } => {
            let _ = write!(s, " depot state {}", depot_state_word(*state));
        }
        Event::EarlierOnDepot { depot, earlier, .. } => {
            let _ = write!(s, " depot {} earlier {}", hex(&depot.0), u8::from(*earlier));
        }
        Event::Channel {
            invite_version,
            valid_from,
            valid_until,
            depots,
            name,
            ..
        } => {
            let _ = write!(
                s,
                " channel invite {invite_version} valid {valid_from} to {valid_until} depots {} name {}",
                depots_hex(depots),
                clean(name)
            );
        }
        Event::ChannelRemoved { .. } => s.push_str(" channel removed"),
        Event::References { references, .. } => {
            let _ = write!(s, " references {}", references.len());
            for (r, id) in references {
                let _ = write!(s, " {}={}", hex(r), id_hex(id));
            }
        }
        Event::ReportDone { all, .. } => {
            let _ = write!(s, " report done all {}", u8::from(*all));
        }
    }
    s
}

fn failure_text(f: Failure) -> &'static str {
    match f {
        Failure::NoReply => "no reply",
        Failure::LostReply => "reply lost after sending",
        Failure::Sequence => "transfer kept failing",
    }
}

fn core_error_text(e: &CoreError) -> String {
    match e {
        CoreError::Truncated => "truncated".into(),
        CoreError::BadLength => "bad length".into(),
        CoreError::BadMac => "bad mac".into(),
        CoreError::BadTag => "bad tag".into(),
        CoreError::BadTrailer => "bad trailer".into(),
        CoreError::WrongChannel => "wrong channel".into(),
        CoreError::UnknownVersion => "unknown version".into(),
        CoreError::UnknownKind => "unknown kind".into(),
        CoreError::TooLong => "too long".into(),
        CoreError::Invalid(s) => format!("invalid ({s})"),
        _ => "invalid".into(),
    }
}

async fn ctrl_c() {
    let _ = tokio::signal::ctrl_c().await;
}

fn print_gap(out: &mut dyn Write, journal: u32, first: u32) -> Result<(), Fail> {
    writeln!(out, "gap: journal {journal:08x} from {first}")?;
    Ok(())
}

/// Why connecting or running failed.
pub enum Fail {
    /// The radio answered the stock handshake but not as Meshkeep firmware.
    Stock,
    Cmd(CmdError),
}

impl Fail {
    pub fn text(self) -> String {
        match self {
            Fail::Stock => "stock firmware: no Meshkeep ops".into(),
            Fail::Cmd(e) => e.to_string(),
        }
    }
}

impl From<CmdError> for Fail {
    fn from(e: CmdError) -> Self {
        Fail::Cmd(e)
    }
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail::Cmd(CmdError::Io(e))
    }
}

enum Outcome {
    Done(meshkeep_core::proto::client::Response),
    Failed(Failure),
}

/// A Meshkeep companion session over any transport. Used by `mkhost radio`
/// and by the bench scenarios through the guarded recorder.
pub struct Radio<T: Transport, C: Clock> {
    t: T,
    clock: C,
    client: Client,
    pushes: VecDeque<Vec<u8>>,
    hello: HelloReply,
    /// Raw packets seen in stock rx-log pushes (code 0x88).
    heard_logs: Vec<Vec<u8>>,
    /// Non-log stock pushes seen (code, body after the code).
    stock_pushes: Vec<(u8, Vec<u8>)>,
    /// Every non-rx-log frame received during the last stock exchange.
    last_frames: Vec<Vec<u8>>,
}

fn empty_hello() -> HelloReply {
    HelloReply {
        protocol: 0,
        abi_version: 0,
        core_version: [0; 3],
        capabilities: 0,
        command_version: 0,
        event_version: 0,
        max_transfer: 0,
        roles: 0,
        faults: 0,
        clock: 0,
        journal_id: 0,
        first_sequence: 0,
        next_sequence: 0,
    }
}

impl<T: Transport, C: Clock> Radio<T, C> {
    pub fn from_transport(t: T, clock: C) -> Self {
        Radio {
            t,
            clock,
            client: Client::new(F_MAX, 1),
            pushes: VecDeque::new(),
            hello: empty_hello(),
            heard_logs: Vec::new(),
            stock_pushes: Vec::new(),
            last_frames: Vec::new(),
        }
    }

    pub fn into_transport(self) -> T {
        self.t
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.t
    }

    pub fn take_heard(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.heard_logs)
    }

    pub fn take_stock_pushes(&mut self) -> Vec<(u8, Vec<u8>)> {
        std::mem::take(&mut self.stock_pushes)
    }

    pub fn last_frames(&self) -> Vec<Vec<u8>> {
        self.last_frames.clone()
    }

    fn note_frame(&mut self, frame: &[u8]) {
        let Some(&code) = frame.first() else {
            return;
        };
        if code == push::LOG_RX_DATA && frame.len() >= 3 {
            self.heard_logs.push(frame[3..].to_vec());
        } else if code >= 0x80 && code != PUSH_CODE_MESHKEEP {
            self.stock_pushes.push((code, frame[1..].to_vec()));
        }
    }

    pub async fn connect(
        mut t: T,
        clock: C,
        no_clock: bool,
        time: &dyn Time,
    ) -> Result<Self, Fail> {
        t.resync().await?;
        let build =
            stock_reply(&mut t, &clock, &device_query_frame(), Build::from_handshake).await?;
        if build == Build::Companion {
            let _: () = stock_reply(&mut t, &clock, &app_start_frame("mkhost"), |f| {
                matches!(f.first(), Some(&5 | &1)).then_some(())
            })
            .await?;
        }
        let mut radio = Radio::from_transport(t, clock);
        radio.hello_op().await?;

        if !no_clock {
            let unix = time.unix();
            if unix == 0 {
                return Err(Fail::Cmd(CmdError::Config(
                    "host clock is 0: pass --no-clock".into(),
                )));
            }
            radio.set_clock_op(unix).await?;
        }
        Ok(radio)
    }

    /// The `HELLO` that starts a session, using this client's stored tag.
    pub async fn hello_op(&mut self) -> Result<HelloReply, Fail> {
        let mut ex = self.client.hello(FORMAT_2);
        let Step::Send(first) = ex.start() else {
            return Err(Fail::Cmd(CmdError::Config(
                "HELLO: could not build request".into(),
            )));
        };
        self.send_frame(&first).await?;
        let reply = loop {
            match self.wait_hello(&mut ex).await? {
                None => return Err(Fail::Stock),
                Some(Step::Done(r)) => break r,
                Some(Step::Wait) => continue,
                Some(Step::Send(f)) => self.send_frame(&f).await?,
                Some(Step::Failed(f)) => {
                    return Err(Fail::Cmd(CmdError::Config(format!(
                        "HELLO failed: {}",
                        failure_text(f)
                    ))));
                }
            }
        };
        if reply.status != OK {
            return Err(Fail::Cmd(CmdError::Config(format!(
                "HELLO refused: {}",
                status_name(reply.status)
            ))));
        }
        let h = HelloReply::parse(&reply.body).ok_or(Fail::Stock)?;
        self.hello = h;
        Ok(h)
    }

    pub async fn set_clock_op(&mut self, unix: u32) -> Result<(), Fail> {
        let ex = self.client.set_clock(unix);
        self.require_ok(ex).await.map(|_| ())
    }

    pub async fn configure_invite_op(&mut self, text: &[u8]) -> Result<(), Fail> {
        let ex = self.client.configure_invite(text);
        self.require_ok(ex).await.map(|_| ())
    }

    pub async fn command_op(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        let ex = self.client.command(bytes);
        self.require_ok(ex).await.map(|_| ())
    }

    /// Reads the radio's `STATUS` reply.
    pub async fn status_reply(
        &mut self,
    ) -> Result<meshkeep_core::proto::client::StatusReply, Fail> {
        let ex = self.client.status();
        match self.exchange(ex).await? {
            Outcome::Done(r) if r.status == OK => {
                meshkeep_core::proto::client::StatusReply::parse(&r.body).ok_or_else(|| {
                    Fail::Cmd(CmdError::Config("STATUS: reply not understood".into()))
                })
            }
            Outcome::Done(r) => Err(Fail::Cmd(CmdError::Config(format!(
                "STATUS refused: {}",
                status_name(r.status)
            )))),
            Outcome::Failed(f) => Err(Fail::Cmd(CmdError::Config(format!(
                "STATUS: {}",
                failure_text(f)
            )))),
        }
    }

    pub async fn command_start_only_op(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        let mut ex = self.client.command(bytes);
        match ex.start() {
            Step::Send(f) => self.send_frame(&f).await,
            _ => Err(Fail::Cmd(CmdError::Config(
                "command has no first frame".into(),
            ))),
        }
    }

    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), Fail> {
        self.t
            .send(frame)
            .await
            .map_err(|e| Fail::Cmd(CmdError::Io(e)))
    }

    async fn wait(&mut self, ex: &mut Exchange) -> Result<Step, Fail> {
        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(REPLY_TIMEOUT_MS));
        loop {
            tokio::select! {
                biased;
                r = self.t.recv() => {
                    let frame = r?;
                    self.note_frame(&frame);
                    if frame.first() == Some(&PUSH_CODE_MESHKEEP) {
                        self.pushes.push_back(frame);
                        continue;
                    }
                    match ex.on_frame(&frame) {
                        Step::Wait => {}
                        s => return Ok(s),
                    }
                }
                () = sleep.as_mut() => {
                    return Ok(ex.on_timeout());
                }
            }
        }
    }

    /// Waits the spec's 2 s once for the `HELLO` reply. Push frames,
    /// including stock companion pushes 0x80 to 0x90, are not an answer.
    async fn wait_hello(&mut self, ex: &mut Exchange) -> Result<Option<Step>, Fail> {
        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(REPLY_TIMEOUT_MS));
        loop {
            tokio::select! {
                biased;
                r = self.t.recv() => {
                    let frame = r?;
                    self.note_frame(&frame);
                    let Some(&code) = frame.first() else {
                        continue;
                    };
                    if code == RESP_CODE_MESHKEEP {
                        match ex.on_frame(&frame) {
                            Step::Wait => {}
                            s => return Ok(Some(s)),
                        }
                    } else if (0x80..=0x90).contains(&code) {
                        // Stock companion push (for example PUSH_CODE_LOG_RX_DATA).
                    } else if code == PUSH_CODE_MESHKEEP {
                        self.pushes.push_back(frame);
                    } else {
                        return Err(Fail::Stock);
                    }
                }
                () = sleep.as_mut() => {
                    return Ok(None);
                }
            }
        }
    }

    async fn exchange(&mut self, mut ex: Exchange) -> Result<Outcome, Fail> {
        let mut step = ex.start();
        loop {
            match step {
                Step::Send(f) => {
                    self.send_frame(&f).await?;
                    step = self.wait(&mut ex).await?;
                }
                Step::Done(r) => return Ok(Outcome::Done(r)),
                Step::Failed(f) => return Ok(Outcome::Failed(f)),
                Step::Wait => step = self.wait(&mut ex).await?,
            }
        }
    }

    async fn require_ok(
        &mut self,
        ex: Exchange,
    ) -> Result<meshkeep_core::proto::client::Response, Fail> {
        let op = ex.op();
        match self.exchange(ex).await? {
            Outcome::Done(r) if r.status == OK => Ok(r),
            Outcome::Done(r) => Err(Fail::Cmd(CmdError::Config(format!(
                "{} refused: {}",
                op_name(r.op),
                status_name(r.status)
            )))),
            Outcome::Failed(f) => Err(Fail::Cmd(CmdError::Config(format!(
                "{}: {}",
                op_name(op),
                failure_text(f)
            )))),
        }
    }

    /// Sends a stock frame and waits for a reply with first byte `want`.
    /// Every non-rx-log frame seen is kept in `last_frames`.
    pub async fn stock_exchange(&mut self, frame: &[u8], want: u8) -> Result<Vec<u8>, Fail> {
        self.last_frames.clear();
        self.t.send(frame).await.map_err(Fail::from)?;
        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(REPLY_TIMEOUT_MS));
        loop {
            tokio::select! {
                biased;
                r = self.t.recv() => {
                    let f = r?;
                    self.note_frame(&f);
                    if f.is_empty() || f[0] == push::LOG_RX_DATA {
                        continue;
                    }
                    self.last_frames.push(f.clone());
                    if f[0] == want {
                        return Ok(f);
                    }
                    if f[0] == resp::ERR {
                        return Err(Fail::Cmd(CmdError::Config(format!(
                            "stock error {}",
                            f.get(1).copied().unwrap_or(0)
                        ))));
                    }
                }
                ()=sleep.as_mut() => {
                    return Err(Fail::Cmd(CmdError::Config(format!(
                        "no stock reply code {want}"
                    ))));
                }
            }
        }
    }

    /// Sends a stock frame and reads every frame until one starts with `end_code`.
    pub async fn stock_until(&mut self, frame: &[u8], end_code: u8) -> Result<Vec<Vec<u8>>, Fail> {
        self.last_frames.clear();
        self.t.send(frame).await.map_err(Fail::from)?;
        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(REPLY_TIMEOUT_MS));
        loop {
            tokio::select! {
                biased;
                r = self.t.recv() => {
                    let f = r?;
                    self.note_frame(&f);
                    if f.is_empty() || f[0] == push::LOG_RX_DATA {
                        continue;
                    }
                    self.last_frames.push(f.clone());
                    if f[0] == end_code {
                        return Ok(self.last_frames.clone());
                    }
                }
                ()=sleep.as_mut() => {
                    return Err(Fail::Cmd(CmdError::Config(format!(
                        "no stock frame code {end_code}"
                    ))));
                }
            }
        }
    }

    /// Reads frames for `ms` on the clock into `last_frames`, rx logs and pushes.
    pub async fn stock_listen(&mut self, ms: u64) -> Result<(), Fail> {
        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(ms));
        loop {
            tokio::select! {
                biased;
                r = self.t.recv() => {
                    let f = r?;
                    self.note_frame(&f);
                    if f.is_empty() || f[0] == push::LOG_RX_DATA {
                        continue;
                    }
                    self.last_frames.push(f);
                }
                ()=sleep.as_mut() => return Ok(())
            }
        }
    }

    /// Re-reads the radio's settings with `APP_START` and parses `SELF_INFO`.
    pub async fn self_info_now(&mut self) -> Result<meshkeep_companion::SelfInfo, Fail> {
        let frame = app_start_frame("mkhost-bench");
        let f = self.stock_exchange(&frame, resp::SELF_INFO).await?;
        parse_self_info_frame(&f)
            .map_err(|e| Fail::Cmd(CmdError::Config(format!("self info: {e}"))))
    }

    /// Replays events from `cursor` (or first on GAP) up to the READ_EVENTS
    /// reply's next sequence, collecting them as core events.
    pub async fn read_events_collect(
        &mut self,
        journal: u32,
        cursor: u32,
        wait_ms: u64,
    ) -> Result<(u8, u32, u32, Vec<(u32, Event)>), Fail> {
        let (status, reply) = self.read_events_status(journal, cursor).await?;
        let start = if status == OK {
            cursor
        } else {
            reply.first_sequence
        };
        let mut reader = EventReader::new(start);
        reader.restart(status, &reply);
        let mut out = Vec::new();
        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(wait_ms));
        loop {
            if let Some(frame) = self.pushes.pop_front() {
                self.note_frame(&frame);
                if let Some((seq, data)) = reader.on_frame(&frame)
                    && let Ok(Some(ev)) = Event::decode(&data)
                {
                    out.push((seq, ev));
                }
                continue;
            }
            if reader.next_sequence() >= reply.next_sequence {
                break;
            }
            let frame = tokio::select! {
                biased;
                r = self.t.recv() => match r {
                    Ok(f) => Some(f),
                    Err(e) => return Err(Fail::Cmd(CmdError::Io(e))),
                },
                ()=sleep.as_mut() => None,
            };
            let Some(frame) = frame else {
                break;
            };
            self.note_frame(&frame);
            if frame.first() == Some(&PUSH_CODE_MESHKEEP) {
                self.pushes.push_back(frame);
            }
        }
        Ok((status, reply.first_sequence, reply.next_sequence, out))
    }

    async fn read_events_status(
        &mut self,
        journal: u32,
        cursor: u32,
    ) -> Result<(u8, ReadEventsReply), Fail> {
        let ex = self.client.read_events(journal, cursor);
        let op = ex.op();
        let result = match self.exchange(ex).await? {
            Outcome::Done(r) if r.status == OK || r.status == GAP => {
                let reply = ReadEventsReply::parse(&r.body).ok_or_else(|| {
                    Fail::Cmd(CmdError::Config(format!(
                        "{}: reply not understood",
                        op_name(OP_READ_EVENTS)
                    )))
                })?;
                Ok((r.status, reply))
            }
            Outcome::Done(r) => Err(Fail::Cmd(CmdError::Config(format!(
                "{} refused: {}",
                op_name(r.op),
                status_name(r.status)
            )))),
            Outcome::Failed(f) => Err(Fail::Cmd(CmdError::Config(format!(
                "{}: {}",
                op_name(op),
                failure_text(f)
            )))),
        };
        // Any push read while waiting for the reply belongs to the stream
        // being replaced; the new stream replays from the cursor.
        if result.is_ok() {
            self.pushes.clear();
        }
        result
    }

    async fn op_watch(
        &mut self,
        from: Option<(u32, u32)>,
        for_s: Option<u64>,
        out: &mut dyn Write,
    ) -> Result<i32, Fail> {
        self.op_watch_with_cancel(from, for_s, out, ctrl_c()).await
    }

    async fn op_watch_with_cancel<F: Future<Output = ()>>(
        &mut self,
        from: Option<(u32, u32)>,
        for_s: Option<u64>,
        out: &mut dyn Write,
        cancel: F,
    ) -> Result<i32, Fail> {
        let (jid, cursor) = from.unwrap_or((self.hello.journal_id, self.hello.next_sequence));
        let (status, reply) = match self.read_events_status(jid, cursor).await {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(out, "cursor {jid:08x}:{cursor}");
                return Err(e);
            }
        };
        if status == GAP {
            print_gap(out, self.hello.journal_id, reply.first_sequence)?;
        }
        let mut reader = EventReader::new(if status == OK {
            cursor
        } else {
            reply.first_sequence
        });
        reader.restart(status, &reply);

        let clock = self.clock.clone();
        let mut sleep = pin!(async move {
            match for_s {
                Some(s) => clock.sleep_ms(s.saturating_mul(1000)).await,
                None => std::future::pending::<()>().await,
            }
        });
        let mut cancel = pin!(cancel);
        let mut loop_error: Option<Fail> = None;
        loop {
            let frame = if let Some(f) = self.pushes.pop_front() {
                Some(f)
            } else {
                tokio::select! {
                    biased;
                    r = self.t.recv() => match r {
                        Ok(f) => Some(f),
                        Err(e) => {
                            loop_error = Some(Fail::Cmd(CmdError::Io(e)));
                            None
                        }
                    },
                    () = sleep.as_mut() => None,
                    () = cancel.as_mut() => None,
                }
            };
            let Some(frame) = frame else { break };
            if frame.first() != Some(&PUSH_CODE_MESHKEEP) {
                continue;
            }
            if let Some((seq, data)) = reader.on_frame(&frame) {
                match print_event(seq, &data, out) {
                    Ok(_) => {}
                    Err(e) => {
                        loop_error = Some(e);
                        break;
                    }
                }
            }
            if reader.needs_resync() {
                match self
                    .read_events_status(self.hello.journal_id, reader.next_sequence())
                    .await
                {
                    Ok((st, re)) => {
                        if st == GAP
                            && let Err(e) = print_gap(out, self.hello.journal_id, re.first_sequence)
                        {
                            loop_error = Some(e);
                            break;
                        }
                        reader.restart(st, &re);
                    }
                    Err(e) => {
                        loop_error = Some(e);
                        break;
                    }
                }
            }
        }
        let cursor = reader.next_sequence();
        let wrote = writeln!(out, "cursor {:08x}:{cursor}", self.hello.journal_id);
        if let Some(e) = loop_error {
            let _ = wrote;
            return Err(e);
        }
        wrote?;
        Ok(0)
    }

    /// Sends `ReportState` for all channels and collects every event pushed
    /// until `ReportDone`, in order with its sequence number.
    pub async fn report_events(&mut self) -> Result<Vec<(u32, Event)>, Fail> {
        let mut events = Vec::new();
        self.report_events_into(&mut events).await?;
        Ok(events)
    }

    /// Like `report_events`, but pushes into a buffer the caller owns, so events already
    /// received survive when the future is dropped mid-command (a reset timer winning).
    pub async fn report_events_into(&mut self, events: &mut Vec<(u32, Event)>) -> Result<(), Fail> {
        let cursor = self.hello.next_sequence;
        let (status, reply) = self
            .read_events_status(self.hello.journal_id, cursor)
            .await?;
        let mut reader = EventReader::new(if status == OK {
            cursor
        } else {
            reply.first_sequence
        });
        reader.restart(status, &reply);

        let cmd = Command::ReportState {
            all: true,
            channel: Some(0),
        };
        let bytes = cmd
            .encode(self.hello.command_version)
            .map_err(|e| CmdError::Config(format!("ReportState: {}", core_error_text(&e))))?;
        let ex = self.client.command(&bytes);
        self.require_ok(ex).await?;

        let clock = self.clock.clone();
        let mut sleep = pin!(clock.sleep_ms(REPORT_TIMEOUT_MS));
        loop {
            let frame = if let Some(f) = self.pushes.pop_front() {
                f
            } else {
                tokio::select! {
                    biased;
                    r = self.t.recv() => r?,
                    () = sleep.as_mut() => {
                        return Err(Fail::Cmd(CmdError::Config(
                            "report: timed out waiting for ReportDone".into(),
                        )));
                    }
                }
            };
            if frame.first() != Some(&PUSH_CODE_MESHKEEP) {
                continue;
            }
            if let Some((seq, data)) = reader.on_frame(&frame) {
                match Event::decode(&data) {
                    Ok(Some(ev)) => {
                        let done = matches!(ev, Event::ReportDone { .. });
                        events.push((seq, ev));
                        if done {
                            self.hello.next_sequence = reader.next_sequence();
                            return Ok(());
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err(Fail::Cmd(CmdError::Config(format!(
                            "event {seq}: {}",
                            core_error_text(&e)
                        ))));
                    }
                }
            }
            if reader.needs_resync() {
                let (st, re) = self
                    .read_events_status(self.hello.journal_id, reader.next_sequence())
                    .await?;
                reader.restart(st, &re);
            }
        }
    }

    async fn op_report(&mut self, out: &mut dyn Write) -> Result<i32, Fail> {
        let cursor = self.hello.next_sequence;
        let (status, reply) = self
            .read_events_status(self.hello.journal_id, cursor)
            .await?;
        if status == GAP {
            print_gap(out, self.hello.journal_id, reply.first_sequence)?;
        }
        let mut reader = EventReader::new(if status == OK {
            cursor
        } else {
            reply.first_sequence
        });
        reader.restart(status, &reply);

        let cmd = Command::ReportState {
            all: true,
            channel: Some(0),
        };
        let bytes = cmd
            .encode(self.hello.command_version)
            .map_err(|e| CmdError::Config(format!("ReportState: {}", core_error_text(&e))))?;
        let ex = self.client.command(&bytes);
        self.require_ok(ex).await?;

        let clock = self.clock.clone();
        // One deadline for the whole report, not reset by earlier events.
        let mut sleep = pin!(clock.sleep_ms(REPORT_TIMEOUT_MS));
        loop {
            let frame = if let Some(f) = self.pushes.pop_front() {
                f
            } else {
                tokio::select! {
                    biased;
                    r = self.t.recv() => r?,
                    () = sleep.as_mut() => {
                        return Err(Fail::Cmd(CmdError::Config(
                            "report: timed out waiting for ReportDone".into(),
                        )));
                    }
                }
            };
            if frame.first() != Some(&PUSH_CODE_MESHKEEP) {
                continue;
            }
            if let Some((seq, data)) = reader.on_frame(&frame)
                && let Some(Event::ReportDone { .. }) = print_event(seq, &data, out)?
            {
                return Ok(0);
            }
            if reader.needs_resync() {
                let (st, re) = self
                    .read_events_status(self.hello.journal_id, reader.next_sequence())
                    .await?;
                if st == GAP {
                    print_gap(out, self.hello.journal_id, re.first_sequence)?;
                }
                reader.restart(st, &re);
            }
        }
    }
}

async fn stock_reply<T: Transport, C: Clock, U>(
    t: &mut T,
    clock: &C,
    frame: &[u8],
    pick: impl Fn(&[u8]) -> Option<U>,
) -> Result<U, Fail> {
    let mut last_err: Option<io::Error> = None;
    for _ in 0..MAX_SENDS {
        match t.send(frame).await {
            Ok(()) => {}
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        }
        let mut sleep = pin!(clock.sleep_ms(REPLY_TIMEOUT_MS));
        loop {
            tokio::select! {
                biased;
                r = t.recv() => {
                    let f = r?;
                    if let Some(v) = pick(&f) {
                        return Ok(v);
                    }
                }
                () = sleep.as_mut() => {
                    break;
                }
            }
        }
    }
    let msg = match last_err {
        Some(e) => format!("handshake: {e}"),
        None => "handshake: no reply, is this a companion?".to_string(),
    };
    Err(Fail::Cmd(CmdError::Config(msg)))
}

fn parse_self_info_frame(f: &[u8]) -> Result<meshkeep_companion::SelfInfo, &'static str> {
    if f.len() < 58 {
        return Err("self info too short");
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&f[4..36]);
    Ok(meshkeep_companion::SelfInfo {
        adv_type: f[1],
        tx_power_dbm: f[2] as i8,
        max_tx_power_dbm: f[3] as i8,
        public_key,
        lat_micro: u32::from_le_bytes([f[36], f[37], f[38], f[39]]) as i32,
        lon_micro: u32::from_le_bytes([f[40], f[41], f[42], f[43]]) as i32,
        multi_acks: f[44],
        advert_loc_policy: f[45],
        telemetry_modes: f[46],
        manual_add_contacts: f[47],
        freq_khz: u32::from_le_bytes([f[48], f[49], f[50], f[51]]),
        bw_hz: u32::from_le_bytes([f[52], f[53], f[54], f[55]]),
        sf: f[56],
        cr: f[57],
        name: String::from_utf8_lossy(&f[58..]).into_owned(),
    })
}

fn print_event(seq: u32, data: &[u8], out: &mut dyn Write) -> Result<Option<Event>, Fail> {
    let ev = match Event::decode(data) {
        Ok(Some(ev)) => ev,
        Ok(None) => return Ok(None),
        Err(e) => {
            return Err(Fail::Cmd(CmdError::Config(format!(
                "event {seq}: {}",
                core_error_text(&e)
            ))));
        }
    };
    writeln!(out, "{}", event_line(seq, &ev))?;
    Ok(Some(ev))
}

fn encode_command(cmd: &Command<'_>, version: u8) -> Result<Vec<u8>, CmdError> {
    cmd.encode(version).map_err(|e| {
        CmdError::Config(format!(
            "command not supported by radio: {}",
            core_error_text(&e)
        ))
    })
}

async fn execute<T: Transport, C: Clock, R: RngCore>(
    args: RadioArgs,
    transport: T,
    clock: C,
    time: &dyn Time,
    rng: &mut R,
    out: &mut dyn Write,
) -> Result<i32, CmdError> {
    let mut radio = match Radio::connect(transport, clock, args.no_clock, time).await {
        Ok(r) => r,
        Err(Fail::Stock) => {
            writeln!(out, "stock firmware: no Meshkeep ops")?;
            return Ok(2);
        }
        Err(Fail::Cmd(e)) => return Err(e),
    };
    match args.op {
        Op::Hello => {
            let h = radio.hello;
            writeln!(out, "protocol {}", h.protocol)?;
            writeln!(out, "abi {}", h.abi_version)?;
            writeln!(
                out,
                "core {}.{}.{}",
                h.core_version[0], h.core_version[1], h.core_version[2]
            )?;
            writeln!(out, "capabilities 0x{:016x}", h.capabilities)?;
            writeln!(out, "command version 0x{:02x}", h.command_version)?;
            writeln!(out, "event version 0x{:02x}", h.event_version)?;
            writeln!(out, "max transfer {}", h.max_transfer)?;
            writeln!(out, "roles 0x{:02x}", h.roles)?;
            writeln!(out, "faults 0x{:02x}", h.faults)?;
            writeln!(out, "clock {}", h.clock)?;
            writeln!(out, "journal {:08x}", h.journal_id)?;
            writeln!(out, "first sequence {}", h.first_sequence)?;
            writeln!(out, "next sequence {}", h.next_sequence)?;
            Ok(0)
        }
        Op::Status => {
            let ex = radio.client.status();
            let r = radio.require_ok(ex).await.map_err(fail_cmd)?;
            let st = meshkeep_core::proto::client::StatusReply::parse(&r.body)
                .ok_or_else(|| CmdError::Config("STATUS: reply not understood".into()))?;
            writeln!(out, "store state {}", st.store_state)?;
            writeln!(out, "store epoch {}", st.store_epoch)?;
            writeln!(out, "held packets {}", st.held_packets)?;
            writeln!(out, "oldest held seconds {}", st.oldest_held_s)?;
            writeln!(out, "outbox messages {}", st.outbox_messages)?;
            writeln!(out, "rx taken {}", st.rx_taken)?;
            writeln!(out, "rx ignored {}", st.rx_ignored)?;
            writeln!(out, "heap budget {}", st.heap_budget)?;
            writeln!(out, "heap used {}", st.heap_used)?;
            writeln!(out, "heap peak {}", st.heap_peak)?;
            writeln!(out, "last error {}", st.last_error)?;
            writeln!(out, "faults 0x{:02x}", st.faults)?;
            Ok(0)
        }
        Op::Join { invite } => {
            let hash = channel_hash(&invite.secret);
            let text = invite.to_text();
            let ex = radio.client.configure_invite(text.as_bytes());
            radio.require_ok(ex).await.map_err(fail_cmd)?;
            writeln!(out, "joined {:02x}", hash)?;
            Ok(0)
        }
        Op::Leave { channel } => {
            let ex = radio.client.configure_remove(channel);
            radio.require_ok(ex).await.map_err(fail_cmd)?;
            writeln!(out, "left {:02x}", channel)?;
            Ok(0)
        }
        Op::Send {
            channel,
            text,
            reference,
        } => {
            let reference = match reference {
                Some(r) => r,
                None => {
                    let mut r = [0u8; 12];
                    rng.fill_bytes(&mut r);
                    if r == [0u8; 12] {
                        r[11] = 1;
                    }
                    r
                }
            };
            writeln!(out, "ref {}", hex(&reference))?;
            let cmd = Command::Send {
                channel: Some(channel),
                reference,
                text: &text,
            };
            let bytes = encode_command(&cmd, radio.hello.command_version)?;
            let ex = radio.client.command(&bytes);
            match radio.exchange(ex).await.map_err(fail_cmd)? {
                Outcome::Done(r) if r.status == OK => {
                    writeln!(out, "ok")?;
                    Ok(0)
                }
                Outcome::Done(r) => {
                    writeln!(out, "not confirmed: {}", status_name(r.status))?;
                    Ok(1)
                }
                Outcome::Failed(f) => {
                    writeln!(out, "not confirmed: {}", failure_text(f))?;
                    Ok(1)
                }
            }
        }
        Op::TryAgain { channel, id } => {
            let cmd = Command::TryAgain {
                channel: Some(channel),
                id,
            };
            let bytes = encode_command(&cmd, radio.hello.command_version)?;
            let ex = radio.client.command(&bytes);
            radio.require_ok(ex).await.map_err(fail_cmd)?;
            writeln!(out, "ok")?;
            Ok(0)
        }
        Op::Watch { from, for_s } => radio.op_watch(from, for_s, out).await.map_err(fail_cmd),
        Op::Report => radio.op_report(out).await.map_err(fail_cmd),
    }
}

fn fail_cmd(f: Fail) -> CmdError {
    match f {
        Fail::Cmd(e) => e,
        Fail::Stock => CmdError::Config("stock firmware: no Meshkeep ops".into()),
    }
}

/// `mkhost radio ...`: drive a Meshkeep companion.
pub async fn cmd_radio(args: &[String]) -> Result<(), CmdError> {
    let parsed = parse_args(args)?;
    let args = match parsed {
        Parsed::Help => {
            println!("{HELP}");
            return Ok(());
        }
        Parsed::Run(a) => a,
    };
    let link = if !args.port.starts_with('/') && args.port.contains(':') {
        Link::Tcp(meshkeep_companion::tcp(&args.port).await?)
    } else {
        Link::Serial(meshkeep_companion::serial(&args.port)?)
    };
    let clock = MonotonicClock::new();
    let time = clock;
    let mut rng = OsRng::new()?;
    let mut out = io::stdout().lock();
    let result = execute(args, link, clock, &time, &mut rng, &mut out).await;
    // Flush before an error or nonzero exit: main calls process::exit.
    let flushed = out.flush();
    drop(out);
    let code = result?;
    flushed?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

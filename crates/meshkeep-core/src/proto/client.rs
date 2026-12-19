//! The client side of the Meshkeep companion sub-protocol (meshkeep-spec
//! `docs/companion-protocol.md`, `docs/wire-format.md` section 8): request
//! builders, the response parser, the serial deframer and the resend rules.
//! `mkhost`, the app's bridge and `meshkeep-wasm` share it.
//!
//! Sans-IO and clockless. The host writes each [`Step::Send`] frame, feeds
//! every frame it reads to [`Exchange::on_frame`], and calls
//! [`Exchange::on_timeout`] when [`REPLY_TIMEOUT_MS`] pass without the
//! answer. Frames here exclude the serial `<` or `>` and length: use
//! [`serial_frame`] to add them and [`Deframer`] to take them off.
//!
//! Idempotent ops are resent after a lost reply; a chunked op whose part was
//! resent after its reply was lost is answered `BAD_SEQUENCE`, and the
//! exchange then starts again from part 0 under a new tag. Member
//! `CONFIGURE` kinds 2 and 3 and `COMMAND` are not idempotent: only a
//! `COMMAND` `Send` with a non-zero client reference is resent, because the
//! core deduplicates it. Their last frame is never resent automatically; a
//! timeout after it returns [`Failure::LostReply`] so the caller can check
//! events or state instead of running the command twice.

use alloc::vec::Vec;

use super::{
    CFG_DEPOT_CHANNEL, CFG_DEPOT_REMOVE, CFG_INVITE, CFG_REMOVE_CHANNEL, CMD_APP_START,
    CMD_DEVICE_QUERY, CMD_MESHKEEP, CONTINUE, ChannelRead, F_MAX, F_MIN, OP_COMMAND, OP_CONFIGURE,
    OP_DEPOT_ANNOUNCEMENTS, OP_DEPOT_CHANNEL, OP_DEPOT_INFO, OP_DEPOT_RESET, OP_DEPOT_SETTINGS,
    OP_HELLO, OP_READ_EVENTS, OP_SET_CLOCK, OP_SET_PASSWORD, OP_STATUS, OP_UNLOCK,
    PUSH_CODE_MESHKEEP, RESP_CODE_MESHKEEP, WIPE,
};
use crate::time::Millis;
use crate::types::DepotId;

pub use super::client_events::EventReader;

/// How long the client waits for a reply before it resends.
pub const REPLY_TIMEOUT_MS: Millis = 2_000;
/// Sends of one frame, the first included, before the exchange gives up.
pub const MAX_SENDS: u8 = 4;
/// Times one exchange starts again after `BAD_SEQUENCE`.
pub const MAX_RESTARTS: u8 = 3;

/// Upstream `RESP_CODE_ERR`: a stock radio's answer to a command it does not
/// know, and so a repeater build's answer to the stock handshake.
pub const RESP_CODE_ERR: u8 = 1;
/// Upstream `RESP_CODE_SELF_INFO`, the answer to `CMD_APP_START`.
pub const RESP_CODE_SELF_INFO: u8 = 5;
/// Upstream `RESP_CODE_DEVICE_INFO`, the answer to `CMD_DEVICE_QUERY`.
pub const RESP_CODE_DEVICE_INFO: u8 = 13;

/// Shortest and longest frame a repeater build's deframer accepts.
pub const REPEATER_FRAME_MIN: usize = 2;
pub const REPEATER_FRAME_MAX: usize = 176;
/// A length above this in a `>` header is line noise, not a frame.
const WIRE_CAP: usize = 4096;

/// Marker of a frame from the app.
pub const SERIAL_TO_RADIO: u8 = b'<';
/// Marker of a frame from the radio.
pub const SERIAL_FROM_RADIO: u8 = b'>';

/// `<`, the length (2, little-endian) and the payload. The copy holds whatever the payload
/// does: wipe it once written.
pub fn serial_frame(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 3);
    v.push(SERIAL_TO_RADIO);
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// The stock `CMD_DEVICE_QUERY` that opens the handshake and tells the
/// builds apart.
pub fn device_query_frame() -> Vec<u8> {
    alloc::vec![CMD_DEVICE_QUERY, 3]
}

/// The stock `CMD_APP_START` that follows it on a companion build.
pub fn app_start_frame(app_name: &str) -> Vec<u8> {
    let mut v = alloc::vec![CMD_APP_START, 1, 0, 0, 0, 0, 0, 0];
    v.extend_from_slice(app_name.as_bytes());
    v.truncate(F_MAX);
    v
}

/// What the stock handshake showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// Answered `DEVICE_INFO`: every `>` frame is parsed.
    Companion,
    /// Answered `RESP_CODE_ERR`: the serial line carries CLI text too.
    Repeater,
}

impl Build {
    /// The build a handshake answer shows, if it is one.
    pub fn from_handshake(frame: &[u8]) -> Option<Build> {
        match frame.first() {
            Some(&RESP_CODE_DEVICE_INFO) => Some(Build::Companion),
            Some(&RESP_CODE_ERR) => Some(Build::Repeater),
            _ => None,
        }
    }

    pub fn deframer_mode(self) -> Mode {
        match self {
            Build::Companion => Mode::Companion,
            Build::Repeater => Mode::Repeater,
        }
    }
}

/// Which `>` frames a [`Deframer`] accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Before the build is known: only the handshake answers, `DEVICE_INFO`
    /// and `RESP_CODE_ERR`, 2 to 176 bytes. Bytes outside frames are skipped.
    Probe,
    /// A companion build: every `>` frame.
    Companion,
    /// A repeater build: bytes outside frames (CLI echo, `  -> ` replies and
    /// log lines) are skipped, and a `>` frame is taken only if its length is
    /// 2 to 176 and its first byte is `RESP_CODE_MESHKEEP`,
    /// `PUSH_CODE_MESHKEEP` or `RESP_CODE_ERR`.
    Repeater,
}

impl Mode {
    fn accepts(self, code: u8) -> bool {
        match self {
            Mode::Probe => code == RESP_CODE_DEVICE_INFO || code == RESP_CODE_ERR,
            Mode::Companion => true,
            Mode::Repeater => {
                code == RESP_CODE_MESHKEEP || code == PUSH_CODE_MESHKEEP || code == RESP_CODE_ERR
            }
        }
    }
}

/// Takes frames off a serial byte stream.
pub struct Deframer {
    mode: Mode,
    buf: Vec<u8>,
}

impl Deframer {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            buf: Vec::new(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.mode = mode;
    }

    /// Drops buffered bytes: a partly received frame that will not finish.
    pub fn reset(&mut self) {
        self.buf.clear();
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next frame's payload, or `None` until more bytes arrive.
    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.buf.iter().position(|&b| b == SERIAL_FROM_RADIO) {
                Some(0) => {}
                Some(p) => {
                    self.buf.drain(..p);
                }
                None => {
                    self.buf.clear();
                    return None;
                }
            }
            if self.buf.len() < 3 {
                return None;
            }
            let len = usize::from(self.buf[1]) | (usize::from(self.buf[2]) << 8);
            let strict = self.mode != Mode::Companion;
            if strict {
                if !(REPEATER_FRAME_MIN..=REPEATER_FRAME_MAX).contains(&len) {
                    self.buf.drain(..1);
                    continue;
                }
                if self.buf.len() > 3 && !self.mode.accepts(self.buf[3]) {
                    self.buf.drain(..1);
                    continue;
                }
            } else if len == 0 {
                self.buf.drain(..3);
                continue;
            } else if len > WIRE_CAP {
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 3 + len {
                return None;
            }
            let frame = self.buf[3..3 + len].to_vec();
            self.buf.drain(..3 + len);
            return Some(frame);
        }
    }
}

/// A Meshkeep reply: `RESP_CODE_MESHKEEP || op || tag || status || body`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub op: u8,
    pub tag: u8,
    pub status: u8,
    pub body: Vec<u8>,
}

impl Response {
    /// `None` for a frame that is not a Meshkeep reply.
    pub fn parse(frame: &[u8]) -> Option<Response> {
        match frame {
            [RESP_CODE_MESHKEEP, op, tag, status, body @ ..] => Some(Response {
                op: *op,
                tag: *tag,
                status: *status,
                body: body.to_vec(),
            }),
            _ => None,
        }
    }

    pub fn ok(&self) -> bool {
        self.status == super::OK
    }
}

/// `MK_ERR_INPUT` as a status.
pub const STATUS_ERR_INPUT: u8 = 0x85;
/// `MK_ERR_FULL` as a status.
pub const STATUS_ERR_FULL: u8 = 0x88;

/// A status as the spec names it.
pub fn status_name(status: u8) -> &'static str {
    match status {
        0 => "OK",
        1 => "CONTINUE",
        2 => "GAP",
        3 => "BAD_SEQUENCE",
        4 => "BAD_FRAME",
        5 => "UNKNOWN_OP",
        6 => "NO_SESSION",
        7 => "LOCKED",
        8 => "DENIED",
        9 => "NOT_ALLOWED",
        0x81 => "MK_ERR_ABI",
        0x82 => "MK_ERR_ARG",
        0x83 => "MK_ERR_BUFFER",
        0x84 => "MK_ERR_STATE",
        0x85 => "MK_ERR_INPUT",
        0x86 => "MK_ERR_VERSION",
        0x87 => "MK_ERR_STORAGE",
        0x88 => "MK_ERR_FULL",
        _ => "UNKNOWN",
    }
}

/// An op as the spec names it.
pub fn op_name(op: u8) -> &'static str {
    match op {
        OP_HELLO => "HELLO",
        super::OP_STATUS => "STATUS",
        super::OP_SET_CLOCK => "SET_CLOCK",
        OP_CONFIGURE => "CONFIGURE",
        super::OP_COMMAND => "COMMAND",
        super::OP_READ_EVENTS => "READ_EVENTS",
        OP_DEPOT_INFO => "DEPOT_INFO",
        OP_UNLOCK => "UNLOCK",
        OP_SET_PASSWORD => "SET_PASSWORD",
        OP_DEPOT_CHANNEL => "DEPOT_CHANNEL",
        OP_DEPOT_RESET => "DEPOT_RESET",
        OP_DEPOT_ANNOUNCEMENTS => "DEPOT_ANNOUNCEMENTS",
        OP_DEPOT_SETTINGS => "DEPOT_SETTINGS",
        _ => "UNKNOWN",
    }
}

/// What an exchange asks the host to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Write this frame and wait [`REPLY_TIMEOUT_MS`] for the next one. It may hold a password or
    /// keys: wipe it once written.
    Send(Vec<u8>),
    /// The frame was not for this exchange: keep waiting.
    Wait,
    /// The final reply, whatever its status.
    Done(Response),
    Failed(Failure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No reply to the same frame after [`MAX_SENDS`] sends.
    NoReply,
    /// The last frame of a non-idempotent op got no reply; the radio may
    /// have taken it. Do not resend blindly.
    LostReply,
    /// `BAD_SEQUENCE` after [`MAX_RESTARTS`] fresh starts.
    Sequence,
}

/// One request and its reply, chunked and resent as the protocol needs.
pub struct Exchange {
    op: u8,
    tag: u8,
    f: usize,
    /// Whole data of a chunked op (a password, for one: wiped on drop), or
    /// the body of a single frame.
    data: Vec<u8>,
    chunked: bool,
    /// Whether a lost reply to the last frame may be retried automatically.
    idempotent: bool,
    frames: Vec<Vec<u8>>,
    /// Index of the frame awaiting its reply.
    at: usize,
    sends: u8,
    restarts: u8,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        wipe(&mut self.data);
        for f in &mut self.frames {
            wipe(f);
        }
    }
}

fn wipe(b: &mut [u8]) {
    zeroize::Zeroize::zeroize(b);
}

fn single(op: u8, tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(3 + body.len());
    v.extend_from_slice(&[CMD_MESHKEEP, op, tag]);
    v.extend_from_slice(body);
    v
}

/// The parts of a chunked command: data of at most F - 5 bytes each.
fn parts(op: u8, tag: u8, data: &[u8], f: usize) -> Vec<Vec<u8>> {
    let size = f - 5;
    let n = data.len().div_ceil(size).max(1);
    (0..n)
        .map(|i| {
            let chunk = &data[(i * size).min(data.len())..((i + 1) * size).min(data.len())];
            let mut v = Vec::with_capacity(5 + chunk.len());
            v.extend_from_slice(&[CMD_MESHKEEP, op, tag, i as u8, n as u8]);
            v.extend_from_slice(chunk);
            v
        })
        .collect()
}

impl Exchange {
    fn build(&mut self) {
        for f in &mut self.frames {
            wipe(f);
        }
        self.frames = if self.chunked {
            parts(self.op, self.tag, &self.data, self.f)
        } else {
            alloc::vec![single(self.op, self.tag, &self.data)]
        };
        self.at = 0;
        self.sends = 0;
    }

    pub fn op(&self) -> u8 {
        self.op
    }

    pub fn tag(&self) -> u8 {
        self.tag
    }

    /// The first frame to send.
    pub fn start(&mut self) -> Step {
        self.send()
    }

    fn send(&mut self) -> Step {
        self.sends += 1;
        Step::Send(self.frames[self.at].clone())
    }

    /// A frame read from the radio.
    pub fn on_frame(&mut self, frame: &[u8]) -> Step {
        let Some(r) = Response::parse(frame) else {
            return Step::Wait;
        };
        if r.op != self.op || r.tag != self.tag {
            return Step::Wait;
        }
        match r.status {
            CONTINUE => {
                if self.at + 1 < self.frames.len() && r.body.first() == Some(&(self.at as u8)) {
                    self.at += 1;
                    self.sends = 0;
                    self.send()
                } else {
                    // A repeat of an earlier part's answer.
                    Step::Wait
                }
            }
            super::BAD_SEQUENCE if self.chunked => {
                if self.restarts >= MAX_RESTARTS {
                    return Step::Failed(Failure::Sequence);
                }
                self.restarts += 1;
                self.tag = self.tag.wrapping_add(1);
                self.build();
                self.send()
            }
            _ => Step::Done(r),
        }
    }

    /// [`REPLY_TIMEOUT_MS`] passed with no reply to the last frame sent:
    /// resend it, or surface a lost reply for a non-idempotent last frame.
    pub fn on_timeout(&mut self) -> Step {
        if self.at + 1 == self.frames.len() && !self.idempotent {
            return Step::Failed(Failure::LostReply);
        }
        if self.sends >= MAX_SENDS {
            return Step::Failed(Failure::NoReply);
        }
        self.send()
    }
}

/// `HELLO`'s reply body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloReply {
    pub protocol: u8,
    pub abi_version: u32,
    pub core_version: [u16; 3],
    pub capabilities: u64,
    pub command_version: u8,
    pub event_version: u8,
    pub max_transfer: u16,
    pub roles: u8,
    pub faults: u8,
    pub clock: u8,
    pub journal_id: u32,
    pub first_sequence: u32,
    pub next_sequence: u32,
}

fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl HelloReply {
    pub const LEN: usize = 40;

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < Self::LEN || b[0..2] != *b"MK" {
            return None;
        }
        let mut cap = [0u8; 8];
        cap.copy_from_slice(&b[13..21]);
        Some(Self {
            protocol: b[2],
            abi_version: u32le(&b[3..7]),
            core_version: [u16le(&b[7..9]), u16le(&b[9..11]), u16le(&b[11..13])],
            capabilities: u64::from_le_bytes(cap),
            command_version: b[21],
            event_version: b[22],
            max_transfer: u16le(&b[23..25]),
            roles: b[25],
            faults: b[26],
            clock: b[27],
            journal_id: u32le(&b[28..32]),
            first_sequence: u32le(&b[32..36]),
            next_sequence: u32le(&b[36..40]),
        })
    }

    /// The radio has the depot role.
    pub fn depot(&self) -> bool {
        self.roles & 2 != 0
    }

    /// The radio writes events at a version above what the app reads.
    pub fn needs_app_update(&self, app_event_version: u8) -> bool {
        self.event_version > app_event_version
    }
}

/// `STATUS`'s reply body: the matching `mk_status` fields in wire order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatusReply {
    pub store_state: u8,
    pub store_epoch: u16,
    pub held_packets: u32,
    pub oldest_held_s: u32,
    pub outbox_messages: u32,
    pub rx_taken: u32,
    pub rx_ignored: u32,
    pub heap_budget: u32,
    pub heap_used: u32,
    pub heap_peak: u32,
    pub last_error: i32,
    pub faults: u8,
}

impl StatusReply {
    pub const LEN: usize = 40;

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < Self::LEN {
            return None;
        }
        Some(Self {
            store_state: b[0],
            store_epoch: u16le(&b[1..3]),
            held_packets: u32le(&b[3..7]),
            oldest_held_s: u32le(&b[7..11]),
            outbox_messages: u32le(&b[11..15]),
            rx_taken: u32le(&b[15..19]),
            rx_ignored: u32le(&b[19..23]),
            heap_budget: u32le(&b[23..27]),
            heap_used: u32le(&b[27..31]),
            heap_peak: u32le(&b[31..35]),
            last_error: i32::from_le_bytes([b[35], b[36], b[37], b[38]]),
            faults: b[39],
        })
    }
}

/// `READ_EVENTS`'s reply body: the journal's first and next sequences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadEventsReply {
    pub first_sequence: u32,
    pub next_sequence: u32,
}

impl ReadEventsReply {
    pub const LEN: usize = 8;

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < Self::LEN {
            return None;
        }
        Some(Self {
            first_sequence: u32le(&b[0..4]),
            next_sequence: u32le(&b[4..8]),
        })
    }
}

/// `DEPOT_INFO`'s reply body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepotInfoReply {
    pub password_set: bool,
    pub unlocked: bool,
    /// 0 USB or hardware serial, 1 BLE, 2 web endpoint through the radio's
    /// access point.
    pub transport: u8,
    pub channels: u8,
    pub max_channels: u8,
    pub store_state: u8,
    pub store_bytes: u32,
    pub store_used: u32,
    pub running_s: u32,
    pub faults: u8,
    pub espnow: u8,
    pub espnow_channel: u8,
}

impl DepotInfoReply {
    pub const LEN: usize = 21;

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < Self::LEN {
            return None;
        }
        Some(Self {
            password_set: b[0] != 0,
            unlocked: b[1] != 0,
            transport: b[2],
            channels: b[3],
            max_channels: b[4],
            store_state: b[5],
            store_bytes: u32le(&b[6..10]),
            store_used: u32le(&b[10..14]),
            running_s: u32le(&b[14..18]),
            faults: b[18],
            espnow: b[19],
            espnow_channel: b[20],
        })
    }
}

/// `DEPOT_CHANNEL`'s reply body: the count, and the channel at the index
/// asked for, if there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelReply {
    pub channels: u8,
    pub entry: Option<ChannelRead>,
}

impl ChannelReply {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let (&channels, rest) = b.split_first()?;
        if rest.is_empty() {
            return Some(Self {
                channels,
                entry: None,
            });
        }
        if rest.len() < 20 {
            return None;
        }
        Some(Self {
            channels,
            entry: Some(ChannelRead {
                hash: rest[0],
                depot_id: [rest[1], rest[2], rest[3], rest[4]],
                epoch: u16le(&rest[5..7]),
                held: u32le(&rest[7..11]),
                oldest_s: u32le(&rest[11..15]),
                path_count: rest[15],
                digest: [rest[16], rest[17], rest[18], rest[19]],
            }),
        })
    }
}

/// Builds exchanges. Holds the session's frame budget and the next tag.
pub struct Client {
    f: usize,
    tag: u8,
}

impl Client {
    /// `f` is clamped to 64 to 173.
    pub fn new(f: usize, first_tag: u8) -> Self {
        Self {
            f: f.clamp(F_MIN, F_MAX),
            tag: first_tag,
        }
    }

    pub fn frame_budget(&self) -> usize {
        self.f
    }

    fn next(&mut self, op: u8, chunked: bool, data: &[u8]) -> Exchange {
        self.next_with(op, chunked, data, true)
    }

    fn next_with(&mut self, op: u8, chunked: bool, data: &[u8], idempotent: bool) -> Exchange {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(MAX_RESTARTS + 1);
        let mut e = Exchange {
            op,
            tag,
            f: self.f,
            data: data.to_vec(),
            chunked,
            idempotent,
            frames: Vec::new(),
            at: 0,
            sends: 0,
            restarts: 0,
        };
        e.build();
        e
    }

    /// `HELLO`: starts the session and drops any unlock. `event_version` is
    /// the highest core event encoding this client reads.
    pub fn hello(&mut self, event_version: u8) -> Exchange {
        self.next(
            OP_HELLO,
            false,
            &[b'M', b'K', 1, event_version, self.f as u8],
        )
    }

    pub fn depot_info(&mut self) -> Exchange {
        self.next(OP_DEPOT_INFO, false, &[])
    }

    pub fn unlock(&mut self, password: &[u8]) -> Exchange {
        self.next(OP_UNLOCK, true, password)
    }

    pub fn set_password(&mut self, password: &[u8]) -> Exchange {
        self.next(OP_SET_PASSWORD, true, password)
    }

    pub fn depot_channel(&mut self, index: u8) -> Exchange {
        self.next(OP_DEPOT_CHANNEL, false, &[index])
    }

    pub fn depot_announcements(&mut self, index: u8) -> Exchange {
        self.next(OP_DEPOT_ANNOUNCEMENTS, false, &[index])
    }

    /// Wipes the depot. USB or hardware serial only, no password.
    pub fn depot_reset(&mut self) -> Exchange {
        self.next(OP_DEPOT_RESET, false, WIPE)
    }

    /// `DEPOT_SETTINGS`: ESP-NOW (0 off, 1 on) and, if given, its channel.
    pub fn depot_settings(&mut self, espnow: u8, channel: Option<u8>) -> Exchange {
        let mut body = alloc::vec![espnow];
        body.extend(channel);
        self.next(OP_DEPOT_SETTINGS, false, &body)
    }

    /// `CONFIGURE` kind 1: add or replace a depot channel from its record.
    pub fn configure_depot_channel(&mut self, record: &[u8]) -> Exchange {
        let mut d = Vec::with_capacity(1 + record.len());
        d.push(CFG_DEPOT_CHANNEL);
        d.extend_from_slice(record);
        let e = self.next(OP_CONFIGURE, true, &d);
        wipe(&mut d);
        e
    }

    /// `CONFIGURE` kind 4: remove a depot channel.
    pub fn configure_depot_remove(&mut self, d: DepotId) -> Exchange {
        let mut data = alloc::vec![CFG_DEPOT_REMOVE];
        data.extend_from_slice(&d.0);
        self.next(OP_CONFIGURE, true, &data)
    }

    /// `STATUS`: counters and faults.
    pub fn status(&mut self) -> Exchange {
        self.next(OP_STATUS, false, &[])
    }

    /// `SET_CLOCK`: Unix seconds, non-zero.
    pub fn set_clock(&mut self, unix: u32) -> Exchange {
        self.next(OP_SET_CLOCK, false, &unix.to_le_bytes())
    }

    /// `CONFIGURE` kind 2: join from an invite or apply an invite update.
    /// Not idempotent: the last frame is not resent after a lost reply.
    pub fn configure_invite(&mut self, text: &[u8]) -> Exchange {
        let mut d = Vec::with_capacity(1 + text.len());
        d.push(CFG_INVITE);
        d.extend_from_slice(text);
        let e = self.next_with(OP_CONFIGURE, true, &d, false);
        wipe(&mut d);
        e
    }

    /// `CONFIGURE` kind 3: leave the channel with hash `ch`. Not idempotent:
    /// the last frame is not resent after a lost reply.
    pub fn configure_remove(&mut self, ch: u8) -> Exchange {
        self.next_with(OP_CONFIGURE, true, &[CFG_REMOVE_CHANNEL, ch], false)
    }

    /// `COMMAND`: one core command encoding, chunked. A `Send` with a
    /// non-zero client reference is idempotent (the core deduplicates it) and
    /// its last frame is resent after a lost reply; any other command is not
    /// resent.
    pub fn command(&mut self, bytes: &[u8]) -> Exchange {
        let idempotent = matches!(
            crate::api::Command::decode(bytes),
            Ok(crate::api::Command::Send { reference, .. }) if reference != [0; 12]
        );
        self.next_with(OP_COMMAND, true, bytes, idempotent)
    }

    /// `READ_EVENTS`: the journal ID and cursor the app holds, or 0 and 0 if
    /// it holds none.
    pub fn read_events(&mut self, journal_id: u32, cursor: u32) -> Exchange {
        let mut body = [0u8; 8];
        body[..4].copy_from_slice(&journal_id.to_le_bytes());
        body[4..].copy_from_slice(&cursor.to_le_bytes());
        self.next(OP_READ_EVENTS, false, &body)
    }
}

/// Whether a `Send` that got no `OK` may be resent with the same reference:
/// only to the radio it was first sent to (by public key), once
/// `READ_EVENTS` has caught up to that radio's next sequence and shown no
/// `Queued` event for the reference.
pub fn may_resend(
    sent_to: &[u8; 32],
    connected: &[u8; 32],
    caught_up: bool,
    queued_seen: bool,
) -> bool {
    sent_to == connected && caught_up && !queued_seen
}

/// After `DEPOT_RESET` (wire format section 8): how long a client keeps
/// trying to reach the rebooted depot, and the pause between tries. With
/// the handshake's own resends, the tries add up to about
/// [`RESET_WAIT_MS`].
pub const RESET_WAIT_MS: Millis = 90_000;
pub const RESET_RECONNECT_INTERVAL_MS: Millis = 5_000;
pub const RESET_RECONNECT_TRIES: u8 = 6;

/// What a `DEPOT_RESET` exchange ended in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetOutcome {
    /// `OK`: the depot is erasing and will reboot.
    Wiped,
    /// No reply after the resends, `NO_SESSION` (a resend reached the
    /// rebooted depot) or a dropped link: reconnect and confirm with
    /// [`reset_confirmed`].
    InProgress,
    /// Any other status, such as `NOT_ALLOWED` off USB or a storage error.
    Refused(u8),
}

impl ResetOutcome {
    /// The outcome of the exchange's reply; `None` when there was none (no
    /// reply, or the link dropped).
    pub fn from_reply(r: Option<&Response>) -> Self {
        match r {
            None => ResetOutcome::InProgress,
            Some(r) if r.ok() => ResetOutcome::Wiped,
            Some(r) if r.status == super::NO_SESSION => ResetOutcome::InProgress,
            Some(r) => ResetOutcome::Refused(r.status),
        }
    }
}

/// A reconnected depot's `DEPOT_INFO` shows the reset done: no password and
/// no channels.
pub fn reset_confirmed(info: &DepotInfoReply) -> bool {
    !info.password_set && info.channels == 0
}

/// What `HELLO`'s answer says about the radio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloOutcome {
    /// A Meshkeep radio with the depot role.
    Depot(HelloReply),
    /// A Meshkeep radio without it.
    NoDepotRole,
    /// A repeater build answering `UNKNOWN_OP`: a depot whose store or core
    /// failed to start. It takes only `DEPOT_RESET`, sent without a session.
    StoppedDepot,
    /// Any other answer.
    Refused(u8),
    /// `OK` with a body that does not parse.
    Unreadable,
}

impl HelloOutcome {
    pub fn from_reply(build: Build, r: &Response) -> Self {
        if r.status == super::UNKNOWN_OP && build == Build::Repeater {
            return HelloOutcome::StoppedDepot;
        }
        if !r.ok() {
            return HelloOutcome::Refused(r.status);
        }
        match HelloReply::parse(&r.body) {
            Some(h) if h.depot() => HelloOutcome::Depot(h),
            Some(_) => HelloOutcome::NoDepotRole,
            None => HelloOutcome::Unreadable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn framed(p: &[u8]) -> Vec<u8> {
        let mut v = serial_frame(p);
        v[0] = SERIAL_FROM_RADIO;
        v
    }

    #[test]
    fn companion_mode_takes_every_frame() {
        let mut d = Deframer::new(Mode::Companion);
        let mut bytes = framed(&[0x83]);
        bytes.extend(framed(&[RESP_CODE_MESHKEEP, 1, 2, 0]));
        // Split mid-frame.
        d.push(&bytes[..6]);
        assert_eq!(d.next_frame(), Some(vec![0x83]));
        assert_eq!(d.next_frame(), None);
        d.push(&bytes[6..]);
        assert_eq!(d.next_frame(), Some(vec![RESP_CODE_MESHKEEP, 1, 2, 0]));
        assert_eq!(d.next_frame(), None);
    }

    #[test]
    fn repeater_mode_skips_cli_text_and_foreign_frames() {
        let mut d = Deframer::new(Mode::Repeater);
        d.push(b"get name\r\n  -> > MyRepeater\r\n");
        d.push(&framed(&[0x83, 0, 0])); // not a Meshkeep code
        d.push(b"12:00:01 log line > here\r\n");
        let good = [RESP_CODE_MESHKEEP, 7, 9, 0, 1, 2];
        d.push(&framed(&good));
        d.push(&framed(&[0x50])); // too short
        d.push(&framed(&[RESP_CODE_ERR, 1]));
        assert_eq!(d.next_frame(), Some(good.to_vec()));
        assert_eq!(d.next_frame(), Some(vec![RESP_CODE_ERR, 1]));
        assert_eq!(d.next_frame(), None);
    }

    #[test]
    fn repeater_mode_refuses_a_frame_over_176_bytes() {
        let mut d = Deframer::new(Mode::Repeater);
        let mut p = vec![RESP_CODE_MESHKEEP];
        p.resize(177, 0);
        d.push(&framed(&p));
        assert_eq!(d.next_frame(), None);
        p.truncate(176);
        d.push(&framed(&p));
        assert_eq!(d.next_frame().map(|f| f.len()), Some(176));
    }

    #[test]
    fn probe_mode_takes_only_the_handshake_answers() {
        let mut d = Deframer::new(Mode::Probe);
        d.push(&framed(&[RESP_CODE_MESHKEEP, 1, 0, 0]));
        let mut info = vec![RESP_CODE_DEVICE_INFO];
        info.resize(82, 0);
        d.push(&framed(&info));
        let f = d.next_frame().unwrap();
        assert_eq!(Build::from_handshake(&f), Some(Build::Companion));
        d.push(&framed(&[RESP_CODE_ERR, 1]));
        let f = d.next_frame().unwrap();
        assert_eq!(Build::from_handshake(&f), Some(Build::Repeater));
    }

    fn reply(op: u8, tag: u8, status: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![RESP_CODE_MESHKEEP, op, tag, status];
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn a_chunked_exchange_sends_parts_in_order_and_ignores_strays() {
        let mut c = Client::new(173, 0x10);
        let record = vec![0xAA; 350];
        let mut e = c.configure_depot_channel(&record);
        let Step::Send(p0) = e.start() else { panic!() };
        assert_eq!(&p0[..5], &[CMD_MESHKEEP, OP_CONFIGURE, 0x10, 0, 3]);
        assert_eq!(p0.len(), 173);
        assert_eq!(p0[5], CFG_DEPOT_CHANNEL);
        // Another tag, a stock frame and a stale answer are not for it.
        assert_eq!(
            e.on_frame(&reply(OP_CONFIGURE, 0x99, CONTINUE, &[0])),
            Step::Wait
        );
        assert_eq!(e.on_frame(&[0x83]), Step::Wait);
        assert_eq!(
            e.on_frame(&reply(OP_UNLOCK, 0x10, CONTINUE, &[0])),
            Step::Wait
        );
        let Step::Send(p1) = e.on_frame(&reply(OP_CONFIGURE, 0x10, CONTINUE, &[0])) else {
            panic!()
        };
        assert_eq!(&p1[..5], &[CMD_MESHKEEP, OP_CONFIGURE, 0x10, 1, 3]);
        // A repeat of part 0's answer changes nothing.
        assert_eq!(
            e.on_frame(&reply(OP_CONFIGURE, 0x10, CONTINUE, &[0])),
            Step::Wait
        );
        let Step::Send(p2) = e.on_frame(&reply(OP_CONFIGURE, 0x10, CONTINUE, &[1])) else {
            panic!()
        };
        assert_eq!(&p2[..5], &[CMD_MESHKEEP, OP_CONFIGURE, 0x10, 2, 3]);
        assert_eq!(p0.len() - 5 + p1.len() - 5 + p2.len() - 5, 351);
        let done = e.on_frame(&reply(OP_CONFIGURE, 0x10, 0x85, &[]));
        assert_eq!(
            done,
            Step::Done(Response::parse(&reply(OP_CONFIGURE, 0x10, 0x85, &[])).unwrap())
        );
    }

    #[test]
    fn timeouts_resend_the_same_frame_then_give_up() {
        let mut c = Client::new(173, 0);
        let mut e = c.depot_info();
        let Step::Send(f) = e.start() else { panic!() };
        for _ in 1..MAX_SENDS {
            assert_eq!(e.on_timeout(), Step::Send(f.clone()));
        }
        assert_eq!(e.on_timeout(), Step::Failed(Failure::NoReply));
    }

    #[test]
    fn bad_sequence_starts_again_under_a_new_tag() {
        let mut c = Client::new(64, 5);
        let mut e = c.unlock(&[b'p'; 63]);
        let Step::Send(p0) = e.start() else { panic!() };
        assert_eq!(p0[2], 5);
        let Step::Send(again) = e.on_frame(&reply(OP_UNLOCK, 5, super::super::BAD_SEQUENCE, &[]))
        else {
            panic!()
        };
        assert_eq!(&again[..5], &[CMD_MESHKEEP, OP_UNLOCK, 6, 0, 2]);
        // The old tag's late answer is ignored.
        assert_eq!(e.on_frame(&reply(OP_UNLOCK, 5, CONTINUE, &[0])), Step::Wait);
        // Gives up after MAX_RESTARTS.
        for tag in 6..6 + MAX_RESTARTS - 1 {
            assert!(matches!(
                e.on_frame(&reply(OP_UNLOCK, tag, super::super::BAD_SEQUENCE, &[])),
                Step::Send(_)
            ));
        }
        assert_eq!(
            e.on_frame(&reply(
                OP_UNLOCK,
                5 + MAX_RESTARTS,
                super::super::BAD_SEQUENCE,
                &[]
            )),
            Step::Failed(Failure::Sequence)
        );
    }

    #[test]
    fn password_parts_fit_the_budget() {
        for f in [64usize, 173] {
            let mut c = Client::new(f, 0);
            let mut e = c.set_password(&[b'x'; 63]);
            let mut n = 0;
            let mut s = e.start();
            while let Step::Send(frame) = s {
                assert!(frame.len() <= f);
                n += 1;
                s = e.on_frame(&reply(OP_SET_PASSWORD, 0, CONTINUE, &[(n - 1) as u8]));
            }
            assert_eq!(n, if f == 173 { 1 } else { 2 });
        }
    }

    #[test]
    fn typed_replies_parse() {
        let mut hello = vec![b'M', b'K', 1];
        hello.extend_from_slice(&3u32.to_le_bytes());
        for v in [0u16, 3, 1] {
            hello.extend_from_slice(&v.to_le_bytes());
        }
        hello.extend_from_slice(&4u64.to_le_bytes());
        hello.extend_from_slice(&[0x81, 0x81, 0, 4, 2, 0, 0]);
        hello.extend_from_slice(&0x0403_0201u32.to_le_bytes());
        hello.extend_from_slice(&5u32.to_le_bytes());
        hello.extend_from_slice(&9u32.to_le_bytes());
        assert_eq!(hello.len(), HelloReply::LEN);
        let h = HelloReply::parse(&hello).unwrap();
        assert!(h.depot());
        assert_eq!((h.core_version, h.capabilities), ([0, 3, 1], 4));
        assert_eq!(
            (h.journal_id, h.first_sequence, h.next_sequence),
            (0x0403_0201, 5, 9)
        );
        assert!(HelloReply::parse(&hello[..39]).is_none());

        assert_eq!(
            ChannelReply::parse(&[2]),
            Some(ChannelReply {
                channels: 2,
                entry: None
            })
        );
        assert!(ChannelReply::parse(&[2, 1, 2]).is_none());
        assert_eq!(status_name(0x85), "MK_ERR_INPUT");
        assert_eq!(status_name(8), "DENIED");
    }

    fn resp(op: u8, status: u8, body: &[u8]) -> Response {
        Response {
            op,
            tag: 1,
            status,
            body: body.to_vec(),
        }
    }

    #[test]
    fn reset_outcomes() {
        use super::super::{NO_SESSION, NOT_ALLOWED, OK};
        assert_eq!(ResetOutcome::from_reply(None), ResetOutcome::InProgress);
        assert_eq!(
            ResetOutcome::from_reply(Some(&resp(OP_DEPOT_RESET, OK, &[]))),
            ResetOutcome::Wiped
        );
        assert_eq!(
            ResetOutcome::from_reply(Some(&resp(OP_DEPOT_RESET, NO_SESSION, &[]))),
            ResetOutcome::InProgress
        );
        assert_eq!(
            ResetOutcome::from_reply(Some(&resp(OP_DEPOT_RESET, NOT_ALLOWED, &[]))),
            ResetOutcome::Refused(NOT_ALLOWED)
        );
        // Neither the mark nor the erase worked: MK_ERR_STORAGE.
        assert_eq!(
            ResetOutcome::from_reply(Some(&resp(OP_DEPOT_RESET, 0x87, &[]))),
            ResetOutcome::Refused(0x87)
        );
    }

    #[test]
    fn reset_is_confirmed_by_a_blank_depot() {
        let mut b = [0u8; DepotInfoReply::LEN];
        b[4] = 9;
        assert!(reset_confirmed(&DepotInfoReply::parse(&b).unwrap()));
        b[0] = 1;
        assert!(!reset_confirmed(&DepotInfoReply::parse(&b).unwrap()));
        b[0] = 0;
        b[3] = 1;
        assert!(!reset_confirmed(&DepotInfoReply::parse(&b).unwrap()));
    }

    #[test]
    fn hello_outcomes() {
        use super::super::{OK, UNKNOWN_OP};
        let unknown = resp(OP_HELLO, UNKNOWN_OP, &[]);
        assert_eq!(
            HelloOutcome::from_reply(Build::Repeater, &unknown),
            HelloOutcome::StoppedDepot
        );
        // Only a repeater build can be a stopped depot.
        assert_eq!(
            HelloOutcome::from_reply(Build::Companion, &unknown),
            HelloOutcome::Refused(UNKNOWN_OP)
        );
        let mut body = vec![0u8; HelloReply::LEN];
        body[0..2].copy_from_slice(b"MK");
        assert_eq!(
            HelloOutcome::from_reply(Build::Repeater, &resp(OP_HELLO, OK, &body)),
            HelloOutcome::NoDepotRole
        );
        body[25] = 2;
        assert!(matches!(
            HelloOutcome::from_reply(Build::Repeater, &resp(OP_HELLO, OK, &body)),
            HelloOutcome::Depot(_)
        ));
        assert_eq!(
            HelloOutcome::from_reply(Build::Repeater, &resp(OP_HELLO, OK, &[1])),
            HelloOutcome::Unreadable
        );
        assert!(u64::from(RESET_RECONNECT_TRIES) * RESET_RECONNECT_INTERVAL_MS <= RESET_WAIT_MS);
    }
}

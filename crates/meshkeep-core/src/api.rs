//! Commands and events across the companion ABI.
//!
//! Hand-written byte encodings, format 1 (`0x81`) and format 2 (`0x82`).
//! Integers are little-endian. A message identity (`id`) is 18 bytes: sender
//! prefix (4), sender epoch (2), sequence (4), digest (8). A client
//! reference (`ref`) is 12 bytes, zeros when there is none.
//!
//! Format 1 commands and events have no channel and no client reference.
//! Format 2 adds a channel hash to every member command and event and a
//! client reference to `Send`, `Queued` and `Refused`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::depot::DepotState;
use crate::error::Error;
use crate::member::{MemberEvent, ReceiveSource, RxMeta};
use crate::message::MessageId;
use crate::outbox::{OutboxState, Refusal};
use crate::types::DepotId;

/// First format byte of the format 1 encoding.
pub const FORMAT_1: u8 = 0x81;
/// First format byte of the format 2 encoding.
pub const FORMAT_2: u8 = 0x82;

/// A 12-byte client reference: install ID (8) and counter (4).
pub type ClientRef = [u8; 12];

/// Longest text a command or event carries; the rest is cut at a character
/// boundary.
pub const MAX_TEXT: usize = 600;

/// Channel byte written for a format 2 event whose `channel` is `None`.
/// Callers should supply a channel; this value is documented so it is never
/// an accident.
pub const NO_CHANNEL: u8 = 0x00;

/// Most entries a `References` event carries.
const MAX_REFERENCES: usize = 32;

/// A command from the user interface.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Command<'a> {
    /// Queue a text for sending.
    Send {
        channel: Option<u8>,
        reference: ClientRef,
        text: &'a str,
    },
    /// Discard a message that is not stored.
    Discard { channel: Option<u8>, id: MessageId },
    /// Try a held message again.
    TryAgain { channel: Option<u8>, id: MessageId },
    /// Ask a depot (or every pinned depot when the ID is zeros) for older
    /// history.
    FetchHistory { channel: Option<u8>, depot: DepotId },
    /// Host only: an outbox packet went on air.
    Transmitted { handle: u32 },
    /// Re-emit current state: one channel, or every channel when `all` is
    /// true (which ignores `channel`).
    ReportState { all: bool, channel: Option<u8> },
}

/// An event for the user interface.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    Queued {
        channel: Option<u8>,
        id: MessageId,
        reference: ClientRef,
        sender_ts: u32,
        text: String,
    },
    State {
        channel: Option<u8>,
        id: MessageId,
        state: OutboxState,
    },
    Refused {
        channel: Option<u8>,
        reference: ClientRef,
        reason: Refusal,
    },
    DepotNotStoring {
        channel: Option<u8>,
        depot: DepotId,
    },
    DepotStoring {
        channel: Option<u8>,
        depot: DepotId,
    },
    Heard {
        channel: Option<u8>,
        received: u32,
        payload: Vec<u8>,
    },
    Message {
        channel: Option<u8>,
        id: MessageId,
        sender_ts: u32,
        source: ReceiveSource,
        rx: Option<RxMeta>,
        text: String,
    },
    Gap {
        channel: Option<u8>,
        sender_prefix: [u8; 4],
        epoch: u16,
        sequence: u32,
    },
    InviteUpdate {
        channel: Option<u8>,
        version: u16,
        valid_until: u32,
        depots: Vec<DepotId>,
    },
    CheckedAt {
        channel: Option<u8>,
        depot: DepotId,
        /// Unix seconds; `None` when the wall clock was unknown and the
        /// encoded value is 0.
        unix: Option<u32>,
    },
    StorageFault,
    StorageRecovered,
    DepotState {
        channel: Option<u8>,
        state: DepotState,
    },
    EarlierOnDepot {
        channel: Option<u8>,
        depot: DepotId,
        earlier: bool,
    },
    Channel {
        channel: Option<u8>,
        invite_version: u16,
        valid_from: u32,
        valid_until: u32,
        depots: Vec<DepotId>,
        name: String,
    },
    ChannelRemoved {
        channel: Option<u8>,
    },
    References {
        channel: Option<u8>,
        references: Vec<(ClientRef, MessageId)>,
    },
    ReportDone {
        all: bool,
        channel: Option<u8>,
    },
}

impl From<&MemberEvent> for Event {
    fn from(e: &MemberEvent) -> Self {
        match e {
            MemberEvent::Queued {
                message,
                sender_ts,
                text,
            } => Event::Queued {
                channel: None,
                id: *message,
                reference: [0; 12],
                sender_ts: *sender_ts,
                text: text.clone(),
            },
            MemberEvent::State { message, state } => Event::State {
                channel: None,
                id: *message,
                state: *state,
            },
            MemberEvent::Refused { reason } => Event::Refused {
                channel: None,
                reference: [0; 12],
                reason: *reason,
            },
            MemberEvent::DepotNotStoring { depot } => Event::DepotNotStoring {
                channel: None,
                depot: *depot,
            },
            MemberEvent::DepotStoring { depot } => Event::DepotStoring {
                channel: None,
                depot: *depot,
            },
            MemberEvent::Heard { payload, received } => Event::Heard {
                channel: None,
                received: *received,
                payload: payload.to_vec(),
            },
            MemberEvent::Message {
                id,
                sender_ts,
                text,
                source,
                rx,
            } => Event::Message {
                channel: None,
                id: *id,
                sender_ts: *sender_ts,
                source: *source,
                rx: *rx,
                text: text.clone(),
            },
            MemberEvent::Gap { stream, sequence } => Event::Gap {
                channel: None,
                sender_prefix: stream.0,
                epoch: stream.1,
                sequence: *sequence,
            },
            MemberEvent::InviteUpdate(u) => Event::InviteUpdate {
                channel: None,
                version: u.invite_version,
                valid_until: u.valid_until,
                depots: u.depots.to_vec(),
            },
            MemberEvent::CheckedAt { depot, unix } => Event::CheckedAt {
                channel: None,
                depot: *depot,
                unix: *unix,
            },
            MemberEvent::StorageFault => Event::StorageFault,
            MemberEvent::StorageRecovered => Event::StorageRecovered,
            MemberEvent::EarlierOnDepot { depot, earlier } => Event::EarlierOnDepot {
                channel: None,
                depot: *depot,
                earlier: *earlier,
            },
        }
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_id(out: &mut Vec<u8>, id: &MessageId) {
    out.extend_from_slice(&id.sender_prefix);
    put_u16(out, id.sender_epoch);
    put_u32(out, id.sequence);
    out.extend_from_slice(&id.digest);
}

fn put_text(out: &mut Vec<u8>, s: &str) {
    let mut n = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    out.extend_from_slice(&s.as_bytes()[..n]);
}

fn put_depots(out: &mut Vec<u8>, depots: &[DepotId]) {
    let n = depots.len().min(255);
    out.push(n as u8);
    for d in &depots[..n] {
        out.extend_from_slice(&d.0);
    }
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.arr()?))
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.b[self.pos..];
        self.pos = self.b.len();
        s
    }

    fn end(&self) -> Result<(), Error> {
        if self.pos == self.b.len() {
            Ok(())
        } else {
            Err(Error::BadLength)
        }
    }
}

fn read_id(r: &mut Reader<'_>) -> Result<MessageId, Error> {
    Ok(MessageId {
        sender_prefix: r.arr()?,
        sender_epoch: r.u16()?,
        sequence: r.u32()?,
        digest: r.arr()?,
    })
}

fn read_str(b: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(b).map_err(|_| Error::Invalid("text is not UTF-8"))
}

fn read_text(b: &[u8]) -> Result<String, Error> {
    read_str(b).map(String::from)
}

fn read_depots(r: &mut Reader<'_>, n: usize) -> Result<Vec<DepotId>, Error> {
    let mut depots = Vec::with_capacity(n);
    for _ in 0..n {
        depots.push(DepotId(r.arr()?));
    }
    Ok(depots)
}

fn state_code(s: OutboxState) -> (u8, u8) {
    match s {
        OutboxState::Queued => (0, 0),
        OutboxState::Sent => (1, 0),
        OutboxState::Waiting => (2, 0),
        OutboxState::Checking => (3, 0),
        OutboxState::Held => (4, 0),
        OutboxState::Stored(n) => (5, n),
        OutboxState::Retired { expired } => (6, u8::from(expired)),
        OutboxState::Discarded => (7, 0),
    }
}

fn decode_state(code: u8, arg: u8) -> Result<OutboxState, Error> {
    Ok(match code {
        0 => OutboxState::Queued,
        1 => OutboxState::Sent,
        2 => OutboxState::Waiting,
        3 => OutboxState::Checking,
        4 => OutboxState::Held,
        5 => OutboxState::Stored(arg),
        6 => OutboxState::Retired { expired: arg != 0 },
        7 => OutboxState::Discarded,
        _ => return Err(Error::Invalid("state")),
    })
}

fn refusal_code(r: Refusal) -> u8 {
    match r {
        Refusal::TooLong => 0,
        Refusal::Full => 1,
        Refusal::StreamSpent => 2,
    }
}

fn decode_refusal(b: u8) -> Result<Refusal, Error> {
    match b {
        0 => Ok(Refusal::TooLong),
        1 => Ok(Refusal::Full),
        2 => Ok(Refusal::StreamSpent),
        _ => Err(Error::Invalid("reason")),
    }
}

fn source_code(s: ReceiveSource) -> u8 {
    match s {
        ReceiveSource::Live => 0,
        ReceiveSource::Depot => 1,
        ReceiveSource::CompanionQueue => 2,
    }
}

fn decode_source(b: u8) -> Result<ReceiveSource, Error> {
    match b {
        0 => Ok(ReceiveSource::Live),
        1 => Ok(ReceiveSource::Depot),
        2 => Ok(ReceiveSource::CompanionQueue),
        _ => Err(Error::Invalid("source")),
    }
}

fn depot_state_code(s: DepotState) -> u8 {
    match s {
        DepotState::Running => 0,
        DepotState::Full => 1,
        DepotState::Stuck => 2,
    }
}

fn decode_depot_state(b: u8) -> Result<DepotState, Error> {
    match b {
        0 => Ok(DepotState::Running),
        1 => Ok(DepotState::Full),
        2 => Ok(DepotState::Stuck),
        _ => Err(Error::Invalid("depot state")),
    }
}

fn read_rx(r: &mut Reader<'_>) -> Result<Option<RxMeta>, Error> {
    let has_rx = r.u8()?;
    let snr_x4 = r.u8()? as i8;
    let rssi = r.u8()? as i8;
    Ok(if has_rx != 0 {
        Some(RxMeta { snr_x4, rssi })
    } else {
        None
    })
}

fn decode_unix(v: u32) -> Option<u32> {
    (v != 0).then_some(v)
}

impl Command<'_> {
    /// Parses a command in format 1 or format 2.
    pub fn decode(b: &[u8]) -> Result<Command<'_>, Error> {
        let (&version, rest) = b.split_first().ok_or(Error::Truncated)?;
        if version != FORMAT_1 && version != FORMAT_2 {
            return Err(Error::UnknownVersion);
        }
        let (&kind, body) = rest.split_first().ok_or(Error::Truncated)?;
        if version == FORMAT_1 {
            decode_command_v1(kind, body)
        } else {
            decode_command_v2(kind, body)
        }
    }

    /// Encodes the command for a peer that reads commands at
    /// `peer_version`. Formats lower than `peer_version` are used when
    /// needed: a format 1 peer cannot receive `ReportState`.
    pub fn encode(&self, peer_version: u8) -> Result<Vec<u8>, Error> {
        if peer_version >= FORMAT_2 {
            Ok(self.encode_v2())
        } else if peer_version == FORMAT_1 {
            self.encode_v1()
        } else {
            Err(Error::UnknownVersion)
        }
    }

    fn encode_v1(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(32);
        out.push(FORMAT_1);
        match self {
            Command::Send { text, .. } => {
                out.push(1);
                put_text(&mut out, text);
            }
            Command::Discard { id, .. } => {
                out.push(2);
                put_id(&mut out, id);
            }
            Command::TryAgain { id, .. } => {
                out.push(3);
                put_id(&mut out, id);
            }
            Command::FetchHistory { depot, .. } => {
                out.push(4);
                out.extend_from_slice(&depot.0);
            }
            Command::Transmitted { handle } => {
                out.push(5);
                put_u32(&mut out, *handle);
            }
            Command::ReportState { .. } => return Err(Error::UnknownVersion),
        }
        Ok(out)
    }

    fn encode_v2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.push(FORMAT_2);
        match self {
            Command::Send {
                channel,
                reference,
                text,
            } => {
                out.push(1);
                out.push(channel.unwrap_or(0));
                out.extend_from_slice(reference);
                put_text(&mut out, text);
            }
            Command::Discard { channel, id } => {
                out.push(2);
                out.push(channel.unwrap_or(0));
                put_id(&mut out, id);
            }
            Command::TryAgain { channel, id } => {
                out.push(3);
                out.push(channel.unwrap_or(0));
                put_id(&mut out, id);
            }
            Command::FetchHistory { channel, depot } => {
                out.push(4);
                out.push(channel.unwrap_or(0));
                out.extend_from_slice(&depot.0);
            }
            Command::Transmitted { handle } => {
                out.push(5);
                put_u32(&mut out, *handle);
            }
            Command::ReportState { all, channel } => {
                out.push(6);
                out.push(u8::from(*all));
                out.push(channel.unwrap_or(0));
            }
        }
        out
    }
}

fn decode_command_v1(kind: u8, body: &[u8]) -> Result<Command<'_>, Error> {
    let mut r = Reader::new(body);
    let cmd = match kind {
        1 => Command::Send {
            channel: None,
            reference: [0; 12],
            text: read_str(body)?,
        },
        2 => {
            let id = read_id(&mut r)?;
            r.end()?;
            Command::Discard { channel: None, id }
        }
        3 => {
            let id = read_id(&mut r)?;
            r.end()?;
            Command::TryAgain { channel: None, id }
        }
        4 => {
            let depot = DepotId(r.arr()?);
            r.end()?;
            Command::FetchHistory {
                channel: None,
                depot,
            }
        }
        5 => {
            let handle = r.u32()?;
            r.end()?;
            Command::Transmitted { handle }
        }
        _ => return Err(Error::UnknownKind),
    };
    Ok(cmd)
}

fn decode_command_v2(kind: u8, body: &[u8]) -> Result<Command<'_>, Error> {
    let mut r = Reader::new(body);
    let cmd = match kind {
        1 => {
            let channel = r.u8()?;
            let reference = r.arr()?;
            Command::Send {
                channel: Some(channel),
                reference,
                text: read_str(r.rest())?,
            }
        }
        2 => {
            let channel = r.u8()?;
            let id = read_id(&mut r)?;
            r.end()?;
            Command::Discard {
                channel: Some(channel),
                id,
            }
        }
        3 => {
            let channel = r.u8()?;
            let id = read_id(&mut r)?;
            r.end()?;
            Command::TryAgain {
                channel: Some(channel),
                id,
            }
        }
        4 => {
            let channel = r.u8()?;
            let depot = DepotId(r.arr()?);
            r.end()?;
            Command::FetchHistory {
                channel: Some(channel),
                depot,
            }
        }
        5 => {
            let handle = r.u32()?;
            r.end()?;
            Command::Transmitted { handle }
        }
        6 => {
            let all = r.u8()? != 0;
            let channel = r.u8()?;
            r.end()?;
            Command::ReportState {
                all,
                channel: Some(channel),
            }
        }
        _ => return Err(Error::UnknownKind),
    };
    Ok(cmd)
}

fn channel_byte(channel: Option<u8>) -> u8 {
    match channel {
        Some(c) => c,
        None => {
            debug_assert!(false, "event has no channel");
            NO_CHANNEL
        }
    }
}

impl Event {
    /// Encodes the event in format 2.
    ///
    /// A format 2 event with `channel: None` writes [`NO_CHANNEL`] (0x00),
    /// which is the channel hash 0. Debug builds assert that a channel was
    /// supplied.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_v2()
    }

    /// Encodes the event at `format`: `FORMAT_1` or `FORMAT_2`.
    /// `UnknownVersion` for any other format, and for the format 2-only kinds
    /// (`Channel`, `ChannelRemoved`, `References` and `ReportDone`) at
    /// `FORMAT_1`. A `channel: None` at `FORMAT_2` writes [`NO_CHANNEL`];
    /// debug builds assert that a channel was supplied.
    pub fn encode_at(&self, format: u8) -> Result<Vec<u8>, Error> {
        match format {
            FORMAT_1 => self.encode_v1(),
            FORMAT_2 => Ok(self.encode_v2()),
            _ => Err(Error::UnknownVersion),
        }
    }

    fn encode_v1(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(32);
        out.push(FORMAT_1);
        match self {
            Event::Queued {
                id,
                sender_ts,
                text,
                ..
            } => {
                out.push(1);
                put_id(&mut out, id);
                put_u32(&mut out, *sender_ts);
                put_text(&mut out, text);
            }
            Event::State { id, state, .. } => {
                out.push(2);
                put_id(&mut out, id);
                let (code, arg) = state_code(*state);
                out.push(code);
                out.push(arg);
            }
            Event::Refused { reason, .. } => {
                out.push(3);
                out.push(refusal_code(*reason));
            }
            Event::DepotNotStoring { depot, .. } => {
                out.push(4);
                out.extend_from_slice(&depot.0);
            }
            Event::Heard {
                received, payload, ..
            } => {
                out.push(5);
                put_u32(&mut out, *received);
                out.extend_from_slice(payload);
            }
            Event::Message {
                id,
                sender_ts,
                source,
                rx,
                text,
                ..
            } => {
                out.push(6);
                put_id(&mut out, id);
                put_u32(&mut out, *sender_ts);
                out.push(source_code(*source));
                match rx {
                    Some(m) => {
                        out.push(1);
                        out.push(m.snr_x4 as u8);
                        out.push(m.rssi as u8);
                    }
                    None => out.extend_from_slice(&[0, 0, 0]),
                }
                put_text(&mut out, text);
            }
            Event::Gap {
                sender_prefix,
                epoch,
                sequence,
                ..
            } => {
                out.push(7);
                out.extend_from_slice(sender_prefix);
                put_u16(&mut out, *epoch);
                put_u32(&mut out, *sequence);
            }
            Event::InviteUpdate {
                version,
                valid_until,
                depots,
                ..
            } => {
                out.push(8);
                put_u16(&mut out, *version);
                put_u32(&mut out, *valid_until);
                put_depots(&mut out, depots);
            }
            Event::CheckedAt { depot, unix, .. } => {
                out.push(9);
                out.extend_from_slice(&depot.0);
                put_u32(&mut out, unix.unwrap_or(0));
            }
            Event::StorageFault => out.push(10),
            Event::StorageRecovered => out.push(11),
            Event::DepotState { channel, state } => {
                out.push(12);
                out.push(channel_byte(*channel));
                out.push(depot_state_code(*state));
            }
            Event::DepotStoring { depot, .. } => {
                out.push(13);
                out.extend_from_slice(&depot.0);
            }
            Event::EarlierOnDepot { depot, earlier, .. } => {
                out.push(14);
                out.extend_from_slice(&depot.0);
                out.push(u8::from(*earlier));
            }
            Event::Channel { .. }
            | Event::ChannelRemoved { .. }
            | Event::References { .. }
            | Event::ReportDone { .. } => return Err(Error::UnknownVersion),
        }
        Ok(out)
    }

    fn encode_v2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.push(FORMAT_2);
        match self {
            Event::Queued {
                channel,
                id,
                reference,
                sender_ts,
                text,
            } => {
                out.push(1);
                out.push(channel_byte(*channel));
                put_id(&mut out, id);
                out.extend_from_slice(reference);
                put_u32(&mut out, *sender_ts);
                put_text(&mut out, text);
            }
            Event::State { channel, id, state } => {
                out.push(2);
                out.push(channel_byte(*channel));
                put_id(&mut out, id);
                let (code, arg) = state_code(*state);
                out.push(code);
                out.push(arg);
            }
            Event::Refused {
                channel,
                reference,
                reason,
            } => {
                out.push(3);
                out.push(channel_byte(*channel));
                out.extend_from_slice(reference);
                out.push(refusal_code(*reason));
            }
            Event::DepotNotStoring { channel, depot } => {
                out.push(4);
                out.push(channel_byte(*channel));
                out.extend_from_slice(&depot.0);
            }
            Event::Heard {
                channel,
                received,
                payload,
            } => {
                out.push(5);
                out.push(channel_byte(*channel));
                put_u32(&mut out, *received);
                out.extend_from_slice(payload);
            }
            Event::Message {
                channel,
                id,
                sender_ts,
                source,
                rx,
                text,
            } => {
                out.push(6);
                out.push(channel_byte(*channel));
                put_id(&mut out, id);
                put_u32(&mut out, *sender_ts);
                out.push(source_code(*source));
                match rx {
                    Some(m) => {
                        out.push(1);
                        out.push(m.snr_x4 as u8);
                        out.push(m.rssi as u8);
                    }
                    None => out.extend_from_slice(&[0, 0, 0]),
                }
                put_text(&mut out, text);
            }
            Event::Gap {
                channel,
                sender_prefix,
                epoch,
                sequence,
            } => {
                out.push(7);
                out.push(channel_byte(*channel));
                out.extend_from_slice(sender_prefix);
                put_u16(&mut out, *epoch);
                put_u32(&mut out, *sequence);
            }
            Event::InviteUpdate {
                channel,
                version,
                valid_until,
                depots,
            } => {
                out.push(8);
                out.push(channel_byte(*channel));
                put_u16(&mut out, *version);
                put_u32(&mut out, *valid_until);
                put_depots(&mut out, depots);
            }
            Event::CheckedAt {
                channel,
                depot,
                unix,
            } => {
                out.push(9);
                out.push(channel_byte(*channel));
                out.extend_from_slice(&depot.0);
                put_u32(&mut out, unix.unwrap_or(0));
            }
            Event::StorageFault => out.push(10),
            Event::StorageRecovered => out.push(11),
            Event::DepotState { channel, state } => {
                out.push(12);
                out.push(channel_byte(*channel));
                out.push(depot_state_code(*state));
            }
            Event::DepotStoring { channel, depot } => {
                out.push(13);
                out.push(channel_byte(*channel));
                out.extend_from_slice(&depot.0);
            }
            Event::EarlierOnDepot {
                channel,
                depot,
                earlier,
            } => {
                out.push(14);
                out.push(channel_byte(*channel));
                out.extend_from_slice(&depot.0);
                out.push(u8::from(*earlier));
            }
            Event::Channel {
                channel,
                invite_version,
                valid_from,
                valid_until,
                depots,
                name,
            } => {
                out.push(15);
                out.push(channel_byte(*channel));
                put_u16(&mut out, *invite_version);
                put_u32(&mut out, *valid_from);
                put_u32(&mut out, *valid_until);
                put_depots(&mut out, depots);
                put_text(&mut out, name);
            }
            Event::ChannelRemoved { channel } => {
                out.push(16);
                out.push(channel_byte(*channel));
            }
            Event::References {
                channel,
                references,
            } => {
                out.push(17);
                out.push(channel_byte(*channel));
                let n = references.len().min(MAX_REFERENCES);
                out.push(n as u8);
                for (reference, id) in &references[..n] {
                    out.extend_from_slice(reference);
                    put_id(&mut out, id);
                }
            }
            Event::ReportDone { all, channel } => {
                out.push(18);
                out.push(u8::from(*all));
                out.push(channel_byte(*channel));
            }
        }
        out
    }

    /// Parses an event in format 1 or format 2. `Ok(None)` means a kind this
    /// version does not know, which readers skip.
    pub fn decode(b: &[u8]) -> Result<Option<Event>, Error> {
        let (&version, rest) = b.split_first().ok_or(Error::Truncated)?;
        if version != FORMAT_1 && version != FORMAT_2 {
            return Err(Error::UnknownVersion);
        }
        let (&kind, body) = rest.split_first().ok_or(Error::Truncated)?;
        if version == FORMAT_1 {
            decode_event_v1(kind, body)
        } else {
            decode_event_v2(kind, body)
        }
    }
}

fn decode_event_v1(kind: u8, body: &[u8]) -> Result<Option<Event>, Error> {
    let mut r = Reader::new(body);
    let event = match kind {
        1 => {
            let id = read_id(&mut r)?;
            let sender_ts = r.u32()?;
            let text = read_text(r.rest())?;
            Event::Queued {
                channel: None,
                id,
                reference: [0; 12],
                sender_ts,
                text,
            }
        }
        2 => {
            let id = read_id(&mut r)?;
            let state = decode_state(r.u8()?, r.u8()?)?;
            r.end()?;
            Event::State {
                channel: None,
                id,
                state,
            }
        }
        3 => {
            let reason = decode_refusal(r.u8()?)?;
            r.end()?;
            Event::Refused {
                channel: None,
                reference: [0; 12],
                reason,
            }
        }
        4 => {
            let depot = DepotId(r.arr()?);
            r.end()?;
            Event::DepotNotStoring {
                channel: None,
                depot,
            }
        }
        5 => {
            let received = r.u32()?;
            let payload = r.rest().to_vec();
            Event::Heard {
                channel: None,
                received,
                payload,
            }
        }
        6 => {
            let id = read_id(&mut r)?;
            let sender_ts = r.u32()?;
            let source = decode_source(r.u8()?)?;
            let rx = read_rx(&mut r)?;
            let text = read_text(r.rest())?;
            Event::Message {
                channel: None,
                id,
                sender_ts,
                source,
                rx,
                text,
            }
        }
        7 => {
            let sender_prefix = r.arr()?;
            let epoch = r.u16()?;
            let sequence = r.u32()?;
            r.end()?;
            Event::Gap {
                channel: None,
                sender_prefix,
                epoch,
                sequence,
            }
        }
        8 => {
            let version = r.u16()?;
            let valid_until = r.u32()?;
            let n = usize::from(r.u8()?);
            let depots = read_depots(&mut r, n)?;
            r.end()?;
            Event::InviteUpdate {
                channel: None,
                version,
                valid_until,
                depots,
            }
        }
        9 => {
            let depot = DepotId(r.arr()?);
            let unix = decode_unix(r.u32()?);
            r.end()?;
            Event::CheckedAt {
                channel: None,
                depot,
                unix,
            }
        }
        10 => {
            r.end()?;
            Event::StorageFault
        }
        11 => {
            r.end()?;
            Event::StorageRecovered
        }
        12 => {
            let channel = r.u8()?;
            let state = decode_depot_state(r.u8()?)?;
            r.end()?;
            Event::DepotState {
                channel: Some(channel),
                state,
            }
        }
        13 => {
            let depot = DepotId(r.arr()?);
            r.end()?;
            Event::DepotStoring {
                channel: None,
                depot,
            }
        }
        14 => {
            let depot = DepotId(r.arr()?);
            let earlier = r.u8()? != 0;
            r.end()?;
            Event::EarlierOnDepot {
                channel: None,
                depot,
                earlier,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(event))
}

fn decode_event_v2(kind: u8, body: &[u8]) -> Result<Option<Event>, Error> {
    let mut r = Reader::new(body);
    let event = match kind {
        1 => {
            let channel = r.u8()?;
            let id = read_id(&mut r)?;
            let reference = r.arr()?;
            let sender_ts = r.u32()?;
            let text = read_text(r.rest())?;
            Event::Queued {
                channel: Some(channel),
                id,
                reference,
                sender_ts,
                text,
            }
        }
        2 => {
            let channel = r.u8()?;
            let id = read_id(&mut r)?;
            let state = decode_state(r.u8()?, r.u8()?)?;
            r.end()?;
            Event::State {
                channel: Some(channel),
                id,
                state,
            }
        }
        3 => {
            let channel = r.u8()?;
            let reference = r.arr()?;
            let reason = decode_refusal(r.u8()?)?;
            r.end()?;
            Event::Refused {
                channel: Some(channel),
                reference,
                reason,
            }
        }
        4 => {
            let channel = r.u8()?;
            let depot = DepotId(r.arr()?);
            r.end()?;
            Event::DepotNotStoring {
                channel: Some(channel),
                depot,
            }
        }
        5 => {
            let channel = r.u8()?;
            let received = r.u32()?;
            let payload = r.rest().to_vec();
            Event::Heard {
                channel: Some(channel),
                received,
                payload,
            }
        }
        6 => {
            let channel = r.u8()?;
            let id = read_id(&mut r)?;
            let sender_ts = r.u32()?;
            let source = decode_source(r.u8()?)?;
            let rx = read_rx(&mut r)?;
            let text = read_text(r.rest())?;
            Event::Message {
                channel: Some(channel),
                id,
                sender_ts,
                source,
                rx,
                text,
            }
        }
        7 => {
            let channel = r.u8()?;
            let sender_prefix = r.arr()?;
            let epoch = r.u16()?;
            let sequence = r.u32()?;
            r.end()?;
            Event::Gap {
                channel: Some(channel),
                sender_prefix,
                epoch,
                sequence,
            }
        }
        8 => {
            let channel = r.u8()?;
            let version = r.u16()?;
            let valid_until = r.u32()?;
            let n = usize::from(r.u8()?);
            let depots = read_depots(&mut r, n)?;
            r.end()?;
            Event::InviteUpdate {
                channel: Some(channel),
                version,
                valid_until,
                depots,
            }
        }
        9 => {
            let channel = r.u8()?;
            let depot = DepotId(r.arr()?);
            let unix = decode_unix(r.u32()?);
            r.end()?;
            Event::CheckedAt {
                channel: Some(channel),
                depot,
                unix,
            }
        }
        10 => {
            r.end()?;
            Event::StorageFault
        }
        11 => {
            r.end()?;
            Event::StorageRecovered
        }
        12 => {
            let channel = r.u8()?;
            let state = decode_depot_state(r.u8()?)?;
            r.end()?;
            Event::DepotState {
                channel: Some(channel),
                state,
            }
        }
        13 => {
            let channel = r.u8()?;
            let depot = DepotId(r.arr()?);
            r.end()?;
            Event::DepotStoring {
                channel: Some(channel),
                depot,
            }
        }
        14 => {
            let channel = r.u8()?;
            let depot = DepotId(r.arr()?);
            let earlier = r.u8()? != 0;
            r.end()?;
            Event::EarlierOnDepot {
                channel: Some(channel),
                depot,
                earlier,
            }
        }
        15 => {
            let channel = r.u8()?;
            let invite_version = r.u16()?;
            let valid_from = r.u32()?;
            let valid_until = r.u32()?;
            let n = usize::from(r.u8()?);
            let depots = read_depots(&mut r, n)?;
            let name = read_text(r.rest())?;
            Event::Channel {
                channel: Some(channel),
                invite_version,
                valid_from,
                valid_until,
                depots,
                name,
            }
        }
        16 => {
            let channel = r.u8()?;
            r.end()?;
            Event::ChannelRemoved {
                channel: Some(channel),
            }
        }
        17 => {
            let channel = r.u8()?;
            let n = usize::from(r.u8()?);
            if n > MAX_REFERENCES {
                return Err(Error::Invalid("references"));
            }
            let mut references = Vec::with_capacity(n);
            for _ in 0..n {
                let reference = r.arr()?;
                let id = read_id(&mut r)?;
                references.push((reference, id));
            }
            r.end()?;
            Event::References {
                channel: Some(channel),
                references,
            }
        }
        18 => {
            let all = r.u8()? != 0;
            let channel = r.u8()?;
            r.end()?;
            Event::ReportDone {
                all,
                channel: Some(channel),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(event))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seq: u32) -> MessageId {
        MessageId {
            sender_prefix: [0xa1, 0xa2, 0xa3, 0xa4],
            sender_epoch: 0x1234,
            sequence: seq,
            digest: [1, 2, 3, 4, 5, 6, 7, 8],
        }
    }

    fn depots() -> Vec<DepotId> {
        alloc::vec![DepotId([1, 2, 3, 4]), DepotId([5, 6, 7, 8])]
    }

    fn commands() -> Vec<Command<'static>> {
        alloc::vec![
            Command::Send {
                channel: Some(0xab),
                reference: [9; 12],
                text: "hello",
            },
            Command::Discard {
                channel: Some(0xab),
                id: id(1),
            },
            Command::TryAgain {
                channel: Some(0xab),
                id: id(2),
            },
            Command::FetchHistory {
                channel: Some(0xab),
                depot: DepotId([1, 2, 3, 4]),
            },
            Command::Transmitted {
                handle: 0x0102_0304
            },
            Command::ReportState {
                all: false,
                channel: Some(0xab),
            },
            Command::ReportState {
                all: true,
                channel: Some(0xab),
            },
        ]
    }

    fn events() -> Vec<Event> {
        alloc::vec![
            Event::Queued {
                channel: Some(0xab),
                id: id(1),
                reference: [9; 12],
                sender_ts: 1_800_000_000,
                text: "hello".into(),
            },
            Event::State {
                channel: Some(0xab),
                id: id(1),
                state: OutboxState::Stored(2),
            },
            Event::Refused {
                channel: Some(0xab),
                reference: [9; 12],
                reason: Refusal::Full,
            },
            Event::DepotNotStoring {
                channel: Some(0xab),
                depot: DepotId([1, 2, 3, 4]),
            },
            Event::DepotStoring {
                channel: Some(0xab),
                depot: DepotId([1, 2, 3, 4]),
            },
            Event::Heard {
                channel: Some(0xab),
                received: 1_800_000_000,
                payload: alloc::vec![1, 2, 3, 4, 5],
            },
            Event::Message {
                channel: Some(0xab),
                id: id(1),
                sender_ts: 1_800_000_000,
                source: ReceiveSource::Depot,
                rx: Some(RxMeta {
                    snr_x4: -12,
                    rssi: -80,
                }),
                text: "hello".into(),
            },
            Event::Gap {
                channel: Some(0xab),
                sender_prefix: [0xa1, 0xa2, 0xa3, 0xa4],
                epoch: 0x1234,
                sequence: 7,
            },
            Event::InviteUpdate {
                channel: Some(0xab),
                version: 4,
                valid_until: 1_800_172_800,
                depots: depots(),
            },
            Event::CheckedAt {
                channel: Some(0xab),
                depot: DepotId([1, 2, 3, 4]),
                unix: Some(1_800_000_000),
            },
            Event::StorageFault,
            Event::StorageRecovered,
            Event::DepotState {
                channel: Some(0xab),
                state: DepotState::Full,
            },
            Event::EarlierOnDepot {
                channel: Some(0xab),
                depot: DepotId([1, 2, 3, 4]),
                earlier: true,
            },
            Event::Channel {
                channel: Some(0xab),
                invite_version: 4,
                valid_from: 1_800_000_000,
                valid_until: 1_800_172_800,
                depots: depots(),
                name: "Reading Half".into(),
            },
            Event::ChannelRemoved {
                channel: Some(0xab),
            },
            Event::References {
                channel: Some(0xab),
                references: alloc::vec![([9; 12], id(1)), ([8; 12], id(2))],
            },
            Event::ReportDone {
                all: true,
                channel: Some(0xab),
            },
        ]
    }

    #[test]
    fn format_2_commands_round_trip() {
        for c in commands() {
            let bytes = c.encode(FORMAT_2).unwrap();
            assert_eq!(bytes[0], FORMAT_2);
            assert_eq!(Command::decode(&bytes).unwrap(), c);
        }
    }

    #[test]
    fn transmitted_round_trips_in_both_formats() {
        let c = Command::Transmitted {
            handle: 0xdead_beef,
        };
        for version in [FORMAT_1, FORMAT_2] {
            let bytes = c.encode(version).unwrap();
            assert_eq!(bytes, alloc::vec![version, 5, 0xef, 0xbe, 0xad, 0xde]);
            assert_eq!(Command::decode(&bytes).unwrap(), c);
        }
    }

    #[test]
    fn format_1_commands_decode() {
        let mut send = alloc::vec![FORMAT_1, 1];
        send.extend_from_slice(b"hello");
        assert_eq!(
            Command::decode(&send).unwrap(),
            Command::Send {
                channel: None,
                reference: [0; 12],
                text: "hello",
            }
        );
        for (kind, c) in [
            (
                2,
                Command::Discard {
                    channel: None,
                    id: id(1),
                },
            ),
            (
                3,
                Command::TryAgain {
                    channel: None,
                    id: id(1),
                },
            ),
            (
                4,
                Command::FetchHistory {
                    channel: None,
                    depot: DepotId([1, 2, 3, 4]),
                },
            ),
            (
                5,
                Command::Transmitted {
                    handle: 0x0102_0304,
                },
            ),
        ] {
            let bytes = c.encode(FORMAT_1).unwrap();
            assert_eq!(bytes[0], FORMAT_1);
            assert_eq!(bytes[1], kind);
            assert_eq!(Command::decode(&bytes).unwrap(), c);
        }
        // Exact format 1 bytes the FFI has always used.
        let raw = [
            FORMAT_1, 2, 0xa1, 0xa2, 0xa3, 0xa4, 0x34, 0x12, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        assert_eq!(
            Command::decode(&raw).unwrap(),
            Command::Discard {
                channel: None,
                id: id(1),
            }
        );
    }

    #[test]
    fn command_encode_respects_peer_version() {
        let c = Command::Send {
            channel: Some(1),
            reference: [9; 12],
            text: "x",
        };
        assert_eq!(c.encode(FORMAT_1).unwrap(), alloc::vec![FORMAT_1, 1, b'x']);
        assert_eq!(c.encode(FORMAT_2).unwrap()[0], FORMAT_2);
        assert_eq!(c.encode(0x83).unwrap()[0], FORMAT_2);
        assert_eq!(c.encode(0x80).unwrap_err(), Error::UnknownVersion);
        let r = Command::ReportState {
            all: true,
            channel: None,
        };
        assert_eq!(r.encode(FORMAT_1).unwrap_err(), Error::UnknownVersion);
    }

    #[test]
    fn format_2_events_round_trip() {
        for e in events() {
            let bytes = e.encode();
            assert_eq!(bytes[0], FORMAT_2);
            assert_eq!(Event::decode(&bytes).unwrap(), Some(e));
        }
    }

    fn format_1_events() -> Vec<Event> {
        alloc::vec![
            Event::Queued {
                channel: None,
                id: id(1),
                reference: [0; 12],
                sender_ts: 1_800_000_000,
                text: "hello".into(),
            },
            Event::State {
                channel: None,
                id: id(1),
                state: OutboxState::Stored(2),
            },
            Event::Refused {
                channel: None,
                reference: [0; 12],
                reason: Refusal::TooLong,
            },
            Event::DepotNotStoring {
                channel: None,
                depot: DepotId([1, 2, 3, 4]),
            },
            Event::Heard {
                channel: None,
                received: 1_800_000_000,
                payload: alloc::vec![1, 2, 3],
            },
            Event::Message {
                channel: None,
                id: id(1),
                sender_ts: 1_800_000_000,
                source: ReceiveSource::CompanionQueue,
                rx: None,
                text: "hello".into(),
            },
            Event::Gap {
                channel: None,
                sender_prefix: [0xa1, 0xa2, 0xa3, 0xa4],
                epoch: 0x1234,
                sequence: 7,
            },
            Event::InviteUpdate {
                channel: None,
                version: 4,
                valid_until: 1_800_172_800,
                depots: depots(),
            },
            Event::CheckedAt {
                channel: None,
                depot: DepotId([1, 2, 3, 4]),
                unix: Some(1_800_000_000),
            },
            Event::StorageFault,
            Event::StorageRecovered,
            Event::DepotState {
                channel: Some(0x44),
                state: DepotState::Stuck,
            },
            Event::DepotStoring {
                channel: None,
                depot: DepotId([1, 2, 3, 4]),
            },
            Event::EarlierOnDepot {
                channel: None,
                depot: DepotId([1, 2, 3, 4]),
                earlier: true,
            },
        ]
    }

    #[test]
    fn format_1_events_decode() {
        for e in format_1_events() {
            let bytes = e.encode_at(FORMAT_1).unwrap();
            assert_eq!(bytes[0], FORMAT_1);
            assert_eq!(Event::decode(&bytes).unwrap(), Some(e));
        }
    }

    #[test]
    fn format_1_events_exact_bytes() {
        let expected: Vec<Vec<u8>> = alloc::vec![
            alloc::vec![
                0x81, 0x01, 0xa1, 0xa2, 0xa3, 0xa4, 0x34, 0x12, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02,
                0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0xd2, 0x49, 0x6b, 0x68, 0x65, 0x6c, 0x6c,
                0x6f
            ],
            alloc::vec![
                0x81, 0x02, 0xa1, 0xa2, 0xa3, 0xa4, 0x34, 0x12, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02,
                0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x05, 0x02
            ],
            alloc::vec![0x81, 0x03, 0x00],
            alloc::vec![0x81, 0x04, 0x01, 0x02, 0x03, 0x04],
            alloc::vec![0x81, 0x05, 0x00, 0xd2, 0x49, 0x6b, 0x01, 0x02, 0x03],
            alloc::vec![
                0x81, 0x06, 0xa1, 0xa2, 0xa3, 0xa4, 0x34, 0x12, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02,
                0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0xd2, 0x49, 0x6b, 0x02, 0x00, 0x00, 0x00,
                0x68, 0x65, 0x6c, 0x6c, 0x6f
            ],
            alloc::vec![
                0x81, 0x07, 0xa1, 0xa2, 0xa3, 0xa4, 0x34, 0x12, 0x07, 0x00, 0x00, 0x00
            ],
            alloc::vec![
                0x81, 0x08, 0x04, 0x00, 0x00, 0x75, 0x4c, 0x6b, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05,
                0x06, 0x07, 0x08
            ],
            alloc::vec![0x81, 0x09, 0x01, 0x02, 0x03, 0x04, 0x00, 0xd2, 0x49, 0x6b],
            alloc::vec![0x81, 0x0a],
            alloc::vec![0x81, 0x0b],
            alloc::vec![0x81, 0x0c, 0x44, 0x02],
            alloc::vec![0x81, 0x0d, 0x01, 0x02, 0x03, 0x04],
            alloc::vec![0x81, 0x0e, 0x01, 0x02, 0x03, 0x04, 0x01],
        ];
        for (e, want) in format_1_events().into_iter().zip(expected) {
            assert_eq!(e.encode_at(FORMAT_1).unwrap(), want, "{e:?}");
            assert_eq!(Event::decode(&want).unwrap(), Some(e));
        }
        // The format 2-only kinds have no format 1 layout.
        for e in [
            Event::Channel {
                channel: Some(1),
                invite_version: 1,
                valid_from: 0,
                valid_until: 0,
                depots: Vec::new(),
                name: String::new(),
            },
            Event::ChannelRemoved { channel: Some(1) },
            Event::References {
                channel: Some(1),
                references: Vec::new(),
            },
            Event::ReportDone {
                all: false,
                channel: Some(1),
            },
        ] {
            assert_eq!(e.encode_at(FORMAT_1).unwrap_err(), Error::UnknownVersion);
        }
        assert_eq!(
            Event::StorageFault.encode_at(FORMAT_2).unwrap(),
            [0x82, 0x0a]
        );
    }

    #[test]
    fn unknown_versions_kinds_and_truncation() {
        for first in [0u8, 1, 2, 0x7f, 0x80, 0x83, 0xff] {
            assert_eq!(Command::decode(&[first]).err(), Some(Error::UnknownVersion));
            assert_eq!(
                Command::decode(&[first, 1]).err(),
                Some(Error::UnknownVersion)
            );
            assert_eq!(Event::decode(&[first]).err(), Some(Error::UnknownVersion));
            assert_eq!(
                Event::decode(&[first, 1]).err(),
                Some(Error::UnknownVersion)
            );
        }
        assert_eq!(Command::decode(&[]).err(), Some(Error::Truncated));
        assert_eq!(Event::decode(&[]).err(), Some(Error::Truncated));
        assert_eq!(Command::decode(&[FORMAT_1]).err(), Some(Error::Truncated));
        assert_eq!(Command::decode(&[FORMAT_2]).err(), Some(Error::Truncated));
        assert_eq!(Event::decode(&[FORMAT_1]).err(), Some(Error::Truncated));
        assert_eq!(Event::decode(&[FORMAT_2]).err(), Some(Error::Truncated));
        for version in [FORMAT_1, FORMAT_2] {
            assert_eq!(Event::decode(&[version, 99]).unwrap(), None);
            assert_eq!(
                Command::decode(&[version, 99]).err(),
                Some(Error::UnknownKind)
            );
        }
        // Format 1 messages cannot carry the format 2 event kinds.
        assert_eq!(Event::decode(&[FORMAT_1, 15, 0]).unwrap(), None);
        assert_eq!(
            Command::decode(&[FORMAT_1, 6, 0, 0]).err(),
            Some(Error::UnknownKind)
        );
    }

    #[test]
    fn truncation_is_reported() {
        // Fixed commands.
        for c in [
            Command::Discard {
                channel: Some(1),
                id: id(1),
            },
            Command::TryAgain {
                channel: Some(1),
                id: id(1),
            },
            Command::FetchHistory {
                channel: Some(1),
                depot: DepotId([1, 2, 3, 4]),
            },
            Command::Transmitted { handle: 9 },
            Command::ReportState {
                all: false,
                channel: Some(1),
            },
        ] {
            let bytes = c.encode(FORMAT_2).unwrap();
            for n in 0..bytes.len() {
                assert_eq!(
                    Command::decode(&bytes[..n]).err(),
                    Some(Error::Truncated),
                    "command {c:?} cut to {n}"
                );
            }
        }
        let send = Command::Send {
            channel: Some(1),
            reference: [1; 12],
            text: "hi",
        }
        .encode(FORMAT_2)
        .unwrap();
        for n in 0..15 {
            assert_eq!(Command::decode(&send[..n]).err(), Some(Error::Truncated));
        }
        // Fixed events.
        for e in events() {
            let bytes = e.encode();
            let fixed = match &e {
                Event::Queued { .. }
                | Event::Heard { .. }
                | Event::Message { .. }
                | Event::Channel { .. } => continue,
                _ => bytes.len(),
            };
            for n in 0..fixed {
                let got = Event::decode(&bytes[..n]);
                assert_eq!(got.err(), Some(Error::Truncated), "event {e:?} cut to {n}");
            }
        }
    }

    #[test]
    fn long_text_is_cut_on_a_character() {
        let s: String = core::iter::repeat_n('\u{e9}', 400).collect();
        let e = Event::Queued {
            channel: Some(1),
            id: id(1),
            reference: [0; 12],
            sender_ts: 0,
            text: s,
        };
        let bytes = e.encode();
        let Some(Event::Queued { text, .. }) = Event::decode(&bytes).unwrap() else {
            panic!("not queued");
        };
        assert!(text.len() <= MAX_TEXT);
        assert_eq!(text.len(), MAX_TEXT);
        let c = Command::Send {
            channel: Some(1),
            reference: [0; 12],
            text: "\u{e9}",
        };
        assert_eq!(c.encode(FORMAT_2).unwrap().len(), 2 + 1 + 12 + 2);
    }

    #[test]
    fn references_are_capped_at_32() {
        let references: Vec<(ClientRef, MessageId)> =
            (0..33).map(|i| ([i as u8; 12], id(i as u32))).collect();
        let e = Event::References {
            channel: Some(1),
            references: references.clone(),
        };
        let bytes = e.encode();
        assert_eq!(bytes[3], 32);
        match Event::decode(&bytes).unwrap() {
            Some(Event::References {
                references: got, ..
            }) => {
                assert_eq!(got.len(), 32);
                assert_eq!(got[..], references[..32]);
            }
            _ => panic!("not references"),
        }
        // A count above 32 is refused.
        let mut bad = bytes.clone();
        bad[3] = 33;
        assert_eq!(
            Event::decode(&bad).err(),
            Some(Error::Invalid("references"))
        );
    }

    #[test]
    fn bad_enum_values_are_refused() {
        let mut state = Event::State {
            channel: Some(1),
            id: id(1),
            state: OutboxState::Sent,
        }
        .encode();
        state[21] = 99;
        assert_eq!(Event::decode(&state).err(), Some(Error::Invalid("state")));
        let mut reason = Event::Refused {
            channel: Some(1),
            reference: [0; 12],
            reason: Refusal::Full,
        }
        .encode();
        *reason.last_mut().unwrap() = 9;
        assert_eq!(Event::decode(&reason).err(), Some(Error::Invalid("reason")));
    }
}

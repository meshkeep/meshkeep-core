//! The client side of the companion protocol for the page's WebSocket: each
//! message is one bare frame, so there is no serial framing here. Sans-IO
//! and clockless: the page sends each `send` step's frame, feeds every
//! frame it reads to `onFrame`, and calls `onTimeout` after
//! `replyTimeoutMs()` without the answer.

use meshkeep_core::proto::client as core;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::invite::depot_id;
use crate::js_error;

/// How long to wait for a reply before `onTimeout`, in milliseconds.
#[wasm_bindgen(js_name = replyTimeoutMs)]
pub fn reply_timeout_ms() -> u32 {
    core::REPLY_TIMEOUT_MS as u32
}

/// A status as the spec names it, such as `OK` or `LOCKED`.
#[wasm_bindgen(js_name = statusName)]
pub fn status_name(status: u8) -> String {
    core::status_name(status).into()
}

/// An op as the spec names it, such as `UNLOCK`.
#[wasm_bindgen(js_name = opName)]
pub fn op_name(op: u8) -> String {
    core::op_name(op).into()
}

/// Builds exchanges, holding the frame budget and the next tag. Over the
/// WebSocket the budget is 173.
#[wasm_bindgen]
pub struct Client(core::Client);

#[wasm_bindgen]
impl Client {
    /// `frameBudget` is clamped to 64 to 173.
    #[wasm_bindgen(constructor)]
    pub fn new(frame_budget: usize, first_tag: u8) -> Client {
        Client(core::Client::new(frame_budget, first_tag))
    }

    #[wasm_bindgen(getter, js_name = frameBudget)]
    pub fn frame_budget(&self) -> usize {
        self.0.frame_budget()
    }

    /// `HELLO`; `eventVersion` is the highest event encoding the page reads.
    pub fn hello(&mut self, event_version: u8) -> Exchange {
        Exchange(self.0.hello(event_version))
    }

    #[wasm_bindgen(js_name = depotInfo)]
    pub fn depot_info(&mut self) -> Exchange {
        Exchange(self.0.depot_info())
    }

    /// `UNLOCK`, chunked. The copy of the password here is wiped.
    pub fn unlock(&mut self, mut password: Vec<u8>) -> Exchange {
        let e = Exchange(self.0.unlock(&password));
        password.zeroize();
        e
    }

    /// `SET_PASSWORD`, chunked. The copy of the password here is wiped.
    #[wasm_bindgen(js_name = setPassword)]
    pub fn set_password(&mut self, mut password: Vec<u8>) -> Exchange {
        let e = Exchange(self.0.set_password(&password));
        password.zeroize();
        e
    }

    #[wasm_bindgen(js_name = depotChannel)]
    pub fn depot_channel(&mut self, index: u8) -> Exchange {
        Exchange(self.0.depot_channel(index))
    }

    #[wasm_bindgen(js_name = depotAnnouncements)]
    pub fn depot_announcements(&mut self, index: u8) -> Exchange {
        Exchange(self.0.depot_announcements(index))
    }

    /// `DEPOT_SETTINGS`: ESP-NOW 0 off or 1 on, and its channel if given.
    #[wasm_bindgen(js_name = depotSettings)]
    pub fn depot_settings(&mut self, espnow: u8, channel: Option<u8>) -> Exchange {
        Exchange(self.0.depot_settings(espnow, channel))
    }

    /// `CONFIGURE` kind 1 with a record from `Invite.depotRecord`. The copy
    /// of the record here is wiped.
    #[wasm_bindgen(js_name = configureDepotChannel)]
    pub fn configure_depot_channel(&mut self, mut record: Vec<u8>) -> Exchange {
        let e = Exchange(self.0.configure_depot_channel(&record));
        record.zeroize();
        e
    }

    /// `CONFIGURE` kind 4: remove depot channel `depotId` (4 bytes).
    #[wasm_bindgen(js_name = configureDepotRemove)]
    pub fn configure_depot_remove(&mut self, depot: &[u8]) -> Result<Exchange, JsError> {
        let d = depot_id(depot).map_err(js_error)?;
        Ok(Exchange(self.0.configure_depot_remove(d)))
    }
}

/// One request and its reply, chunked and resent as the protocol needs.
#[wasm_bindgen]
pub struct Exchange(core::Exchange);

#[wasm_bindgen]
impl Exchange {
    #[wasm_bindgen(getter)]
    pub fn op(&self) -> u8 {
        self.0.op()
    }

    /// The tag; it changes when a chunked exchange starts again.
    #[wasm_bindgen(getter)]
    pub fn tag(&self) -> u8 {
        self.0.tag()
    }

    /// The first frame to send.
    pub fn start(&mut self) -> Step {
        Step::from(self.0.start())
    }

    /// A frame read from the radio.
    #[wasm_bindgen(js_name = onFrame)]
    pub fn on_frame(&mut self, frame: &[u8]) -> Step {
        Step::from(self.0.on_frame(frame))
    }

    /// `replyTimeoutMs()` passed with no reply: resend, or give up.
    #[wasm_bindgen(js_name = onTimeout)]
    pub fn on_timeout(&mut self) -> Step {
        Step::from(self.0.on_timeout())
    }
}

/// What to do next. `kind` is `send` (write `frame`), `wait` (the frame
/// read was not for this exchange), `done` (`response` is the final reply,
/// whatever its status) or `failed` (`failure` is `no-reply` or
/// `sequence`).
#[wasm_bindgen]
pub struct Step(core::Step);

impl From<core::Step> for Step {
    fn from(s: core::Step) -> Self {
        Step(s)
    }
}

impl Drop for Step {
    fn drop(&mut self) {
        // A sent frame may hold a password or keys.
        if let core::Step::Send(f) = &mut self.0 {
            f.zeroize();
        }
    }
}

#[wasm_bindgen]
impl Step {
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        match self.0 {
            core::Step::Send(_) => "send",
            core::Step::Wait => "wait",
            core::Step::Done(_) => "done",
            core::Step::Failed(_) => "failed",
        }
        .into()
    }

    #[wasm_bindgen(getter)]
    pub fn frame(&self) -> Option<js_sys::Uint8Array> {
        // Copied straight into JS memory: no Rust copy is left unwiped.
        match &self.0 {
            core::Step::Send(f) => Some(js_sys::Uint8Array::from(&f[..])),
            _ => None,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn response(&self) -> Option<Response> {
        match &self.0 {
            core::Step::Done(r) => Some(Response(r.clone())),
            _ => None,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn failure(&self) -> Option<String> {
        match self.0 {
            core::Step::Failed(core::Failure::NoReply) => Some("no-reply".into()),
            core::Step::Failed(core::Failure::Sequence) => Some("sequence".into()),
            _ => None,
        }
    }
}

/// A Meshkeep reply: op, tag, status and body. Exported as `ProvResponse`:
/// a JS class named `Response` would shadow the global one inside the glue,
/// whose loader tests `instanceof Response`.
#[wasm_bindgen(js_name = ProvResponse)]
pub struct Response(core::Response);

/// The frame as a Meshkeep reply, or `undefined` if it is not one, such as
/// a push or a stock frame.
#[wasm_bindgen(js_name = parseResponse)]
pub fn parse_response(frame: &[u8]) -> Option<Response> {
    core::Response::parse(frame).map(Response)
}

#[wasm_bindgen(js_class = ProvResponse)]
impl Response {
    #[wasm_bindgen(getter)]
    pub fn op(&self) -> u8 {
        self.0.op
    }

    #[wasm_bindgen(getter)]
    pub fn tag(&self) -> u8 {
        self.0.tag
    }

    #[wasm_bindgen(getter)]
    pub fn status(&self) -> u8 {
        self.0.status
    }

    #[wasm_bindgen(getter, js_name = statusName)]
    pub fn status_name(&self) -> String {
        core::status_name(self.0.status).into()
    }

    #[wasm_bindgen(getter)]
    pub fn ok(&self) -> bool {
        self.0.ok()
    }

    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.0.body.clone()
    }
}

/// `HELLO`'s reply body.
#[wasm_bindgen]
pub struct HelloReply(core::HelloReply);

/// `HELLO`'s reply body, or `undefined` if it is too short.
#[wasm_bindgen(js_name = parseHello)]
pub fn parse_hello(body: &[u8]) -> Option<HelloReply> {
    core::HelloReply::parse(body).map(HelloReply)
}

#[wasm_bindgen]
impl HelloReply {
    #[wasm_bindgen(getter)]
    pub fn protocol(&self) -> u8 {
        self.0.protocol
    }
    #[wasm_bindgen(getter, js_name = abiVersion)]
    pub fn abi_version(&self) -> u32 {
        self.0.abi_version
    }
    /// Major, minor, patch.
    #[wasm_bindgen(getter, js_name = coreVersion)]
    pub fn core_version(&self) -> Vec<u16> {
        self.0.core_version.to_vec()
    }
    /// A `BigInt`: the field is 64 bits.
    #[wasm_bindgen(getter)]
    pub fn capabilities(&self) -> u64 {
        self.0.capabilities
    }
    #[wasm_bindgen(getter, js_name = commandVersion)]
    pub fn command_version(&self) -> u8 {
        self.0.command_version
    }
    #[wasm_bindgen(getter, js_name = eventVersion)]
    pub fn event_version(&self) -> u8 {
        self.0.event_version
    }
    #[wasm_bindgen(getter, js_name = maxTransfer)]
    pub fn max_transfer(&self) -> u16 {
        self.0.max_transfer
    }
    #[wasm_bindgen(getter)]
    pub fn roles(&self) -> u8 {
        self.0.roles
    }
    /// The radio has the depot role.
    #[wasm_bindgen(getter)]
    pub fn depot(&self) -> bool {
        self.0.depot()
    }
    #[wasm_bindgen(getter)]
    pub fn faults(&self) -> u8 {
        self.0.faults
    }
    #[wasm_bindgen(getter)]
    pub fn clock(&self) -> u8 {
        self.0.clock
    }
    #[wasm_bindgen(getter, js_name = journalId)]
    pub fn journal_id(&self) -> u32 {
        self.0.journal_id
    }
    #[wasm_bindgen(getter, js_name = firstSequence)]
    pub fn first_sequence(&self) -> u32 {
        self.0.first_sequence
    }
    #[wasm_bindgen(getter, js_name = nextSequence)]
    pub fn next_sequence(&self) -> u32 {
        self.0.next_sequence
    }
}

/// `DEPOT_INFO`'s reply body.
#[wasm_bindgen]
pub struct DepotInfoReply(core::DepotInfoReply);

/// `DEPOT_INFO`'s reply body, or `undefined` if it is too short.
#[wasm_bindgen(js_name = parseDepotInfo)]
pub fn parse_depot_info(body: &[u8]) -> Option<DepotInfoReply> {
    core::DepotInfoReply::parse(body).map(DepotInfoReply)
}

#[wasm_bindgen]
impl DepotInfoReply {
    #[wasm_bindgen(getter, js_name = passwordSet)]
    pub fn password_set(&self) -> bool {
        self.0.password_set
    }
    #[wasm_bindgen(getter)]
    pub fn unlocked(&self) -> bool {
        self.0.unlocked
    }
    /// 0 USB or hardware serial, 1 BLE, 2 web endpoint.
    #[wasm_bindgen(getter)]
    pub fn transport(&self) -> u8 {
        self.0.transport
    }
    #[wasm_bindgen(getter)]
    pub fn channels(&self) -> u8 {
        self.0.channels
    }
    #[wasm_bindgen(getter, js_name = maxChannels)]
    pub fn max_channels(&self) -> u8 {
        self.0.max_channels
    }
    #[wasm_bindgen(getter, js_name = storeState)]
    pub fn store_state(&self) -> u8 {
        self.0.store_state
    }
    #[wasm_bindgen(getter, js_name = storeBytes)]
    pub fn store_bytes(&self) -> u32 {
        self.0.store_bytes
    }
    #[wasm_bindgen(getter, js_name = storeUsed)]
    pub fn store_used(&self) -> u32 {
        self.0.store_used
    }
    #[wasm_bindgen(getter, js_name = runningS)]
    pub fn running_s(&self) -> u32 {
        self.0.running_s
    }
    #[wasm_bindgen(getter)]
    pub fn faults(&self) -> u8 {
        self.0.faults
    }
    #[wasm_bindgen(getter)]
    pub fn espnow(&self) -> u8 {
        self.0.espnow
    }
    #[wasm_bindgen(getter, js_name = espnowChannel)]
    pub fn espnow_channel(&self) -> u8 {
        self.0.espnow_channel
    }
}

/// `DEPOT_CHANNEL`'s reply body: the channel count, and the entry at the
/// index asked for if there is one.
#[wasm_bindgen]
pub struct ChannelReply(core::ChannelReply);

/// `DEPOT_CHANNEL`'s reply body, or `undefined` if it does not parse.
#[wasm_bindgen(js_name = parseDepotChannel)]
pub fn parse_depot_channel(body: &[u8]) -> Option<ChannelReply> {
    core::ChannelReply::parse(body).map(ChannelReply)
}

#[wasm_bindgen]
impl ChannelReply {
    #[wasm_bindgen(getter)]
    pub fn channels(&self) -> u8 {
        self.0.channels
    }
    #[wasm_bindgen(getter)]
    pub fn entry(&self) -> Option<ChannelEntry> {
        self.0.entry.map(ChannelEntry)
    }
}

/// One depot channel as `DEPOT_CHANNEL` reports it.
#[wasm_bindgen]
pub struct ChannelEntry(meshkeep_core::proto::ChannelRead);

#[wasm_bindgen]
impl ChannelEntry {
    /// The channel hash; compare with `Invite.channelHash`.
    #[wasm_bindgen(getter)]
    pub fn hash(&self) -> u8 {
        self.0.hash
    }
    #[wasm_bindgen(getter, js_name = depotId)]
    pub fn depot_id(&self) -> Vec<u8> {
        self.0.depot_id.to_vec()
    }
    #[wasm_bindgen(getter)]
    pub fn epoch(&self) -> u16 {
        self.0.epoch
    }
    /// Packets held.
    #[wasm_bindgen(getter)]
    pub fn held(&self) -> u32 {
        self.0.held
    }
    /// Age of the oldest held packet, seconds.
    #[wasm_bindgen(getter, js_name = oldestS)]
    pub fn oldest_s(&self) -> u32 {
        self.0.oldest_s
    }
    #[wasm_bindgen(getter, js_name = pathCount)]
    pub fn path_count(&self) -> u8 {
        self.0.path_count
    }
    /// The area paths digest, 4 bytes.
    #[wasm_bindgen(getter)]
    pub fn digest(&self) -> Vec<u8> {
        self.0.digest.to_vec()
    }
}

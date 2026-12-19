//! Meshkeep core for the radio's web page, as an ES module (meshkeep-spec
//! `docs/core-interface.md`, app and browser; `docs/web-interface.md`).
//!
//! Built for `wasm32-unknown-unknown` with `wasm-bindgen --target web`; see
//! `build.sh`. The page needs the invite, the depot ID draw, the depot record
//! and the client side of the companion protocol over a WebSocket, whose
//! messages are bare frames with no serial marker or length.
//!
//! The spec puts this crate on `meshkeep-api`, which does not exist yet: it
//! wraps `meshkeep-core` directly and keeps the JS API it will keep then.
//!
//! The raw channel secret never leaves the module: an [`Invite`] holds it,
//! no call returns it on its own (`toText` gives the invite text, which the
//! page already had), and it is wiped when the invite is freed. Copies of
//! secrets, passwords and records made here are wiped before they are freed. Randomness
//! comes from `crypto.getRandomValues` through `getrandom`; nothing uses
//! `crypto.subtle`, which the page's insecure context withholds.

mod client;
mod invite;
#[cfg(test)]
mod tests;

use meshkeep_core::error::Error;
use wasm_bindgen::prelude::JsError;

pub use client::{
    ChannelEntry, ChannelReply, Client, DepotInfoReply, EventReader, Exchange, HelloReply,
    JournalEvent, ReadEventsReply, Response, StatusReply, Step, may_resend, op_name,
    parse_depot_channel, parse_depot_info, parse_hello, parse_read_events, parse_response,
    parse_status, reply_timeout_ms, status_name,
};
pub use invite::Invite;

/// A core error as one line of text.
pub(crate) fn message(e: &Error) -> String {
    match e {
        Error::Truncated => "truncated".into(),
        Error::BadLength => "wrong length".into(),
        Error::TooLong => "too long".into(),
        Error::UnknownVersion => "unknown version".into(),
        Error::Invalid(what) => (*what).into(),
        other => format!("{other:?}"),
    }
}

pub(crate) fn js_error(e: Error) -> JsError {
    JsError::new(&message(&e))
}

use std::fmt;
use std::io;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    /// A received frame exceeded `MAX_FRAME_SIZE`.
    FrameTooLong(usize),
    /// A frame to send exceeded `MAX_FRAME_SIZE`, or a raw packet exceeded `MAX_RAW_PACKET`.
    TooLong,
    /// The frame was too short or otherwise malformed for its code.
    Malformed(&'static str),
    /// The radio answered with a code the command does not expect.
    Unexpected(u8),
    /// `RESP_CODE_ERR` with the firmware error code.
    Radio(u8),
    /// A command argument is outside what the firmware accepts.
    BadArg(&'static str),
    /// The transport reached end of stream.
    Closed,
    /// A command was cancelled or failed mid-exchange; reconnect.
    Poisoned,
    /// A command missed its deadline; the connection is now poisoned.
    TimedOut,
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::FrameTooLong(n) => write!(f, "frame of {n} bytes exceeds 176"),
            Error::TooLong => write!(f, "too long"),
            Error::Malformed(w) => write!(f, "malformed frame: {w}"),
            Error::Unexpected(c) => write!(f, "unexpected response code {c}"),
            Error::Radio(c) => write!(f, "radio error code {c}"),
            Error::BadArg(w) => write!(f, "bad argument: {w}"),
            Error::Closed => write!(f, "transport closed"),
            Error::Poisoned => write!(f, "connection poisoned by a cancelled command; reconnect"),
            Error::TimedOut => write!(f, "command timed out"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

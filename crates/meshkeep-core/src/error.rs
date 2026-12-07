//! Crate error type.

#[non_exhaustive]
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    BadLength,
    BadMac,
    BadTag,
    BadTrailer,
    WrongChannel,
    UnknownVersion,
    UnknownKind,
    TooLong,
    Invalid(&'static str),
}

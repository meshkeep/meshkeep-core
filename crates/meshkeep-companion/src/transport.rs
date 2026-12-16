use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::frame::{FRAME_FROM_RADIO, FRAME_TO_RADIO, encode_frame};

/// A frame pipe to a radio. `send` takes a bare payload; `recv` returns one bare payload.
///
/// `recv` must be cancel-safe: dropping the future (a timeout, a `select!`) must not lose
/// bytes of a partly received frame. `send` is not: cancelling it mid-write can leave a
/// partial frame on the wire; `Companion` poisons the connection when that happens.
pub trait Transport: Send {
    fn send(&mut self, frame: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    fn recv(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
    /// Bring a fresh connection to a known framing state. The default does nothing.
    fn resync(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        async { Ok(()) }
    }
    /// Whether `resync` can recover a poisoned connection. When false (TCP) the only
    /// recovery is a fresh connection.
    fn resync_recovers_poison(&self) -> bool {
        true
    }
}

/// Bytes `resync` writes on serial, from any firmware parser state (ArduinoSerialInterface.cpp:44-70).
/// Two zeros: a header cut after `<` reads as a zero length frame and is dropped; a cut after the
/// low length byte completes the header and the zeros become command code 0, which the firmware
/// refuses (MyMesh.cpp:2051). Then 176 bytes of 0xFF, the largest frame: they finish any partial
/// frame, are ignored when the parser is idle (not `<`), and fill the arguments of a command cut
/// mid-payload with values the firmware's range checks refuse (radio params, raw packets).
/// A command already cut after its code byte still runs, with those arguments.
pub const RESYNC_PAD: [u8; 2 + 176] = {
    let mut p = [0xFFu8; 2 + 176];
    p[0] = 0;
    p[1] = 0;
    p
};

/// Longest header-declared length treated as a real frame. Frames above 176 bytes are
/// returned whole so the client can reject them; longer is line noise and is skipped.
const WIRE_CAP: usize = 4096;
/// The companion firmware's serial speed (USB CDC ignores it).
const SERIAL_BAUD: u32 = 115_200;

/// `<`/`>` + u16le length framing over any byte stream (serial or TCP).
/// Bytes read are kept in a buffer, so a cancelled `recv` loses nothing.
pub struct StreamTransport<S> {
    io: S,
    buf: Vec<u8>,
    /// Serial only: `resync` writes `RESYNC_PAD` to finish a frame the firmware may be holding.
    /// TCP has no partial frames to finish, and a poisoned TCP connection must be replaced.
    pad_on_resync: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> StreamTransport<S> {
    pub fn new(io: S) -> Self {
        StreamTransport {
            io,
            buf: Vec::new(),
            pad_on_resync: false,
        }
    }

    /// A stream with serial semantics: `resync` pads out a partial frame the firmware may hold.
    pub fn new_serial(io: S) -> Self {
        StreamTransport {
            pad_on_resync: true,
            ..Self::new(io)
        }
    }

    /// Next complete frame already buffered. Skips bytes before a marker, zero-length
    /// frames (ArduinoSerialInterface.cpp:57) and implausible lengths (as meshkeep-proxy does).
    fn next_buffered(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.buf.iter().position(|&b| b == FRAME_FROM_RADIO) {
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
            let len = self.buf[1] as usize | ((self.buf[2] as usize) << 8);
            if len == 0 {
                self.buf.drain(..3);
                continue;
            }
            if len > WIRE_CAP {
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

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Transport for StreamTransport<S> {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        self.io
            .write_all(&encode_frame(FRAME_TO_RADIO, frame))
            .await?;
        self.io.flush().await
    }

    async fn resync(&mut self) -> io::Result<()> {
        self.buf.clear();
        if self.pad_on_resync {
            self.io.write_all(&RESYNC_PAD).await?;
            self.io.flush().await?;
        }
        Ok(())
    }

    fn resync_recovers_poison(&self) -> bool {
        self.pad_on_resync
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(f) = self.next_buffered() {
                return Ok(f);
            }
            // read_buf is cancel-safe: bytes land in self.buf or are not consumed.
            if self.io.read_buf(&mut self.buf).await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
        }
    }
}

/// Open a USB serial companion.
pub fn serial(path: &str) -> io::Result<StreamTransport<tokio_serial::SerialStream>> {
    use tokio_serial::SerialPortBuilderExt;
    let port = tokio_serial::new(path, SERIAL_BAUD)
        .open_native_async()
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(StreamTransport::new_serial(port))
}

/// Connect to a WiFi companion (`host:port`).
pub async fn tcp(addr: &str) -> io::Result<StreamTransport<tokio::net::TcpStream>> {
    let s = tokio::net::TcpStream::connect(addr).await?;
    s.set_nodelay(true)?;
    Ok(StreamTransport::new(s))
}

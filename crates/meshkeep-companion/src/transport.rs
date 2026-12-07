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
}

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
    /// Serial only: `resync` writes zero padding to finish a frame the firmware may be holding.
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
            // The firmware waits for the rest of a frame of up to 176 bytes (state machine,
            // ArduinoSerialInterface.cpp:44-70); zeros complete it and are ignored when idle.
            self.io.write_all(&[0u8; 3 + 176]).await?;
            self.io.flush().await?;
        }
        Ok(())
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
    let mut t = StreamTransport::new(port);
    t.pad_on_resync = true;
    Ok(t)
}

/// Connect to a WiFi companion (`host:port`).
pub async fn tcp(addr: &str) -> io::Result<StreamTransport<tokio::net::TcpStream>> {
    let s = tokio::net::TcpStream::connect(addr).await?;
    s.set_nodelay(true)?;
    Ok(StreamTransport::new(s))
}

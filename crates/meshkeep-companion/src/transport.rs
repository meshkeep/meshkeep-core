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
    /// Hardware reset on this link's own handle: DTR low, RTS high for `hold_ms`, then RTS
    /// low. Returns `Ok(false)` when the link has no serial control lines. It must use the
    /// open handle: a serial port is opened exclusive, so a second open fails with EBUSY.
    fn reset_pulse(&mut self, _hold_ms: u64) -> impl Future<Output = io::Result<bool>> + Send {
        async { Ok(false) }
    }
}

/// Bytes `resync` writes on serial after any unsent tail: zeros, enough to finish the largest
/// frame (3 header bytes and 176 payload). Zeros are ignored when the parser is idle (they are
/// not `<`). They drop a header cut short, and complete a payload cut short (ArduinoSerialInterface.cpp:44-70).
/// A length header above 179 left by noise or another writer is not cleared.
///
/// The pad covers a frame left half sent by a previous process. A command cut after its code byte
/// then runs with zero arguments: set_device_time (refused, time in the past), set_tuning_params
/// (rx delay 0, airtime factor 0), set_radio_tx_power (0 dBm, accepted and saved), set_channel
/// (an empty name and zero secret; slot 0 if cut right after the code) and send_raw_packet
/// (can transmit a packet of zeros when cut after a header byte). Set_radio_params is refused
/// at every cut except just before its repeat byte. A frame cut in the current process is
/// completed with its own bytes instead (`StreamTransport::resync`), so none of this applies.
pub const RESYNC_PAD: [u8; 3 + 176] = [0u8; 3 + 176];

/// Longest header-declared length treated as a real frame. Frames above 176 bytes are
/// returned whole so the client can reject them; longer is line noise and is skipped.
const WIRE_CAP: usize = 4096;
/// The companion firmware's serial speed (USB CDC ignores it).
pub const SERIAL_BAUD: u32 = 115_200;

/// `<`/`>` + u16le length framing over any byte stream (serial or TCP).
/// Bytes read are kept in a buffer, so a cancelled `recv` loses nothing.
pub struct StreamTransport<S> {
    io: S,
    buf: Vec<u8>,
    /// Serial: `resync` finishes any frame the firmware may be holding. TCP has no partial
    /// frames, and a poisoned TCP connection must be replaced.
    is_serial: bool,
    /// Bytes of the frame being sent that are not yet written. After a cancelled `send`,
    /// `resync` writes them so the command completes as intended.
    unsent: Vec<u8>,
    /// Length of the frame `unsent` was cut from.
    frame_len: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> StreamTransport<S> {
    /// The underlying stream, for the serial control lines.
    pub fn io_mut(&mut self) -> &mut S {
        &mut self.io
    }

    pub fn new(io: S) -> Self {
        StreamTransport {
            io,
            buf: Vec::new(),
            is_serial: false,
            unsent: Vec::new(),
            frame_len: 0,
        }
    }

    /// A stream with serial semantics: `resync` pads out a partial frame the firmware may hold.
    pub fn new_serial(io: S) -> Self {
        StreamTransport {
            is_serial: true,
            ..Self::new(io)
        }
    }

    /// Keep progress on the transport across cancellation or an I/O
    /// error, including a second interruption while recovering the line.
    async fn write_remaining(&mut self) -> io::Result<()> {
        while !self.unsent.is_empty() {
            let n = self.io.write(&self.unsent).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.unsent.drain(..n);
        }
        Ok(())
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
        self.unsent = encode_frame(FRAME_TO_RADIO, frame);
        self.frame_len = self.unsent.len();
        self.write_remaining().await?;
        self.io.flush().await
    }

    async fn resync(&mut self) -> io::Result<()> {
        self.buf.clear();
        if self.is_serial {
            // Finish a frame only if part of it went out; an unstarted one is abandoned.
            if self.unsent.len() == self.frame_len {
                self.unsent.clear();
            } else {
                self.write_remaining().await?;
            }
            self.io.write_all(&RESYNC_PAD).await?;
            self.io.flush().await?;
        }
        Ok(())
    }

    fn resync_recovers_poison(&self) -> bool {
        self.is_serial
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

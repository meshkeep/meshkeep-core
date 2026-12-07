use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::frame::{FRAME_FROM_RADIO, FRAME_TO_RADIO, encode_frame};

/// A frame pipe to a radio. `send` takes a bare payload; `recv` returns one bare payload.
#[allow(async_fn_in_trait)]
pub trait Transport: Send {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()>;
    async fn recv(&mut self) -> io::Result<Vec<u8>>;
}

/// Sanity cap while reading a header off the wire. Frames above 176 bytes are
/// returned whole so the client can reject them without losing sync.
const WIRE_CAP: usize = 4096;
/// The companion firmware's serial speed (USB CDC ignores it).
const SERIAL_BAUD: u32 = 115_200;

/// `<`/`>` + u16le length framing over any byte stream (serial or TCP).
pub struct StreamTransport<S> {
    io: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> StreamTransport<S> {
    pub fn new(io: S) -> Self {
        StreamTransport { io }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Transport for StreamTransport<S> {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        self.io
            .write_all(&encode_frame(FRAME_TO_RADIO, frame))
            .await?;
        self.io.flush().await
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        loop {
            // Skip bytes until the marker, as the firmware does.
            let mut b = [0u8; 1];
            loop {
                self.io.read_exact(&mut b).await?;
                if b[0] == FRAME_FROM_RADIO {
                    break;
                }
            }
            let mut hdr = [0u8; 2];
            self.io.read_exact(&mut hdr).await?;
            let len = hdr[0] as usize | ((hdr[1] as usize) << 8);
            if len == 0 {
                continue; // zero-length frames are ignored (ArduinoSerialInterface.cpp:57)
            }
            if len > WIRE_CAP {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "implausible frame length",
                ));
            }
            let mut buf = vec![0u8; len];
            self.io.read_exact(&mut buf).await?;
            return Ok(buf);
        }
    }
}

/// Open a USB serial companion.
pub fn serial(path: &str) -> io::Result<StreamTransport<tokio_serial::SerialStream>> {
    use tokio_serial::SerialPortBuilderExt;
    let port = tokio_serial::new(path, SERIAL_BAUD)
        .open_native_async()
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(StreamTransport::new(port))
}

/// Connect to a WiFi companion (`host:port`).
pub async fn tcp(addr: &str) -> io::Result<StreamTransport<tokio::net::TcpStream>> {
    let s = tokio::net::TcpStream::connect(addr).await?;
    s.set_nodelay(true)?;
    Ok(StreamTransport::new(s))
}

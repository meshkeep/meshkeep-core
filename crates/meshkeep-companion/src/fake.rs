use std::collections::VecDeque;
use std::io;

use crate::transport::Transport;

/// In-memory transport for tests. Frames queued with [`FakeRadio::push_frame`] are
/// returned by `recv` in order; every frame passed to `send` is recorded.
/// An empty queue makes `recv` fail with `UnexpectedEof`, so a test never hangs.
#[derive(Default)]
pub struct FakeRadio {
    incoming: VecDeque<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
}

impl FakeRadio {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a frame for the client to receive.
    pub fn push_frame(&mut self, frame: &[u8]) {
        self.incoming.push_back(frame.to_vec());
    }

    pub fn with_frames(frames: &[&[u8]]) -> Self {
        let mut r = Self::new();
        for f in frames {
            r.push_frame(f);
        }
        r
    }
}

impl Transport for FakeRadio {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        self.sent.push(frame.to_vec());
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.incoming.pop_front().ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "fake radio script exhausted")
        })
    }
}

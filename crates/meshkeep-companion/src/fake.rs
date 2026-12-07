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
    stall: bool,
}

impl FakeRadio {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a frame for the client to receive.
    pub fn push_frame(&mut self, frame: &[u8]) {
        self.incoming.push_back(frame.to_vec());
    }

    /// When the queue is empty, make `recv` wait forever instead of failing, so a test
    /// can cancel a call mid-command. Frames queued later are still delivered.
    pub fn stall_when_empty(&mut self, on: bool) {
        self.stall = on;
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
        match self.incoming.pop_front() {
            Some(f) => Ok(f),
            None if self.stall => std::future::pending().await,
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fake radio script exhausted",
            )),
        }
    }
}

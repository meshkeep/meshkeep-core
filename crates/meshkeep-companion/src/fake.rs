use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::client::Clock;
use crate::transport::Transport;

/// Where a `FakeRadio` send hangs, so a test can cancel it there.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum SendStall {
    #[default]
    None,
    /// Hang before anything is written.
    BeforeWrite,
    /// Record the frame as written, then hang (as if flush never finished).
    AtFlush,
}

/// In-memory transport for tests. Frames queued with [`FakeRadio::push_frame`] are
/// returned by `recv` in order; every frame passed to `send` is recorded.
/// An empty queue makes `recv` fail with `UnexpectedEof`, so a test never hangs,
/// unless [`FakeRadio::stall_when_empty`] is set.
#[derive(Default)]
pub struct FakeRadio {
    incoming: VecDeque<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
    stall: bool,
    send_stall: SendStall,
    pub resyncs: usize,
    tcp_like: bool,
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

    /// Behave like TCP: `resync` cannot recover a poisoned connection.
    pub fn tcp_like(&mut self, on: bool) {
        self.tcp_like = on;
    }

    /// Make `send` hang at the given point.
    pub fn stall_send(&mut self, at: SendStall) {
        self.send_stall = at;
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
        if self.send_stall == SendStall::BeforeWrite {
            std::future::pending::<()>().await;
        }
        self.sent.push(frame.to_vec());
        if self.send_stall == SendStall::AtFlush {
            std::future::pending::<()>().await;
        }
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

    fn resync_recovers_poison(&self) -> bool {
        !self.tcp_like
    }

    async fn resync(&mut self) -> io::Result<()> {
        self.resyncs += 1;
        Ok(())
    }
}

#[derive(Default)]
struct ClockState {
    now_ms: u64,
    wakers: Vec<Waker>,
}

/// A clock the test advances by hand. Sleeps complete only when `advance` passes their deadline.
#[derive(Clone, Default)]
pub struct FakeClock {
    state: Arc<Mutex<ClockState>>,
}

impl FakeClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn now_ms(&self) -> u64 {
        self.state.lock().unwrap().now_ms
    }

    pub fn advance(&self, ms: u64) {
        let wakers = {
            let mut st = self.state.lock().unwrap();
            st.now_ms += ms;
            std::mem::take(&mut st.wakers)
        };
        for w in wakers {
            w.wake();
        }
    }
}

struct FakeSleep {
    state: Arc<Mutex<ClockState>>,
    deadline: u64,
}

impl Future for FakeSleep {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut st = self.state.lock().unwrap();
        if st.now_ms >= self.deadline {
            Poll::Ready(())
        } else {
            st.wakers.push(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl Clock for FakeClock {
    fn sleep_ms(&self, ms: u64) -> impl Future<Output = ()> + Send {
        let deadline = self.now_ms() + ms;
        FakeSleep {
            state: self.state.clone(),
            deadline,
        }
    }
}

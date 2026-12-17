//! Fake companions sharing one fake channel, for bench tests without hardware.
//!
//! Each [`FakeAir`] radio answers the companion commands the harness uses, and a raw packet one
//! radio sends is heard by every other radio on the same frequency, bandwidth and SF: an rx log
//! push while its app is connected, a `GRP_DATA` on a loaded channel into its offline queue
//! (with a messages-waiting push while connected), and a `RAW_CUSTOM` as a raw data push while
//! connected, as stock companion firmware does (MyMesh.cpp:587-625 and :818-830 at a2921870).
//!
//! Channel data is opened with Meshkeep's own [`meshkeep_core::channel::open`], which also
//! checks the admission trailer, so it only stands in for a stock radio for Meshkeep packets.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use meshkeep_companion::Transport;
use meshkeep_companion::codes::{cmd, push, resp};
use meshkeep_core::{ChannelSecret, MemberKeys, PT_GRP_DATA, PT_RAW_CUSTOM, channel};

use super::{BENCH, Connector, NodeSpec};

/// `ERR_CODE_UNSUPPORTED_CMD`, MyMesh.cpp:135.
const ERR_UNSUPPORTED: u8 = 1;
/// `ERR_CODE_NOT_FOUND`, MyMesh.cpp:136.
const ERR_NOT_FOUND: u8 = 2;
/// SNR (quarter dB) and RSSI every fake reception reports.
const SNR_X4: u8 = 40;
const RSSI: i8 = -50;
const CHANNELS: u8 = 8;

/// Settings a fake radio reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeSettings {
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub tx_dbm: i8,
}

impl FakeSettings {
    /// Exactly the bench settings.
    pub fn bench() -> Self {
        FakeSettings {
            freq_khz: BENCH.freq_khz,
            bw_hz: BENCH.bw_hz,
            sf: BENCH.sf,
            cr: BENCH.cr,
            tx_dbm: BENCH.tx_dbm,
        }
    }
}

#[derive(Default)]
struct Radio {
    name: String,
    settings: Option<FakeSettings>,
    connected: bool,
    /// Frames for the connected app.
    inbox: VecDeque<Vec<u8>>,
    waker: Option<Waker>,
    /// Offline queue (`CMD_SYNC_NEXT_MESSAGE`).
    queue: VecDeque<Vec<u8>>,
    channels: Vec<(u8, String, [u8; 16])>,
    /// Every frame the host wrote.
    sent: Vec<Vec<u8>>,
    /// Every raw packet put on air.
    transmitted: Vec<Vec<u8>>,
    /// Times the host opened this radio.
    opens: u32,
    /// Hears nothing on air.
    deaf: bool,
}

impl Radio {
    fn deliver(&mut self, frame: Vec<u8>) {
        if self.connected {
            self.inbox.push_back(frame);
            if let Some(w) = self.waker.take() {
                w.wake();
            }
        }
    }

    fn reply(&mut self, frame: Vec<u8>) {
        self.inbox.push_back(frame);
    }

    fn self_info(&self) -> Vec<u8> {
        let s = self.settings.unwrap();
        let mut f = vec![resp::SELF_INFO, 1, s.tx_dbm as u8, 22];
        f.extend_from_slice(&[0xAB; 32]);
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&[0, 0, 0, 0]);
        f.extend_from_slice(&s.freq_khz.to_le_bytes());
        f.extend_from_slice(&s.bw_hz.to_le_bytes());
        f.push(s.sf);
        f.push(s.cr);
        f.extend_from_slice(self.name.as_bytes());
        f
    }

    fn device_info(&self) -> Vec<u8> {
        let mut f = vec![resp::DEVICE_INFO, 10, 50, CHANNELS, 0, 0, 0, 0];
        let mut field = |s: &str, n: usize| {
            let mut b = s.as_bytes().to_vec();
            b.resize(n, 0);
            f.extend_from_slice(&b);
        };
        field("17 Dec 2026", 12);
        field("Fake", 40);
        field("v1.0-fake", 20);
        f.push(0);
        f.push(0);
        f
    }
}

#[derive(Default)]
struct State {
    radios: Vec<Radio>,
}

impl State {
    fn index(&self, name: &str) -> Option<usize> {
        self.radios.iter().position(|r| r.name == name)
    }

    fn handle(&mut self, i: usize, frame: &[u8]) {
        self.radios[i].sent.push(frame.to_vec());
        let code = frame[0];
        let r = &mut self.radios[i];
        if r.settings.is_none() {
            // A depot: every stock frame is unsupported (meshkeep-firmware depot.cpp).
            r.reply(vec![resp::ERR, ERR_UNSUPPORTED]);
            return;
        }
        match code {
            cmd::DEVICE_QUERY => {
                let f = r.device_info();
                r.reply(f);
            }
            cmd::APP_START => {
                let f = r.self_info();
                r.reply(f);
            }
            cmd::SET_CHANNEL if frame.len() >= 50 => {
                let slot = frame[1];
                let end = frame[2..34].iter().position(|&b| b == 0).unwrap_or(32);
                let name = String::from_utf8_lossy(&frame[2..2 + end]).into_owned();
                let mut secret = [0u8; 16];
                secret.copy_from_slice(&frame[34..50]);
                r.channels.retain(|c| c.0 != slot);
                r.channels.push((slot, name, secret));
                r.reply(vec![resp::OK]);
            }
            cmd::GET_CHANNEL if frame.len() >= 2 => {
                let slot = frame[1];
                if slot >= CHANNELS {
                    r.reply(vec![resp::ERR, ERR_NOT_FOUND]);
                } else {
                    let mut f = vec![resp::CHANNEL_INFO, slot];
                    let (name, secret) = r
                        .channels
                        .iter()
                        .find(|c| c.0 == slot)
                        .map_or((String::new(), [0; 16]), |c| (c.1.clone(), c.2));
                    let mut n = name.into_bytes();
                    n.resize(32, 0);
                    f.extend_from_slice(&n);
                    f.extend_from_slice(&secret);
                    r.reply(f);
                }
            }
            cmd::SYNC_NEXT_MESSAGE => {
                let f = r.queue.pop_front().unwrap_or(vec![resp::NO_MORE_MESSAGES]);
                r.reply(f);
            }
            cmd::SEND_RAW_PACKET if frame.len() >= 4 => {
                let raw = frame[2..].to_vec();
                r.transmitted.push(raw.clone());
                r.reply(vec![resp::OK]);
                self.on_air(i, &raw);
            }
            _ => r.reply(vec![resp::ERR, ERR_UNSUPPORTED]),
        }
    }

    fn on_air(&mut self, from: usize, raw: &[u8]) {
        let s = self.radios[from].settings.unwrap();
        for (j, r) in self.radios.iter_mut().enumerate() {
            let Some(rs) = r.settings else { continue };
            if j == from
                || r.deaf
                || rs.freq_khz != s.freq_khz
                || rs.bw_hz != s.bw_hz
                || rs.sf != s.sf
            {
                continue;
            }
            if raw.len() + 3 <= 176 {
                let mut f = vec![push::LOG_RX_DATA, SNR_X4, RSSI as u8];
                f.extend_from_slice(raw);
                r.deliver(f);
            }
            receive(r, raw);
        }
    }
}

/// Header, path and payload of a raw packet: (route type, payload type, path_len byte, payload).
fn split(raw: &[u8]) -> Option<(u8, u8, u8, &[u8])> {
    let h = *raw.first()?;
    let route = h & 3;
    let mut at = 1;
    if route == 0 || route == 3 {
        at += 4;
    }
    let pl = *raw.get(at)?;
    let hops = usize::from(pl & 63);
    let size = usize::from(pl >> 6) + 1;
    let payload = raw.get(at + 1 + hops * size..)?;
    Some((route, (h >> 2) & 15, pl, payload))
}

fn receive(r: &mut Radio, raw: &[u8]) {
    let Some((route, ptype, pl, payload)) = split(raw) else {
        return;
    };
    let flood = route == 0 || route == 1;
    // A direct packet is for this radio only once its path is used up (zero-hop here).
    if !flood && pl & 63 != 0 {
        return;
    }
    if ptype == PT_GRP_DATA {
        for (slot, _, secret) in &r.channels {
            let keys = MemberKeys::derive(&ChannelSecret(*secret));
            if payload.first() != Some(&keys.channel_hash) {
                continue;
            }
            let Ok(record) = channel::open(&keys, payload) else {
                continue;
            };
            let mut f = vec![
                resp::CHANNEL_DATA_RECV,
                SNR_X4,
                0,
                0,
                *slot,
                if flood { pl } else { 0xFF },
            ];
            f.extend_from_slice(&channel::DATA_TYPE.to_le_bytes());
            f.push(record.len() as u8);
            f.extend_from_slice(&record);
            r.queue.push_back(f);
            r.deliver(vec![push::MSG_WAITING]);
            return;
        }
    } else if ptype == PT_RAW_CUSTOM && !flood {
        // Raw custom packets are only taken direct (Mesh.cpp:292-298).
        let mut f = vec![push::RAW_DATA, SNR_X4, RSSI as u8, 0xFF];
        f.extend_from_slice(payload);
        r.deliver(f);
    }
}

/// A shared fake channel and its radios. Cloning shares the same channel.
#[derive(Clone, Default)]
pub struct FakeAir {
    state: Arc<Mutex<State>>,
}

impl FakeAir {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a radio, named as its bench file node, reporting `settings`.
    pub fn add(&self, name: &str, settings: FakeSettings) {
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            settings: Some(settings),
            ..Radio::default()
        });
    }

    /// Adds a Meshkeep depot: it answers every stock command as unsupported and hears nothing.
    pub fn add_depot(&self, name: &str) {
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            ..Radio::default()
        });
    }

    /// Makes a radio hear nothing on air.
    pub fn deafen(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].deaf = true;
    }

    fn with<R>(&self, name: &str, f: impl FnOnce(&Radio) -> R) -> R {
        let st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        f(&st.radios[i])
    }

    /// Every frame the host wrote to this radio.
    pub fn sent(&self, name: &str) -> Vec<Vec<u8>> {
        self.with(name, |r| r.sent.clone())
    }

    /// Every raw packet this radio put on air.
    pub fn transmitted(&self, name: &str) -> Vec<Vec<u8>> {
        self.with(name, |r| r.transmitted.clone())
    }

    /// How many times the host opened this radio.
    pub fn opens(&self, name: &str) -> u32 {
        self.with(name, |r| r.opens)
    }

    /// Changes what a radio reports, as if someone changed it from another app.
    pub fn set_settings(&self, name: &str, settings: FakeSettings) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].settings = Some(settings);
    }
}

/// The link to one fake radio. Dropping it disconnects the app.
pub struct FakeLink {
    state: Arc<Mutex<State>>,
    i: usize,
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap();
        let r = &mut st.radios[self.i];
        r.connected = false;
        r.inbox.clear();
    }
}

impl Transport for FakeLink {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.is_empty() {
            return Ok(());
        }
        self.state.lock().unwrap().handle(self.i, frame);
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        poll_fn(|cx| {
            let mut st = self.state.lock().unwrap();
            let r = &mut st.radios[self.i];
            match r.inbox.pop_front() {
                Some(f) => Poll::Ready(Ok(f)),
                None => {
                    r.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

impl Connector for FakeAir {
    type T = FakeLink;
    async fn open(&mut self, node: &NodeSpec) -> io::Result<FakeLink> {
        let mut st = self.state.lock().unwrap();
        let i = st
            .index(&node.name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such fake radio"))?;
        let r = &mut st.radios[i];
        r.connected = true;
        r.inbox.clear();
        r.opens += 1;
        Ok(FakeLink {
            state: self.state.clone(),
            i,
        })
    }
}

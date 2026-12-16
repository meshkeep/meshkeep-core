//! A simulated stock companion: the far side of a [`meshkeep_companion::Transport`].
//!
//! It answers the commands the host tools use as the meshcore-dev companion
//! firmware does (the codes and layouts are those of `meshkeep-companion`,
//! taken from `examples/companion_radio/MyMesh.cpp` at the commit pinned in
//! the spec's `docs/firmware-facts.md`), keeps channel slots, and pushes each
//! packet its radio decodes as `PUSH_CODE_LOG_RX_DATA`.
//!
//! It does not build channel messages from group packets (no
//! `RESP_CODE_CHANNEL_DATA_RECV`, so no `MSG_WAITING` pushes and an always
//! empty offline queue) and has no transmit queue limit: the simulator's
//! node pool models that. A host that wants a raw send on the air reads
//! [`SimCompanion::take_sent`] and hands the packets to the simulator.
//!
//! One value is one companion. Clones share it, so a scenario keeps a handle
//! while the host owns the transport. An empty receive queue reads as end of
//! stream (as the scripted radios of the host tests do), so a host's pump
//! loop returns instead of waiting. While disconnected the radio drops what it
//! hears and every command and read fails.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use meshkeep_companion::{MAX_FRAME_SIZE, Transport, codes};

/// `ERR_CODE_NOT_FOUND`.
const ERR_NOT_FOUND: u8 = 2;
/// `ERR_CODE_ILLEGAL_ARG`.
const ERR_ILLEGAL_ARG: u8 = 6;
/// `ERR_CODE_UNSUPPORTED_CMD`.
const ERR_UNSUPPORTED: u8 = 1;

/// A raw packet the host asked the radio to send.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SentRaw {
    pub priority: u8,
    pub raw: Vec<u8>,
}

struct State {
    public_key: [u8; 32],
    name: String,
    connected: bool,
    incoming: Vec<Vec<u8>>,
    sent: Vec<SentRaw>,
    slots: Vec<(String, [u8; 16])>,
    /// The companion's clock, Unix seconds.
    unix: u32,
    commands: BTreeMap<u8, u32>,
    /// Packets heard but not pushed: over 173 bytes, or while disconnected.
    rx_dropped: u64,
}

/// A simulated companion radio.
#[derive(Clone)]
pub struct SimCompanion(Arc<Mutex<State>>);

impl SimCompanion {
    /// A connected companion with `max_channels` empty slots (the firmware's
    /// `MAX_GROUP_CHANNELS` is 40 in most builds).
    pub fn new(public_key: [u8; 32], name: &str, max_channels: u8, unix: u32) -> Self {
        Self(Arc::new(Mutex::new(State {
            public_key,
            name: name.to_string(),
            connected: true,
            incoming: Vec::new(),
            sent: Vec::new(),
            slots: vec![(String::new(), [0; 16]); usize::from(max_channels)],
            unix,
            commands: BTreeMap::new(),
            rx_dropped: 0,
        })))
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("companion state")
    }

    /// The companion's own key prefix: the first 4 bytes of its public key.
    pub fn prefix(&self) -> [u8; 4] {
        let k = self.st().public_key;
        [k[0], k[1], k[2], k[3]]
    }

    /// Plugs the host cable in or out. Either way what was queued for the
    /// host is gone.
    pub fn set_connected(&self, on: bool) {
        let mut s = self.st();
        s.connected = on;
        s.incoming.clear();
    }

    pub fn is_connected(&self) -> bool {
        self.st().connected
    }

    /// Sets the companion's clock, Unix seconds. A scenario moves it with
    /// simulated time; `CMD_SET_DEVICE_TIME` may move it forward only.
    pub fn set_unix(&self, unix: u32) {
        let mut s = self.st();
        s.unix = s.unix.max(unix);
    }

    /// The radio decoded a packet: push it to the host as a log record. The
    /// firmware pushes only packets up to 173 bytes (`len + 3 <= MAX_FRAME_SIZE`)
    /// and only while a host is connected. Returns whether it was pushed.
    pub fn push_rx(&self, snr_x4: i8, rssi: i8, raw: &[u8]) -> bool {
        let mut s = self.st();
        if !s.connected || raw.len() + 3 > MAX_FRAME_SIZE {
            s.rx_dropped += 1;
            return false;
        }
        let mut f = vec![codes::push::LOG_RX_DATA, snr_x4 as u8, rssi as u8];
        f.extend_from_slice(raw);
        s.incoming.push(f);
        true
    }

    /// Raw packets the host has sent since the last call, in order.
    pub fn take_sent(&self) -> Vec<SentRaw> {
        std::mem::take(&mut self.st().sent)
    }

    /// The name and secret in a channel slot.
    pub fn slot(&self, index: usize) -> Option<(String, [u8; 16])> {
        self.st().slots.get(index).cloned()
    }

    /// How many times the host sent this command code.
    pub fn commands(&self, code: u8) -> u32 {
        self.st().commands.get(&code).copied().unwrap_or(0)
    }

    /// Packets heard but not pushed to a host.
    pub fn rx_dropped(&self) -> u64 {
        self.st().rx_dropped
    }
}

fn err(code: u8) -> Vec<u8> {
    vec![codes::resp::ERR, code]
}

fn padded<const N: usize>(text: &str) -> [u8; N] {
    let mut b = [0u8; N];
    let n = text.len().min(N - 1);
    b[..n].copy_from_slice(&text.as_bytes()[..n]);
    b
}

impl State {
    /// The firmware's answer to one command frame.
    fn answer(&mut self, frame: &[u8]) -> Vec<u8> {
        let code = frame[0];
        *self.commands.entry(code).or_insert(0) += 1;
        match code {
            codes::cmd::DEVICE_QUERY => {
                let mut f = vec![0u8; 82];
                f[0] = codes::resp::DEVICE_INFO;
                f[1] = 9;
                f[2] = 50;
                f[3] = self.slots.len() as u8;
                f[8..20].copy_from_slice(&padded::<12>("1 Jan 2027"));
                f[20..60].copy_from_slice(&padded::<40>("Simulated"));
                f[60..80].copy_from_slice(&padded::<20>("v1.0.0-sim"));
                f
            }
            codes::cmd::APP_START => {
                let mut f = vec![0u8; 58];
                f[0] = codes::resp::SELF_INFO;
                f[1] = 1;
                f[4..36].copy_from_slice(&self.public_key);
                f[48..52].copy_from_slice(&869_618u32.to_le_bytes());
                f[52..56].copy_from_slice(&62_500u32.to_le_bytes());
                f[56] = 8;
                f[57] = 8;
                f.extend_from_slice(self.name.as_bytes());
                f
            }
            codes::cmd::GET_DEVICE_TIME => {
                let mut f = vec![codes::resp::CURR_TIME];
                f.extend_from_slice(&self.unix.to_le_bytes());
                f
            }
            codes::cmd::SET_DEVICE_TIME => {
                let Some(b) = frame.get(1..5) else {
                    return err(ERR_ILLEGAL_ARG);
                };
                let secs = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                // The firmware refuses to move its clock back.
                if secs < self.unix {
                    return err(ERR_ILLEGAL_ARG);
                }
                self.unix = secs;
                vec![codes::resp::OK]
            }
            codes::cmd::GET_CHANNEL => {
                let Some((name, secret)) = frame.get(1).and_then(|&i| self.slots.get(i as usize))
                else {
                    return err(ERR_NOT_FOUND);
                };
                let mut f = vec![0u8; 50];
                f[0] = codes::resp::CHANNEL_INFO;
                f[1] = frame[1];
                f[2..34].copy_from_slice(&padded::<32>(name));
                f[34..50].copy_from_slice(secret);
                f
            }
            codes::cmd::SET_CHANNEL => {
                if frame.len() < 50 {
                    return err(ERR_ILLEGAL_ARG);
                }
                let Some(slot) = self.slots.get_mut(frame[1] as usize) else {
                    return err(ERR_NOT_FOUND);
                };
                let end = frame[2..34].iter().position(|&b| b == 0).unwrap_or(32);
                let mut secret = [0u8; 16];
                secret.copy_from_slice(&frame[34..50]);
                *slot = (
                    String::from_utf8_lossy(&frame[2..2 + end]).into_owned(),
                    secret,
                );
                vec![codes::resp::OK]
            }
            codes::cmd::SEND_RAW_PACKET => {
                if frame.len() < 4 {
                    return err(ERR_ILLEGAL_ARG);
                }
                self.sent.push(SentRaw {
                    priority: frame[1],
                    raw: frame[2..].to_vec(),
                });
                vec![codes::resp::OK]
            }
            codes::cmd::SYNC_NEXT_MESSAGE => vec![codes::resp::NO_MORE_MESSAGES],
            codes::cmd::SET_RADIO_PARAMS
            | codes::cmd::SET_RADIO_TX_POWER
            | codes::cmd::SET_TUNING_PARAMS => vec![codes::resp::OK],
            _ => err(ERR_UNSUPPORTED),
        }
    }
}

impl Transport for SimCompanion {
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let mut s = self.st();
        if !s.connected {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if frame.is_empty() || frame.len() > MAX_FRAME_SIZE {
            return Ok(());
        }
        let reply = s.answer(frame);
        s.incoming.push(reply);
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        let mut s = self.st();
        if s.incoming.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(s.incoming.remove(0))
    }
}

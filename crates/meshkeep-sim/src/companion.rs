//! A simulated stock companion: the far side of a [`meshkeep_companion::Transport`].
//!
//! It answers the commands the host tools use as the meshcore-dev companion
//! firmware does (the codes and layouts are those of `meshkeep-companion`,
//! taken from `examples/companion_radio/MyMesh.cpp` at the commit pinned in
//! the spec's `docs/firmware-facts.md`), keeps channel slots, and pushes each
//! packet its radio decodes as `PUSH_CODE_LOG_RX_DATA`.
//!
//! Like the firmware it decodes `GRP_DATA` packets on a channel slot it holds
//! (hash, MAC, then the plain data type and length; `onChannelDataRecv`,
//! MyMesh.cpp L588-623), whether or not a host is connected. A packet is
//! decoded once however many copies it hears (the mesh's seen table). It goes
//! into the 16-entry offline queue as `RESP_CODE_CHANNEL_DATA_RECV` (the
//! oldest is dropped when full, L225-246) and, with a host connected, a
//! `PUSH_CODE_MSG_WAITING` is pushed. The host drains the queue with
//! `CMD_SYNC_NEXT_MESSAGE`. Every packet heard is also pushed as a log record
//! while a host is connected, so a connected host sees each record twice.
//!
//! Three states: connected (cable in), unplugged (cable out, radio on, queue
//! filling) and powered off (radio off, nothing heard, queue lost; channel
//! slots are kept, as the firmware saves them).
//!
//! Raw sends are limited to [`RAW_SEND_BATCH`] packets between two calls of
//! [`SimCompanion::take_sent`] (`ERR_CODE_TABLE_FULL` beyond), and a packet
//! that does not parse is `ERR_CODE_ILLEGAL_ARG`. The simulator's own node pool
//! models the rest of the transmit queue. A host that wants a raw send on the
//! air reads [`SimCompanion::take_sent`] and hands the packets to the
//! simulator.
//!
//! One value is one companion. Clones share it, so a scenario keeps a handle
//! while the host owns the transport. With a host connected, an empty receive
//! queue makes `recv` wait (pending), so a host's run loop can be polled and
//! left; after the cable is pulled every read and write fails.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;

use meshkeep_companion::{MAX_FRAME_SIZE, Transport, codes};
use meshkeep_core::{
    ChannelSecret, MemberKeys, PT_GRP_DATA, RawPacket, channel, channel_hash, packet_hash,
};

/// Entries in the offline message queue (`OFFLINE_QUEUE_SIZE`).
pub const OFFLINE_QUEUE: usize = 16;
/// Raw sends accepted between two calls of [`SimCompanion::take_sent`].
pub const RAW_SEND_BATCH: usize = 32;
/// Packets the seen table remembers: `SimpleMeshTables`, which the companion
/// and the repeater both use (`MAX_PACKET_HASHES`, 128 + 32).
const SEEN: usize = crate::repeater::SEEN_CAPACITY;
/// `ERR_CODE_TABLE_FULL`.
const ERR_TABLE_FULL: u8 = 3;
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
    powered: bool,
    incoming: Vec<Vec<u8>>,
    /// The offline queue: frames for `CMD_SYNC_NEXT_MESSAGE`, oldest first.
    queue: VecDeque<Vec<u8>>,
    seen: VecDeque<[u8; 8]>,
    queue_dropped: u64,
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
            powered: true,
            incoming: Vec::new(),
            queue: VecDeque::new(),
            seen: VecDeque::new(),
            queue_dropped: 0,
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

    /// Plugs the host cable in or out. Either way what was pushed to the
    /// host and not yet read is gone. Unplugged, the radio stays on: it keeps
    /// filling the offline queue.
    pub fn set_connected(&self, on: bool) {
        let mut s = self.st();
        s.connected = on;
        s.incoming.clear();
    }

    /// Switches the radio on or off. Off, it hears nothing, the host is cut
    /// off and the offline queue is lost; channel slots stay.
    pub fn set_powered(&self, on: bool) {
        let mut s = self.st();
        s.powered = on;
        s.incoming.clear();
        if !on {
            s.connected = false;
            s.queue.clear();
        }
    }

    /// Frames pushed to the host and not yet read.
    pub fn pending(&self) -> usize {
        self.st().incoming.len()
    }

    /// Frames waiting in the offline queue.
    pub fn queued(&self) -> usize {
        self.st().queue.len()
    }

    /// Records dropped from a full offline queue.
    pub fn queue_dropped(&self) -> u64 {
        self.st().queue_dropped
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

    /// The radio decoded a packet. With a host connected it is pushed as a log
    /// record (the firmware pushes only packets up to 173 bytes,
    /// `len + 3 <= MAX_FRAME_SIZE`). A Meshkeep record on a held channel slot
    /// also goes to the offline queue, with a `MSG_WAITING` push if a host is
    /// connected. Returns whether a log record was pushed.
    pub fn push_rx(&self, snr_x4: i8, rssi: i8, raw: &[u8]) -> bool {
        let mut s = self.st();
        if !s.powered {
            s.rx_dropped += 1;
            return false;
        }
        s.channel_data(snr_x4, raw);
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
    /// `onChannelDataRecv`: a group data packet on a held slot, once per packet.
    fn channel_data(&mut self, snr_x4: i8, raw: &[u8]) {
        let Ok(pkt) = RawPacket::decode(raw) else {
            return;
        };
        if pkt.payload_type != PT_GRP_DATA {
            return;
        }
        let Some(&hash) = pkt.payload.first() else {
            return;
        };
        let found = self.slots.iter().enumerate().find_map(|(i, (_, secret))| {
            let k = ChannelSecret(*secret);
            (*secret != [0; 16] && channel_hash(&k) == hash).then(|| (i, MemberKeys::derive(&k)))
        });
        let Some((idx, keys)) = found else {
            return;
        };
        // The MAC the firmware checks is over the ciphertext and trailer.
        let Ok(good) = channel::restore_mac(&keys, &pkt.payload) else {
            return;
        };
        if good[1..3] != pkt.payload[1..3] {
            return;
        }
        let Ok(data) = channel::open(&keys, &pkt.payload) else {
            return;
        };
        if data.len() > MAX_FRAME_SIZE - 9 {
            return;
        }
        let id = packet_hash(pkt.payload_type, &pkt.payload).0;
        if self.seen.contains(&id) {
            return;
        }
        if self.seen.len() == SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back(id);
        // `isRouteFlood()`: plain and region-scoped floods both report their hops.
        let hops = if !matches!(pkt.route, meshkeep_core::Route::Direct) {
            pkt.path.hops() as u8
        } else {
            0xff
        };
        let mut f = vec![
            codes::resp::CHANNEL_DATA_RECV,
            snr_x4 as u8,
            0,
            0,
            idx as u8,
            hops,
        ];
        f.extend_from_slice(&channel::DATA_TYPE.to_le_bytes());
        f.push(data.len() as u8);
        f.extend_from_slice(&data);
        if self.queue.len() == OFFLINE_QUEUE {
            self.queue.pop_front();
            self.queue_dropped += 1;
        }
        self.queue.push_back(f);
        if self.connected {
            self.incoming.push(vec![codes::push::MSG_WAITING]);
        }
    }

    /// The firmware's answer to one command frame.
    fn answer(&mut self, frame: &[u8]) -> Vec<u8> {
        let code = frame[0];
        *self.commands.entry(code).or_insert(0) += 1;
        match code {
            codes::cmd::DEVICE_QUERY => {
                let mut f = vec![0u8; 82];
                f[0] = codes::resp::DEVICE_INFO;
                f[1] = 14;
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
                // A 32-byte secret (len >= 66) is not supported by this firmware.
                if frame.len() >= 66 {
                    return err(ERR_UNSUPPORTED);
                }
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
                if frame.len() < 4 || RawPacket::decode(&frame[2..]).is_err() {
                    return err(ERR_ILLEGAL_ARG);
                }
                if self.sent.len() >= RAW_SEND_BATCH {
                    return err(ERR_TABLE_FULL);
                }
                self.sent.push(SentRaw {
                    priority: frame[1],
                    raw: frame[2..].to_vec(),
                });
                vec![codes::resp::OK]
            }
            codes::cmd::SYNC_NEXT_MESSAGE => self
                .queue
                .pop_front()
                .unwrap_or_else(|| vec![codes::resp::NO_MORE_MESSAGES]),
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
        let me = self.clone();
        std::future::poll_fn(move |_| {
            let mut s = me.st();
            if !s.connected {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
            }
            if s.incoming.is_empty() {
                return Poll::Pending;
            }
            Poll::Ready(Ok(s.incoming.remove(0)))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshkeep_core::{Path, Route};

    const SECRET: [u8; 16] = [7; 16];

    fn companion() -> SimCompanion {
        let c = SimCompanion::new([1; 32], "t", 4, 1_800_000_000);
        c.st().slots[0] = ("x".into(), SECRET);
        c
    }

    fn grp(route: Route, n: u32) -> Vec<u8> {
        let keys = MemberKeys::derive(&ChannelSecret(SECRET));
        let payload = channel::seal(&keys, &n.to_le_bytes()).unwrap();
        RawPacket {
            route,
            payload_type: PT_GRP_DATA,
            path: Path::from_wire(0x42, &[0x11, 0x22, 0x33, 0x44]).unwrap(),
            payload,
        }
        .encode()
        .unwrap()
        .to_vec()
    }

    #[test]
    fn a_scoped_flood_reports_its_hops_like_a_plain_one() {
        let c = companion();
        c.push_rx(0, 0, &grp(Route::Flood, 1));
        c.push_rx(0, 0, &grp(Route::ScopedFlood { codes: [5, 0] }, 2));
        c.push_rx(0, 0, &grp(Route::Direct, 3));
        let hops: Vec<u8> = c.st().queue.iter().map(|f| f[5]).collect();
        assert_eq!(hops, [2, 2, 0xff]);
    }

    #[test]
    fn the_seen_table_holds_what_the_repeaters_does() {
        let c = companion();
        let first = grp(Route::Flood, 0);
        c.push_rx(0, 0, &first);
        for n in 1..crate::repeater::SEEN_CAPACITY as u32 {
            c.push_rx(0, 0, &grp(Route::Flood, n));
        }
        // The offline queue is full; a packet reported again would drop one more.
        let dropped = c.queue_dropped();
        assert_eq!(
            dropped,
            (crate::repeater::SEEN_CAPACITY - OFFLINE_QUEUE) as u64
        );
        // Still remembered after 160 packets: not reported again.
        c.push_rx(0, 0, &first);
        assert_eq!(c.queue_dropped(), dropped);
    }
}

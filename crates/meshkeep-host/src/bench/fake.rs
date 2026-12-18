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

use std::collections::{HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use meshkeep_companion::Transport;
use meshkeep_companion::codes::{cmd, push, resp};
use meshkeep_core::{ChannelSecret, MemberKeys, PT_GRP_DATA, PT_RAW_CUSTOM, RawPacket, channel};

use super::cli::CliLink;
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
    /// Public key: a companion's is `[0xAB; 32]`.
    pubkey: [u8; 32],
    /// Set on a repeater build, which answers CLI lines.
    cli: Option<CliState>,
}

/// A fake repeater build (stock repeater or Meshkeep depot) on its CLI.
#[derive(Default)]
struct CliState {
    /// Relays floods and forwards direct packets addressed to it.
    repeat: bool,
    /// Lines for the host.
    out: VecDeque<String>,
    waker: Option<Waker>,
    /// Packets heard.
    recv: u32,
    /// Zero-hop repeater adverts heard: first 4 key bytes.
    neighbors: Vec<[u8; 4]>,
    /// Packets already handled: type and payload.
    seen: HashSet<Vec<u8>>,
    /// Flips a bit in every relay it makes.
    corrupt: bool,
    /// A depot: opens Meshkeep records of this channel and announces them.
    depot: Option<MemberKeys>,
    /// Every CLI line the host sent.
    lines: Vec<String>,
    /// Handles every packet again, as if it kept no seen table.
    no_dedup: bool,
    /// Percent of the transmit time it reports in `stats-radio`; 0 reports it truthfully.
    air_scale: u64,
    /// Region keys it holds. A scoped flood is relayed only if its code matches one.
    regions: Vec<[u8; 16]>,
}

const PT_ADVERT: u8 = 4;
const PT_GRP_TXT: u8 = 5;
const PT_TRACE: u8 = 9;

/// A stand-in advert: header, empty path, key, timestamp, signature filler, flags, name.
pub fn fake_advert(flood: bool, key: &[u8; 32], ts: u32, flags: u8, name: &str) -> Vec<u8> {
    let mut f = vec![if flood { 0x11 } else { 0x12 }, 0];
    f.extend_from_slice(key);
    f.extend_from_slice(&ts.to_le_bytes());
    f.extend_from_slice(&[key[1] ^ 0x5a; 64]);
    f.push(flags);
    f.extend_from_slice(name.as_bytes());
    f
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
        f.extend_from_slice(&self.pubkey);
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
        if r.settings.is_none() || r.cli.is_some() {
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
            cmd::SEND_SELF_ADVERT => {
                let ts = 1_766_000_000 + r.transmitted.len() as u32;
                let raw = fake_advert(frame.get(1) == Some(&1), &r.pubkey, ts, 0x81, &r.name);
                r.transmitted.push(raw.clone());
                r.reply(vec![resp::OK]);
                self.on_air(i, &raw);
            }
            cmd::SEND_CHANNEL_TXT_MSG if frame.len() >= 7 => {
                let slot = frame[2];
                let Some((_, _, secret)) = r.channels.iter().find(|c| c.0 == slot).cloned() else {
                    r.reply(vec![resp::ERR, ERR_NOT_FOUND]);
                    return;
                };
                let keys = MemberKeys::derive(&ChannelSecret(secret));
                // Header: flood GRP_TXT, no path. Body: channel hash, 2 MAC bytes and filler.
                let mut raw = vec![0x01 | (PT_GRP_TXT << 2), 0, keys.channel_hash, 0x11, 0x22];
                raw.extend_from_slice(&frame[3..7]);
                raw.extend_from_slice(&frame[7..]);
                r.transmitted.push(raw.clone());
                r.reply(vec![resp::OK]);
                self.on_air(i, &raw);
            }
            cmd::SEND_TRACE_PATH if frame.len() > 10 => {
                let mut raw = vec![0x02 | (PT_TRACE << 2), 0];
                raw.extend_from_slice(&frame[1..]);
                r.transmitted.push(raw.clone());
                let mut f = vec![resp::SENT, 0];
                f.extend_from_slice(&frame[1..5]);
                f.extend_from_slice(&1000u32.to_le_bytes());
                r.reply(f);
                self.on_air(i, &raw);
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
        let mut queue = VecDeque::from([(from, raw.to_vec())]);
        while let Some((from, raw)) = queue.pop_front() {
            let s = self.radios[from].settings.unwrap();
            for j in 0..self.radios.len() {
                let r = &mut self.radios[j];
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
                    f.extend_from_slice(&raw);
                    r.deliver(f);
                }
                if r.cli.is_some() {
                    for out in cli_receive(r, &raw) {
                        r.transmitted.push(out.clone());
                        queue.push_back((j, out));
                    }
                } else {
                    receive(r, &raw);
                }
            }
        }
    }

    fn cli_line(&mut self, i: usize, line: &str) {
        let r = &mut self.radios[i];
        let s = r.settings.unwrap();
        let mut transmit = None;
        let reply = {
            let cli = r.cli.as_mut().unwrap();
            cli.lines.push(line.to_string());
            match line {
                "get radio" => format!(
                    "> {}.{:03},{}.{:03},{},{}",
                    s.freq_khz / 1000,
                    s.freq_khz % 1000,
                    s.bw_hz / 1000,
                    s.bw_hz % 1000,
                    s.sf,
                    s.cr
                ),
                "get tx" => format!("> {}", s.tx_dbm),
                "get repeat" => format!("> {}", if cli.repeat { "on" } else { "off" }),
                "get public.key" => {
                    let h: String = r.pubkey.iter().map(|b| format!("{b:02x}")).collect();
                    format!("> {h}")
                }
                "get name" => format!("> {}", r.name),
                "ver" => "v1.0-fake (Build: 17 Dec 2026)".to_string(),
                "neighbors" if cli.neighbors.is_empty() => "-none-".to_string(),
                "neighbors" => cli
                    .neighbors
                    .iter()
                    .map(|n| {
                        format!(
                            "{}:5:20",
                            n.iter().map(|b| format!("{b:02X}")).collect::<String>()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                "stats-packets" => {
                    format!("{{\"recv\":{},\"sent\":{}}}", cli.recv, r.transmitted.len())
                }
                "stats-radio" => {
                    // Whole seconds of transmit time, as the firmware reports them.
                    let us: u64 = r
                        .transmitted
                        .iter()
                        .map(|t| super::airtime_us(t.len()))
                        .sum();
                    format!(
                        "{{\"noise_floor\":-110,\"last_rssi\":-50,\"last_snr\":10.00,\"tx_air_secs\":{},\"rx_air_secs\":0}}",
                        us * if cli.air_scale == 0 {
                            100
                        } else {
                            cli.air_scale
                        } / 100
                            / 1_000_000
                    )
                }
                "advert" | "advert.zerohop" => {
                    let ts = 1_766_000_000 + r.transmitted.len() as u32;
                    transmit = Some(fake_advert(line == "advert", &r.pubkey, ts, 0x82, &r.name));
                    "OK - Advert sent".to_string()
                }
                _ => "Unknown command".to_string(),
            }
        };
        let cli = r.cli.as_mut().unwrap();
        cli.out.push_back(line.to_string());
        for (k, l) in reply.split('\n').enumerate() {
            cli.out.push_back(if k == 0 {
                format!("  -> {l}")
            } else {
                l.to_string()
            });
        }
        if let Some(w) = cli.waker.take() {
            w.wake();
        }
        if let Some(raw) = transmit {
            r.transmitted.push(raw.clone());
            self.on_air(i, &raw);
        }
    }
}

/// What a fake repeater build puts on air for a packet it heard: a depot's announcements of a
/// record it admits, then the relay or forward a repeater with repeat on makes. Path hashes are one
/// byte, the first byte of the key.
fn cli_receive(r: &mut Radio, raw: &[u8]) -> Vec<Vec<u8>> {
    let pubkey = r.pubkey;
    let pk0 = pubkey[0];
    let cli = r.cli.as_mut().unwrap();
    cli.recv += 1;
    let Ok(p) = RawPacket::decode(raw) else {
        return Vec::new();
    };
    let flood = p.route != meshkeep_core::Route::Direct;
    let hops = p.path.hops();
    let hs = usize::from(p.path.hash_size());
    // A direct packet whose next hop is another node is released without entering the seen table
    // (Mesh.cpp:79-110 at a2921870).
    if !flood
        && hops > 0
        && p.payload_type != PT_TRACE
        && p.path.bytes()[..hs.min(p.path.bytes().len())] != pubkey[..hs.min(p.path.bytes().len())]
    {
        return Vec::new();
    }
    let mut key = vec![p.payload_type];
    key.extend_from_slice(&p.payload);
    if !cli.seen.insert(key) && !cli.no_dedup {
        return Vec::new();
    }
    let mut out = Vec::new();
    if p.payload_type == PT_ADVERT && hops == 0 && p.payload.len() > 100 {
        // Only repeaters are neighbours (MyMesh.cpp:787-790).
        if p.payload[100] & 0x0f == 2 {
            let mut n = [0u8; 4];
            n.copy_from_slice(&p.payload[..4]);
            cli.neighbors.push(n);
        }
    }
    if let Some(keys) = &cli.depot
        && p.payload_type == PT_GRP_DATA
        && channel::open(keys, &p.payload).is_ok()
    {
        let depot_id = [r.pubkey[0]; 4];
        let ann = |path: meshkeep_core::Path, n: u32| {
            // Link kind 1: marker, version and kind, depot ID, epoch, send counter, filler.
            let mut body = vec![0x6b, 0x11];
            body.extend_from_slice(&depot_id);
            body.extend_from_slice(&[0xe0, 0xce]);
            body.extend_from_slice(&(n + 1).to_le_bytes());
            body.extend_from_slice(&[0x5a; 30]);
            RawPacket {
                route: meshkeep_core::Route::Direct,
                payload_type: meshkeep_core::PT_RAW_CUSTOM,
                path,
                payload: heapless::Vec::from_slice(&body).expect("fits"),
            }
            .encode()
            .expect("encodes")
            .to_vec()
        };
        out.push(ann(meshkeep_core::Path::empty(1), 0));
        if hops > 0 {
            out.push(ann(p.path.reversed(), 1));
        }
    }
    if !cli.repeat || hs > 2 {
        return out;
    }
    if let meshkeep_core::Route::ScopedFlood { codes } = p.route
        && !cli
            .regions
            .iter()
            .any(|k| meshkeep_core::transport_code(k, p.payload_type, &p.payload) == codes[0])
    {
        return out;
    }
    let at = if raw[0] & 3 == 0 { 5 } else { 1 };
    if flood && hops < 63 {
        let mut f = raw[..at].to_vec();
        f.push(raw[at] + 1);
        f.extend_from_slice(&raw[at + 1..at + 1 + hops * hs]);
        f.extend_from_slice(&pubkey[..hs]);
        f.extend_from_slice(&raw[at + 1 + hops * hs..]);
        if cli.corrupt {
            let n = f.len() - 1;
            f[n] ^= 1;
        }
        out.push(f);
    } else if !flood && p.payload_type == PT_TRACE && hs == 1 && p.payload.len() > 9 {
        let hashes = &p.payload[9..];
        if hops < hashes.len() && hashes[hops] == pk0 {
            let mut f = raw[..at].to_vec();
            f.push(raw[at] + 1);
            f.extend_from_slice(&raw[at + 1..at + 1 + hops]);
            f.push(0x28);
            f.extend_from_slice(&raw[at + 1 + hops..]);
            out.push(f);
        }
    } else if !flood
        && hops > 0
        && p.payload_type != PT_TRACE
        && p.path.bytes()[..hs] == pubkey[..hs]
    {
        let mut f = raw[..at].to_vec();
        f.push(raw[at] - 1);
        f.extend_from_slice(&raw[at + 1 + hs..]);
        out.push(f);
    }
    out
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
    if ptype == PT_ADVERT && payload.len() >= 32 {
        let mut f = vec![push::ADVERT];
        f.extend_from_slice(&payload[..32]);
        r.deliver(f);
        return;
    }
    if ptype == PT_TRACE && !flood && payload.len() > 9 {
        // A trace has come back once every hash in it has added its SNR to the path.
        let hashes = &payload[9..];
        if usize::from(pl & 63) == hashes.len() {
            let mut f = vec![push::TRACE_DATA, 0, hashes.len() as u8, payload[8]];
            f.extend_from_slice(&payload[..8]);
            f.extend_from_slice(hashes);
            f.extend_from_slice(&vec![0x28; hashes.len()]);
            f.push(0x28);
            r.deliver(f);
        }
        return;
    }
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
            pubkey: [0xAB; 32],
            ..Radio::default()
        });
    }

    /// Adds a repeater build on its CLI: a stock repeater, or with `depot` a Meshkeep depot that
    /// admits records of that channel and announces them. Its key is `[seed; 32]`. With `repeat`
    /// it relays floods and forwards direct packets and traces addressed to it.
    pub fn add_cli(
        &self,
        name: &str,
        settings: FakeSettings,
        seed: u8,
        repeat: bool,
        depot: Option<[u8; 16]>,
    ) {
        self.state.lock().unwrap().radios.push(Radio {
            name: name.to_string(),
            settings: Some(settings),
            pubkey: [seed; 32],
            cli: Some(CliState {
                repeat,
                depot: depot.map(|s| MemberKeys::derive(&ChannelSecret(s))),
                ..CliState::default()
            }),
            ..Radio::default()
        });
    }

    /// Gives a repeater build the regions with these names (each starts with `#`).
    pub fn set_regions(&self, name: &str, regions: &[&str]) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").regions = regions
            .iter()
            .map(|r| meshkeep_core::identity::region_key(r).expect("region name"))
            .collect();
    }

    /// Makes a repeater build handle a repeated packet again.
    pub fn forget_duplicates(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").no_dedup = true;
    }

    /// Makes a repeater build report `percent` of its real transmit time.
    pub fn scale_reported_airtime(&self, name: &str, percent: u64) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").air_scale = percent;
    }

    /// Makes a repeater build flip a bit in each flood it relays.
    pub fn corrupt_relays(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let i = st.index(name).expect("fake radio");
        st.radios[i].cli.as_mut().expect("repeater build").corrupt = true;
    }

    /// Every CLI line the host sent to this repeater build.
    pub fn cli_lines(&self, name: &str) -> Vec<String> {
        self.with(name, |r| {
            r.cli.as_ref().map(|c| c.lines.clone()).unwrap_or_default()
        })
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
    type Cli = FakeCliLink;
    async fn open_cli(&mut self, node: &NodeSpec) -> io::Result<FakeCliLink> {
        let mut st = self.state.lock().unwrap();
        let i = st
            .index(&node.name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such fake radio"))?;
        let r = &mut st.radios[i];
        r.opens += 1;
        r.cli
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not a repeater build"))?
            .out
            .clear();
        Ok(FakeCliLink {
            state: self.state.clone(),
            i,
        })
    }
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

/// The CLI link to one fake repeater build.
pub struct FakeCliLink {
    state: Arc<Mutex<State>>,
    i: usize,
}

impl CliLink for FakeCliLink {
    async fn send_line(&mut self, line: &str) -> io::Result<()> {
        self.state.lock().unwrap().cli_line(self.i, line);
        Ok(())
    }

    async fn recv_line(&mut self) -> io::Result<String> {
        poll_fn(|cx| {
            let mut st = self.state.lock().unwrap();
            let cli = st.radios[self.i].cli.as_mut().unwrap();
            match cli.out.pop_front() {
                Some(l) => Poll::Ready(Ok(l)),
                None => {
                    cli.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

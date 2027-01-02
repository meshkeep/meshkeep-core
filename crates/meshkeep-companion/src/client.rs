use std::collections::VecDeque;

use crate::codes::{cmd, is_push, push, resp};
use crate::error::{Error, Result};
use crate::frame::{MAX_FRAME_SIZE, MAX_RAW_PACKET};
use crate::transport::Transport;

/// Something the radio told us that was not the answer to a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `PUSH_CODE_LOG_RX_DATA`, MyMesh.cpp:292-302: `[0x88, snr*4 (i8), rssi (i8), raw...]`.
    /// `snr` is the firmware's byte as sent, in quarter dB. The firmware only pushes
    /// packets up to 173 bytes (`len + 3 <= MAX_FRAME_SIZE`, :293).
    RxLog { snr: i8, rssi: i16, raw: Vec<u8> },
    /// `PUSH_CODE_RAW_DATA`, MyMesh.cpp:818-830: `[0x84, snr*4, rssi, 0xFF, payload...]`.
    RawData {
        snr: i8,
        rssi: i16,
        payload: Vec<u8>,
    },
    /// `RESP_CODE_CHANNEL_DATA_RECV`, MyMesh.cpp:587-625, delivered by `sync_next_message`:
    /// `[27, snr*4, 0, 0, channel_idx, path_len|0xFF, type_lo, type_hi, len, data...]`.
    ChannelData {
        snr: i8,
        channel_idx: u8,
        /// Flood path descriptor (hash width in the high two bits, hop count
        /// in the low six), or `None` for direct (wire value 0xFF).
        path_len: Option<u8>,
        data_type: u16,
        data: Vec<u8>,
    },
    /// `PUSH_CODE_MSG_WAITING`, MyMesh.cpp:458, 574, 618: the offline queue has something.
    MessagesWaiting,
    /// Any other push or queued message: the code and the bytes after it.
    Other(u8, Vec<u8>),
}

/// `RESP_CODE_SELF_INFO`, MyMesh.cpp:1065-1105.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfInfo {
    pub adv_type: u8,
    pub tx_power_dbm: i8,
    /// Signed, like `tx_power_dbm`: the bench builds set -9 and send it as 0xF7.
    pub max_tx_power_dbm: i8,
    pub public_key: [u8; 32],
    /// Degrees times 1e6.
    pub lat_micro: i32,
    pub lon_micro: i32,
    pub multi_acks: u8,
    pub advert_loc_policy: u8,
    pub telemetry_modes: u8,
    pub manual_add_contacts: u8,
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub name: String,
}

/// `RESP_CODE_DEVICE_INFO`, MyMesh.cpp:1045-1063.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub firmware_ver: u8,
    /// The firmware sends `MAX_CONTACTS / 2`.
    pub max_contacts_half: u8,
    pub max_channels: u8,
    pub build_date: String,
    pub manufacturer: String,
    pub version: String,
    /// Present from firmware version 9.
    pub repeat_enabled: Option<bool>,
    /// Present from firmware version 10.
    pub path_hash_mode: Option<u8>,
}

/// `RESP_CODE_TUNING_PARAMS`, MyMesh.cpp:1472-1478. Both values are thousandths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    pub rx_delay_base_milli: u32,
    pub airtime_factor_milli: u32,
}

/// `RESP_CODE_CHANNEL_INFO`, MyMesh.cpp:1743-1757.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub slot: u8,
    pub name: String,
    pub secret: [u8; 16],
}

/// Time source for command deadlines. Injected, so tests run on a fake clock.
pub trait Clock: Clone + Send {
    /// Completes `ms` milliseconds after the call.
    fn sleep_ms(&self, ms: u64) -> impl Future<Output = ()> + Send;
}

/// No deadlines: `sleep_ms` never completes. The default clock.
#[derive(Clone, Copy, Default)]
pub struct NoClock;

impl Clock for NoClock {
    async fn sleep_ms(&self, _ms: u64) {
        std::future::pending().await
    }
}

/// A command is a request and one answer on a stream with no command ids, so a command
/// that is cancelled (dropped during send, flush or while awaiting its answer) or that
/// misses its deadline leaves the connection in an unknown state: its answer may arrive
/// later and be taken for another command's, and a half-written frame may make the
/// firmware run a hybrid command. Such a connection is poisoned: every later call
/// returns `Error::Poisoned` and the caller reconnects (on serial, call `resync` on the
/// fresh connection before the first command). Receiving (`next_event`) is cancel-safe
/// and does not poison.
pub struct Companion<T: Transport, C: Clock = NoClock> {
    t: T,
    clock: C,
    /// Deadline for one command, in milliseconds on `clock`.
    timeout_ms: Option<u64>,
    events: VecDeque<Event>,
    /// A command is between send and answer. Still set when a command future is dropped.
    in_flight: bool,
    poisoned: bool,
    /// Client-repeat flag from the last `device_query`.
    repeat: Option<bool>,
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Decode a frame the radio sent that is not a command answer.
fn decode_event(frame: &[u8]) -> Result<Event> {
    let code = frame[0];
    let body = &frame[1..];
    match code {
        push::LOG_RX_DATA => {
            if body.len() < 2 {
                return Err(Error::Malformed("rx log"));
            }
            Ok(Event::RxLog {
                snr: body[0] as i8,
                rssi: body[1] as i8 as i16,
                raw: body[2..].to_vec(),
            })
        }
        push::RAW_DATA => {
            if body.len() < 3 {
                return Err(Error::Malformed("raw data"));
            }
            Ok(Event::RawData {
                snr: body[0] as i8,
                rssi: body[1] as i8 as i16,
                payload: body[3..].to_vec(),
            })
        }
        push::MSG_WAITING => Ok(Event::MessagesWaiting),
        resp::CHANNEL_DATA_RECV => {
            if body.len() < 8 {
                return Err(Error::Malformed("channel data"));
            }
            let n = body[7] as usize;
            let data = &body[8..];
            if data.len() < n {
                return Err(Error::Malformed("channel data length"));
            }
            Ok(Event::ChannelData {
                snr: body[0] as i8,
                channel_idx: body[3],
                path_len: if body[4] == 0xFF { None } else { Some(body[4]) },
                data_type: u16::from_le_bytes([body[5], body[6]]),
                data: data[..n].to_vec(),
            })
        }
        _ => Ok(Event::Other(code, body.to_vec())),
    }
}

impl<T: Transport> Companion<T, NoClock> {
    /// A client with no command deadline: a silent radio waits forever unless the caller cancels,
    /// which poisons the connection.
    pub fn new(t: T) -> Self {
        Companion::with_clock(t, NoClock, None)
    }
}

impl<T: Transport, C: Clock> Companion<T, C> {
    /// A client whose commands fail with `Error::TimedOut` (and poison the connection)
    /// after `timeout_ms` on `clock`.
    pub fn with_clock(t: T, clock: C, timeout_ms: Option<u64>) -> Self {
        Companion {
            t,
            clock,
            timeout_ms,
            events: VecDeque::new(),
            in_flight: false,
            poisoned: false,
            repeat: None,
        }
    }

    /// Whether a command or recovery is incomplete or has failed.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned || self.in_flight
    }

    fn check(&mut self) -> Result<()> {
        if self.in_flight {
            self.poisoned = true;
            self.in_flight = false;
        }
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Re-establish framing on a fresh serial connection: pad out any partial frame the
    /// firmware may be holding, then discard everything received until the line has been
    /// quiet for `quiet_ms` on the clock (stale answers and pushes are dropped). Clears
    /// the poisoned state. On a transport that cannot recover (TCP) a poisoned connection
    /// stays poisoned and this returns `Error::Poisoned`. Open a fresh connection.
    ///
    /// Recovery on the same serial transport may finish a command whose
    /// answer was never observed. Keep any associated reservation spent.
    /// Cancelling recovery leaves commands blocked until recovery succeeds.
    pub async fn resync(&mut self, quiet_ms: u64) -> Result<()> {
        if self.is_poisoned() && !self.t.resync_recovers_poison() {
            return Err(Error::Poisoned);
        }
        // Even a fresh connection is unusable if initial synchronisation
        // stops partway through a write or while draining stale replies.
        self.poisoned = true;
        self.in_flight = false;
        self.t.resync().await?;
        self.events.clear();
        loop {
            let clock = self.clock.clone();
            tokio::select! {
                biased;
                r = self.t.recv() => { r?; }
                _ = clock.sleep_ms(quiet_ms) => break,
            }
        }
        self.poisoned = false;
        Ok(())
    }

    /// Mutable access to the transport (tests queue frames on a `FakeRadio`).
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.t
    }

    /// Give the transport back (tests inspect `FakeRadio::sent`).
    pub fn into_transport(self) -> T {
        self.t
    }

    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() > MAX_FRAME_SIZE {
            return Err(Error::TooLong);
        }
        self.t.send(frame).await?;
        Ok(())
    }

    async fn read_frame(&mut self) -> Result<Vec<u8>> {
        let f = match self.t.recv().await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(Error::Closed),
            Err(e) => return Err(e.into()),
        };
        if f.len() > MAX_FRAME_SIZE {
            return Err(Error::FrameTooLong(f.len()));
        }
        if f.is_empty() {
            return Err(Error::Malformed("empty frame"));
        }
        Ok(f)
    }

    /// Queue a push as an event. A push that does not decode is kept as `Other`, never an error.
    fn queue_push(&mut self, f: &[u8]) {
        let ev = decode_event(f).unwrap_or_else(|_| Event::Other(f[0], f[1..].to_vec()));
        self.events.push_back(ev);
    }

    async fn exchange(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        self.send_frame(frame).await?;
        loop {
            let f = match self.read_frame().await {
                // A bad frame is not the answer; the answer is still coming.
                Err(Error::FrameTooLong(_)) => continue,
                r => r?,
            };
            if is_push(f[0]) {
                self.queue_push(&f);
                continue;
            }
            if f[0] == resp::ERR {
                // writeErrFrame, MyMesh.cpp:158-162: [1, code]
                return Err(Error::Radio(f.get(1).copied().unwrap_or(0)));
            }
            return Ok(f);
        }
    }

    /// Send a command and return the first non-push frame. Pushes that arrive
    /// meanwhile are queued for `next_event`. Any failure but a radio error reply
    /// poisons the connection.
    async fn request(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        self.check()?;
        self.in_flight = true;
        let r = match self.timeout_ms {
            None => self.exchange(frame).await,
            Some(ms) => {
                let clock = self.clock.clone();
                tokio::select! {
                    biased;
                    r = self.exchange(frame) => r,
                    _ = clock.sleep_ms(ms) => Err(Error::TimedOut),
                }
            }
        };
        self.in_flight = false;
        if !matches!(r, Ok(_) | Err(Error::Radio(_))) {
            self.poisoned = true;
        }
        r
    }

    async fn request_ok(&mut self, frame: &[u8]) -> Result<()> {
        let f = self.request(frame).await?;
        if f[0] == resp::OK {
            Ok(())
        } else {
            self.poisoned = true;
            Err(Error::Unexpected(f[0]))
        }
    }

    async fn request_code(&mut self, frame: &[u8], want: u8) -> Result<Vec<u8>> {
        let f = self.request(frame).await?;
        if f[0] == want {
            Ok(f)
        } else {
            // The answer may belong to another command; the stream is out of step.
            self.poisoned = true;
            Err(Error::Unexpected(f[0]))
        }
    }

    /// `CMD_DEVICE_QUERY`, MyMesh.cpp:1045. `app_ver` is the protocol version the app speaks.
    pub async fn device_query(&mut self, app_ver: u8) -> Result<DeviceInfo> {
        let f = self
            .request_code(&[cmd::DEVICE_QUERY, app_ver], resp::DEVICE_INFO)
            .await?;
        self.repeat = f.get(80).map(|&b| b != 0);
        // 1 code, 1 ver, 1 contacts/2, 1 channels, 4 pin, 12 date, 40 maker, 20 version
        if f.len() < 80 {
            return Err(Error::Malformed("device info"));
        }
        Ok(DeviceInfo {
            firmware_ver: f[1],
            max_contacts_half: f[2],
            max_channels: f[3],
            build_date: cstr(&f[8..20]),
            manufacturer: cstr(&f[20..60]),
            version: cstr(&f[60..80]),
            repeat_enabled: f.get(80).map(|&b| b != 0),
            path_hash_mode: f.get(81).copied(),
        })
    }

    /// `CMD_APP_START`, MyMesh.cpp:1065: `[1, 1, 0 x6, name...]` (bytes 1-7 are reserved, name from 8).
    pub async fn app_start(&mut self, app_name: &str) -> Result<SelfInfo> {
        let mut c = vec![cmd::APP_START, 1, 0, 0, 0, 0, 0, 0];
        c.extend_from_slice(app_name.as_bytes());
        if c.len() > MAX_FRAME_SIZE {
            return Err(Error::BadArg("app name too long"));
        }
        let f = self.request_code(&c, resp::SELF_INFO).await?;
        parse_self_info(&f)
    }

    /// `app_start` under the caller's app name: radio frequency, bandwidth, SF, CR, TX power.
    pub async fn self_info(&mut self, app_name: &str) -> Result<SelfInfo> {
        self.app_start(app_name).await
    }

    /// `CMD_SEND_RAW_PACKET`, MyMesh.cpp:2036: `[65, priority, raw...]`, priority 0.
    /// Refuses packets over 174 bytes (frame limit minus command and priority).
    pub async fn send_raw(&mut self, raw: &[u8]) -> Result<()> {
        self.send_raw_priority(0, raw).await
    }

    pub async fn send_raw_priority(&mut self, priority: u8, raw: &[u8]) -> Result<()> {
        if raw.len() > MAX_RAW_PACKET {
            return Err(Error::TooLong);
        }
        if raw.len() < 2 {
            return Err(Error::BadArg("raw packet needs at least 2 bytes"));
        }
        let mut c = Vec::with_capacity(raw.len() + 2);
        c.push(cmd::SEND_RAW_PACKET);
        c.push(priority);
        c.extend_from_slice(raw);
        self.request_ok(&c).await
    }

    /// `CMD_SEND_SELF_ADVERT`, MyMesh.cpp:1288: `[7, 1]` floods the advert, `[7, 0]` is zero-hop.
    pub async fn send_self_advert(&mut self, flood: bool) -> Result<()> {
        self.request_ok(&[cmd::SEND_SELF_ADVERT, u8::from(flood)])
            .await
    }

    /// `CMD_SEND_CHANNEL_TXT_MSG`, MyMesh.cpp:1167: `[3, 0, slot, timestamp (u32 le), text...]`.
    pub async fn send_channel_text(&mut self, slot: u8, timestamp: u32, text: &str) -> Result<()> {
        let mut c = vec![cmd::SEND_CHANNEL_TXT_MSG, 0, slot];
        c.extend_from_slice(&timestamp.to_le_bytes());
        c.extend_from_slice(text.as_bytes());
        if c.len() > MAX_FRAME_SIZE {
            return Err(Error::BadArg("text too long"));
        }
        self.request_ok(&c).await
    }

    /// `CMD_SEND_TRACE_PATH`, MyMesh.cpp:1804: `[36, tag, auth, flags, path hashes...]`, answered
    /// `RESP_CODE_SENT`. The trace comes back as `PUSH_CODE_TRACE_DATA` (an `Event::Other`).
    pub async fn send_trace(&mut self, tag: u32, auth: u32, flags: u8, path: &[u8]) -> Result<()> {
        if path.is_empty() {
            return Err(Error::BadArg("trace needs a path"));
        }
        let mut c = vec![cmd::SEND_TRACE_PATH];
        c.extend_from_slice(&tag.to_le_bytes());
        c.extend_from_slice(&auth.to_le_bytes());
        c.push(flags);
        c.extend_from_slice(path);
        if c.len() > MAX_FRAME_SIZE {
            return Err(Error::BadArg("trace path too long"));
        }
        self.request_code(&c, resp::SENT).await.map(|_| ())
    }

    /// `CMD_SYNC_NEXT_MESSAGE`, MyMesh.cpp:1406: the next queued message, or `None` when empty.
    pub async fn sync_next_message(&mut self) -> Result<Option<Event>> {
        let f = self.request(&[cmd::SYNC_NEXT_MESSAGE]).await?;
        if f[0] == resp::NO_MORE_MESSAGES {
            return Ok(None);
        }
        decode_event(&f).map(Some)
    }

    /// `CMD_GET_CHANNEL`, MyMesh.cpp:1743: `[31, slot]`; `ERR_CODE_NOT_FOUND` past the last slot.
    pub async fn get_channel(&mut self, slot: u8) -> Result<ChannelInfo> {
        let f = self
            .request_code(&[cmd::GET_CHANNEL, slot], resp::CHANNEL_INFO)
            .await?;
        if f.len() < 2 + 32 + 16 {
            return Err(Error::Malformed("channel info"));
        }
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&f[34..50]);
        Ok(ChannelInfo {
            slot: f[1],
            name: cstr(&f[2..34]),
            secret,
        })
    }

    /// `CMD_SET_CHANNEL`, MyMesh.cpp:1758-1770: `[32, slot, name[32], secret[16]]`.
    pub async fn set_channel(&mut self, slot: u8, name: &str, secret: [u8; 16]) -> Result<()> {
        if name.len() > 31 || name.contains('\0') {
            return Err(Error::BadArg("channel name over 31 bytes or contains NUL"));
        }
        let mut c = vec![0u8; 2 + 32 + 16];
        c[0] = cmd::SET_CHANNEL;
        c[1] = slot;
        c[2..2 + name.len()].copy_from_slice(name.as_bytes());
        c[34..].copy_from_slice(&secret);
        self.request_ok(&c).await
    }

    /// `CMD_GET_DEVICE_TIME`, MyMesh.cpp:1272: seconds since the epoch.
    pub async fn get_time(&mut self) -> Result<u32> {
        let f = self
            .request_code(&[cmd::GET_DEVICE_TIME], resp::CURR_TIME)
            .await?;
        if f.len() < 5 {
            return Err(Error::Malformed("time"));
        }
        Ok(u32le(&f[1..5]))
    }

    /// `CMD_SET_DEVICE_TIME`, MyMesh.cpp:1278. The firmware refuses to move the clock back.
    pub async fn set_time(&mut self, secs: u32) -> Result<()> {
        let mut c = vec![cmd::SET_DEVICE_TIME];
        c.extend_from_slice(&secs.to_le_bytes());
        self.request_ok(&c).await
    }

    /// `CMD_SET_RADIO_PARAMS`, MyMesh.cpp:1415-1449: frequency in kHz, bandwidth in Hz.
    /// Ranges are the firmware's: 150000-2500000 kHz, 7000-500000 Hz, SF 5-12, CR 5-8.
    ///
    /// The command carries a client-repeat byte (:1425-1438) and the firmware saves it, so
    /// omitting it would turn repeat off. `repeat: None` keeps the radio's current setting:
    /// the value seen by the last `device_query`, or a fresh `device_query(3)` if there was
    /// none. A radio too old to report it (before firmware 9) gets no repeat byte.
    pub async fn set_radio_params(
        &mut self,
        freq_khz: u32,
        bw_hz: u32,
        sf: u8,
        cr: u8,
        repeat: Option<bool>,
    ) -> Result<()> {
        if !(150_000..=2_500_000).contains(&freq_khz)
            || !(7_000..=500_000).contains(&bw_hz)
            || !(5..=12).contains(&sf)
            || !(5..=8).contains(&cr)
        {
            return Err(Error::BadArg("radio params out of range"));
        }
        let repeat = match repeat {
            Some(r) => Some(r),
            None => {
                if self.repeat.is_none() {
                    self.device_query(3).await?;
                }
                self.repeat
            }
        };
        let mut c = vec![cmd::SET_RADIO_PARAMS];
        c.extend_from_slice(&freq_khz.to_le_bytes());
        c.extend_from_slice(&bw_hz.to_le_bytes());
        c.push(sf);
        c.push(cr);
        if let Some(r) = repeat {
            c.push(r as u8);
        }
        self.request_ok(&c).await
    }

    /// `CMD_SET_RADIO_TX_POWER`, MyMesh.cpp:1451. The firmware also caps at the board maximum.
    pub async fn set_tx_power(&mut self, dbm: i8) -> Result<()> {
        if dbm < -9 {
            return Err(Error::BadArg("tx power below -9 dBm"));
        }
        self.request_ok(&[cmd::SET_RADIO_TX_POWER, dbm as u8]).await
    }

    /// `CMD_SET_TUNING_PARAMS`, MyMesh.cpp:1461: both values in thousandths.
    pub async fn set_tuning(&mut self, t: Tuning) -> Result<()> {
        let mut c = vec![cmd::SET_TUNING_PARAMS];
        c.extend_from_slice(&t.rx_delay_base_milli.to_le_bytes());
        c.extend_from_slice(&t.airtime_factor_milli.to_le_bytes());
        self.request_ok(&c).await
    }

    /// `CMD_GET_TUNING_PARAMS`, MyMesh.cpp:1472.
    pub async fn get_tuning(&mut self) -> Result<Tuning> {
        let f = self
            .request_code(&[cmd::GET_TUNING_PARAMS], resp::TUNING_PARAMS)
            .await?;
        if f.len() < 9 {
            return Err(Error::Malformed("tuning"));
        }
        Ok(Tuning {
            rx_delay_base_milli: u32le(&f[1..5]),
            airtime_factor_milli: u32le(&f[5..9]),
        })
    }

    /// Next push or unsolicited frame, from the queue first, then the wire. Cancel-safe.
    pub async fn next_event(&mut self) -> Result<Event> {
        self.check()?;
        if let Some(e) = self.events.pop_front() {
            return Ok(e);
        }
        let f = self.read_frame().await?;
        decode_event(&f)
    }
}

fn parse_self_info(f: &[u8]) -> Result<SelfInfo> {
    // 58 fixed bytes, then the name.
    if f.len() < 58 {
        return Err(Error::Malformed("self info"));
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&f[4..36]);
    Ok(SelfInfo {
        adv_type: f[1],
        tx_power_dbm: f[2] as i8,
        max_tx_power_dbm: f[3] as i8,
        public_key,
        lat_micro: u32le(&f[36..40]) as i32,
        lon_micro: u32le(&f[40..44]) as i32,
        multi_acks: f[44],
        advert_loc_policy: f[45],
        telemetry_modes: f[46],
        manual_add_contacts: f[47],
        freq_khz: u32le(&f[48..52]),
        bw_hz: u32le(&f[52..56]),
        sf: f[56],
        cr: f[57],
        name: String::from_utf8_lossy(&f[58..]).into_owned(),
    })
}

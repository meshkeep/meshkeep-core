//! Byte strings below are written by hand from MyMesh.cpp at a2921870, not produced by the code under test.

use meshkeep_companion::*;

fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn self_info_frame() -> Vec<u8> {
    let mut f = vec![5, 1, 20, 22]; // code, adv type chat, tx 20 dBm, max 22
    f.extend((0..32).map(|i| 0xA0 + i as u8)); // public key
    f.extend(51_500_000i32.to_le_bytes()); // lat
    f.extend((-100_000i32).to_le_bytes()); // lon
    f.extend([2, 0, 0, 0]); // multi_acks, loc policy, telemetry, manual add
    f.extend(869_618u32.to_le_bytes()); // 869.618 MHz in kHz
    f.extend(62_500u32.to_le_bytes()); // 62.5 kHz in Hz
    f.extend([8, 5]); // sf, cr
    f.extend(b"depot");
    f
}

#[test]
fn self_info_powers_are_signed() {
    run(async {
        let mut frame = self_info_frame();
        frame[2] = 0xF7; // tx -9 dBm
        frame[3] = 0xF7; // max -9 dBm, as a bench build sends it
        let mut c = Companion::new(FakeRadio::with_frames(&[&frame]));
        let s = c.app_start("t").await.unwrap();
        assert_eq!((s.tx_power_dbm, s.max_tx_power_dbm), (-9, -9));
    });
}

#[test]
fn encode_frame_header() {
    assert_eq!(encode_frame(b'<', &[1, 2, 3]), vec![b'<', 3, 0, 1, 2, 3]);
    let big = vec![0u8; 300];
    assert_eq!(&encode_frame(b'>', &big)[..3], &[b'>', 0x2c, 0x01]);
}

#[test]
fn commands_encode_as_upstream() {
    run(async {
        let ok = [0u8];
        let mut radio = FakeRadio::new();
        for _ in 0..8 {
            radio.push_frame(&ok);
        }
        let mut c = Companion::new(radio);
        let mut secret = [0u8; 16];
        secret[0] = 0xAB;
        secret[15] = 0xCD;
        c.set_channel(1, "ops", secret).await.unwrap();
        c.set_time(0x01020304).await.unwrap();
        c.set_radio_params(869_618, 62_500, 8, 5, Some(true))
            .await
            .unwrap();
        c.set_tx_power(-3).await.unwrap();
        c.set_tuning(Tuning {
            rx_delay_base_milli: 1500,
            airtime_factor_milli: 2000,
        })
        .await
        .unwrap();
        c.send_raw(&[0x11, 0x22, 0x33]).await.unwrap();
        c.send_raw_priority(5, &[0x44, 0x55]).await.unwrap();
        let sent = c.into_transport().sent;

        // CMD_SET_CHANNEL: [32, slot, name[32], secret[16]] (MyMesh.cpp:1758)
        let mut want = vec![32, 1];
        want.extend(b"ops");
        want.extend([0u8; 29]);
        want.extend(secret);
        assert_eq!(sent[0], want);
        // CMD_SET_DEVICE_TIME (MyMesh.cpp:1278)
        assert_eq!(sent[1], vec![6, 4, 3, 2, 1]);
        // CMD_SET_RADIO_PARAMS: 869618 = 0x000D44F2, 62500 = 0x0000F424 (MyMesh.cpp:1415)
        assert_eq!(
            sent[2],
            vec![11, 0xF2, 0x44, 0x0D, 0, 0x24, 0xF4, 0, 0, 8, 5, 1]
        );
        // CMD_SET_RADIO_TX_POWER (MyMesh.cpp:1451)
        assert_eq!(sent[3], vec![12, 0xFD]);
        // CMD_SET_TUNING_PARAMS: 1500, 2000 (MyMesh.cpp:1461)
        assert_eq!(sent[4], vec![21, 0xDC, 5, 0, 0, 0xD0, 7, 0, 0]);
        // CMD_SEND_RAW_PACKET: [65, priority, raw...] (MyMesh.cpp:2036)
        assert_eq!(sent[5], vec![65, 0, 0x11, 0x22, 0x33]);
        assert_eq!(sent[6], vec![65, 5, 0x44, 0x55]);
    });
}

#[test]
fn query_commands_encode_and_decode() {
    run(async {
        let mut dev = vec![13, 11, 50, 8, 0, 0, 0, 0];
        let mut date = b"1 Dec 2026".to_vec();
        date.resize(12, 0);
        dev.extend(date);
        let mut maker = b"Heltec".to_vec();
        maker.resize(40, 0);
        dev.extend(maker);
        let mut ver = b"v1.14.1".to_vec();
        ver.resize(20, 0);
        dev.extend(ver);
        dev.extend([1, 2]);

        let mut chan = vec![18, 3];
        let mut name = b"event".to_vec();
        name.resize(32, 0);
        chan.extend(name);
        chan.extend([7u8; 16]);

        let radio = FakeRadio::with_frames(&[
            &dev,
            &self_info_frame(),
            &[9, 0x78, 0x56, 0x34, 0x12],
            &chan,
            &[23, 0xDC, 5, 0, 0, 0xD0, 7, 0, 0],
        ]);
        let mut c = Companion::new(radio);
        let d = c.device_query(3).await.unwrap();
        assert_eq!(d.firmware_ver, 11);
        assert_eq!(d.max_channels, 8);
        assert_eq!(d.build_date, "1 Dec 2026");
        assert_eq!(d.manufacturer, "Heltec");
        assert_eq!(d.version, "v1.14.1");
        assert_eq!(d.repeat_enabled, Some(true));
        assert_eq!(d.path_hash_mode, Some(2));

        let s = c.app_start("t").await.unwrap();
        assert_eq!(s.tx_power_dbm, 20);
        assert_eq!(s.public_key[0], 0xA0);
        assert_eq!(s.lat_micro, 51_500_000);
        assert_eq!(s.lon_micro, -100_000);
        assert_eq!((s.freq_khz, s.bw_hz, s.sf, s.cr), (869_618, 62_500, 8, 5));
        assert_eq!(s.name, "depot");

        assert_eq!(c.get_time().await.unwrap(), 0x12345678);
        let ch = c.get_channel(3).await.unwrap();
        assert_eq!(
            (ch.slot, ch.name.as_str(), ch.secret),
            (3, "event", [7u8; 16])
        );
        let t = c.get_tuning().await.unwrap();
        assert_eq!(
            (t.rx_delay_base_milli, t.airtime_factor_milli),
            (1500, 2000)
        );

        let sent = c.into_transport().sent;
        assert_eq!(sent[0], vec![22, 3]);
        assert_eq!(sent[1], vec![1, 1, 0, 0, 0, 0, 0, 0, b't']);
        assert_eq!(sent[2], vec![5]);
        assert_eq!(sent[3], vec![31, 3]);
        assert_eq!(sent[4], vec![43]);
    });
}

#[test]
fn pushes_decode() {
    run(async {
        let radio = FakeRadio::with_frames(&[
            &[0x88, 22, 0xB0, 1, 2, 3], // snr 22/4 dB, rssi -80
            &[0x84, 8, 0xC0, 0xFF, 9, 8],
            &[0x83],
            &[0x8E, 5, 6], // not one we model
        ]);
        let mut c = Companion::new(radio);
        assert_eq!(
            c.next_event().await.unwrap(),
            Event::RxLog {
                snr: 22,
                rssi: -80,
                raw: vec![1, 2, 3]
            }
        );
        assert_eq!(
            c.next_event().await.unwrap(),
            Event::RawData {
                snr: 8,
                rssi: -64,
                payload: vec![9, 8]
            }
        );
        assert_eq!(c.next_event().await.unwrap(), Event::MessagesWaiting);
        assert_eq!(
            c.next_event().await.unwrap(),
            Event::Other(0x8E, vec![5, 6])
        );
        assert!(matches!(c.next_event().await, Err(Error::Closed)));
    });
}

#[test]
fn sync_returns_channel_data_then_none() {
    run(async {
        // [27, snr, 0, 0, idx, path_len, type lo, type hi, len, data...] (MyMesh.cpp:597-611)
        let radio = FakeRadio::with_frames(&[
            &[27, 0xF8, 0, 0, 2, 0xFF, 0x34, 0x12, 3, 7, 8, 9],
            &[27, 4, 0, 0, 1, 3, 1, 0, 0],
            &[8, 0, 1, 0, 0, 0, 0, 0, b'h', b'i'], // text message: left to the caller
            &[10],
        ]);
        let mut c = Companion::new(radio);
        assert_eq!(
            c.sync_next_message().await.unwrap(),
            Some(Event::ChannelData {
                snr: -8,
                channel_idx: 2,
                path_len: None,
                data_type: 0x1234,
                data: vec![7, 8, 9]
            })
        );
        assert_eq!(
            c.sync_next_message().await.unwrap(),
            Some(Event::ChannelData {
                snr: 4,
                channel_idx: 1,
                path_len: Some(3),
                data_type: 1,
                data: vec![]
            })
        );
        assert!(matches!(
            c.sync_next_message().await.unwrap(),
            Some(Event::Other(8, _))
        ));
        assert_eq!(c.sync_next_message().await.unwrap(), None);
    });
}

#[test]
fn send_raw_length_limits() {
    run(async {
        let mut c = Companion::new(FakeRadio::with_frames(&[&[0]]));
        assert!(matches!(c.send_raw(&[0u8; 175]).await, Err(Error::TooLong)));
        assert!(matches!(c.send_raw(&[0u8; 1]).await, Err(Error::BadArg(_))));
        c.send_raw(&[0u8; 174]).await.unwrap();
        let sent = c.into_transport().sent;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].len(), 176);
    });
}

#[test]
fn oversize_received_frame_is_rejected() {
    run(async {
        let ok = vec![0x88; 176];
        let big = vec![0x88; 177];
        let mut c = Companion::new(FakeRadio::with_frames(&[&ok, &big]));
        assert!(c.next_event().await.is_ok());
        assert!(matches!(
            c.next_event().await,
            Err(Error::FrameTooLong(177))
        ));
    });
}

#[test]
fn radio_error_and_unexpected_codes() {
    run(async {
        let mut c = Companion::new(FakeRadio::with_frames(&[&[1, 6], &[9, 0, 0, 0, 0]]));
        // ERR_CODE_ILLEGAL_ARG = 6 (MyMesh.cpp:140)
        assert!(matches!(c.set_time(1).await, Err(Error::Radio(6))));
        assert!(matches!(c.set_time(1).await, Err(Error::Unexpected(9))));
    });
}

#[test]
fn argument_validation() {
    run(async {
        let mut c = Companion::new(FakeRadio::new());
        assert!(c.set_channel(0, &"x".repeat(32), [0; 16]).await.is_err());
        assert!(
            c.set_radio_params(100_000, 62_500, 8, 5, None)
                .await
                .is_err()
        );
        assert!(
            c.set_radio_params(869_618, 62_500, 13, 5, None)
                .await
                .is_err()
        );
        assert!(
            c.set_radio_params(869_618, 62_500, 8, 9, None)
                .await
                .is_err()
        );
        assert!(c.set_tx_power(-10).await.is_err());
        assert!(c.into_transport().sent.is_empty());
    });
}

#[test]
fn scripted_session() {
    run(async {
        let radio = FakeRadio::with_frames(&[
            &self_info_frame(),
            &[0x88, 20, 0xB4, 0xAA, 0xBB], // pushed between command and answer
            &[0],                          // OK for send_raw
            &[0x88, 16, 0xB0, 0xCC],
            &[0x88, 12, 0xAC, 0xDD, 0xEE],
        ]);
        let mut c = Companion::new(radio);
        let info = c.self_info("t").await.unwrap();
        assert_eq!(info.name, "depot");
        c.send_raw(&[1, 2, 3, 4]).await.unwrap();
        assert_eq!(
            c.next_event().await.unwrap(),
            Event::RxLog {
                snr: 20,
                rssi: -76,
                raw: vec![0xAA, 0xBB]
            }
        );
        assert_eq!(
            c.next_event().await.unwrap(),
            Event::RxLog {
                snr: 16,
                rssi: -80,
                raw: vec![0xCC]
            }
        );
        assert_eq!(
            c.next_event().await.unwrap(),
            Event::RxLog {
                snr: 12,
                rssi: -84,
                raw: vec![0xDD, 0xEE]
            }
        );
        let sent = c.into_transport().sent;
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1], vec![65, 0, 1, 2, 3, 4]);
    });
}

#[test]
fn stream_transport_frames_both_ways() {
    run(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(4096);
        let mut t = StreamTransport::new(a);
        // The radio side sends noise, a zero-length frame, then a real frame, then an oversize frame.
        let mut wire = vec![0x00, 0xFF, b'>', 0, 0];
        wire.extend(encode_frame(b'>', &[0x83]));
        wire.extend(encode_frame(b'>', &[0x88; 200]));
        b.write_all(&wire).await.unwrap();
        assert_eq!(t.recv().await.unwrap(), vec![0x83]);
        assert_eq!(t.recv().await.unwrap().len(), 200); // client layer rejects it, stream stays in sync
        t.send(&[5]).await.unwrap();
        let mut got = [0u8; 4];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(got, [b'<', 1, 0, 5]);
        drop(b);
        assert!(t.recv().await.is_err());
    });
}

/// Stand-in for a timer: a deadline the test has already reached. `biased` polls the
/// operation first, so it runs to its first wait and is then cancelled.
macro_rules! cancel_after_first_wait {
    ($fut:expr) => {
        tokio::select! {
            biased;
            r = $fut => Some(r),
            _ = std::future::ready(()) => None,
        }
    };
}

#[test]
fn recv_cancelled_mid_frame_loses_nothing() {
    run(async {
        use tokio::io::AsyncWriteExt;
        let (a, mut b) = tokio::io::duplex(4096);
        let mut t = StreamTransport::new(a);
        b.write_all(&[b'>', 4, 0, 0x88, 0x14]).await.unwrap();
        assert!(cancel_after_first_wait!(t.recv()).is_none());
        // Tail of the rx log frame, which contains the marker byte, then a whole frame.
        b.write_all(&[b'>', 0xAA]).await.unwrap();
        b.write_all(&encode_frame(b'>', &[0x83])).await.unwrap();
        assert_eq!(t.recv().await.unwrap(), vec![0x88, 0x14, b'>', 0xAA]);
        assert_eq!(t.recv().await.unwrap(), vec![0x83]);
    });
}

#[test]
fn implausible_length_resyncs() {
    run(async {
        use tokio::io::AsyncWriteExt;
        let (a, mut b) = tokio::io::duplex(4096);
        let mut t = StreamTransport::new(a);
        b.write_all(&[b'>', 0xFF, 0xFF]).await.unwrap();
        b.write_all(&encode_frame(b'>', &[0x83])).await.unwrap();
        assert_eq!(t.recv().await.unwrap(), vec![0x83]);
    });
}

fn stalled(send: SendStall, recv_stall: bool) -> Companion<FakeRadio> {
    let mut radio = FakeRadio::new();
    radio.stall_when_empty(recv_stall);
    radio.stall_send(send);
    Companion::new(radio)
}

/// After a poisoning, every call errors, and a fresh connection works.
async fn assert_poisoned_then_fresh_works(mut c: Companion<FakeRadio>) {
    assert!(c.is_poisoned());
    assert!(matches!(c.get_time().await, Err(Error::Poisoned)));
    assert!(matches!(c.set_time(1).await, Err(Error::Poisoned)));
    assert!(matches!(c.sync_next_message().await, Err(Error::Poisoned)));
    assert!(matches!(c.next_event().await, Err(Error::Poisoned)));
    // Nothing further was written on the poisoned connection.
    let mut fresh = Companion::new(FakeRadio::with_frames(&[&[9, 5, 0, 0, 0]]));
    assert_eq!(fresh.get_time().await.unwrap(), 5);
}

#[test]
fn cancel_during_send_poisons() {
    run(async {
        let mut c = stalled(SendStall::BeforeWrite, false);
        assert!(cancel_after_first_wait!(c.set_time(1)).is_none());
        assert!(c.transport_mut().sent.is_empty());
        assert_poisoned_then_fresh_works(c).await;
    });
}

#[test]
fn cancel_during_flush_poisons() {
    run(async {
        let mut c = stalled(SendStall::AtFlush, false);
        assert!(cancel_after_first_wait!(c.set_time(1)).is_none());
        assert_eq!(c.transport_mut().sent.len(), 1);
        assert_poisoned_then_fresh_works(c).await;
        // a late answer on the old connection can no longer be taken for another command's
    });
}

#[test]
fn cancel_while_awaiting_answer_poisons() {
    run(async {
        let mut c = stalled(SendStall::None, true);
        assert!(cancel_after_first_wait!(c.set_time(1)).is_none());
        c.transport_mut().push_frame(&[0]); // the late answer
        assert_poisoned_then_fresh_works(c).await;
    });
}

#[test]
fn deadline_expiry_poisons_on_fake_clock() {
    run(async {
        let clock = FakeClock::new();
        let mut radio = FakeRadio::new();
        radio.stall_when_empty(true);
        let mut c = Companion::with_clock(radio, clock.clone(), Some(100));
        // The command runs first, then the driver moves the clock past the deadline.
        let (r, _) = tokio::join!(c.set_time(1), async { clock.advance(100) });
        assert!(matches!(r, Err(Error::TimedOut)));
        assert_eq!(clock.now_ms(), 100);
        assert!(c.is_poisoned());
        assert!(matches!(c.get_time().await, Err(Error::Poisoned)));
        assert_eq!(c.transport_mut().sent.len(), 1);
    });
}

#[test]
fn answer_before_deadline_does_not_poison() {
    run(async {
        let clock = FakeClock::new();
        let mut c =
            Companion::with_clock(FakeRadio::with_frames(&[&[0], &[1, 6]]), clock, Some(100));
        c.set_time(1).await.unwrap();
        // A radio error reply is a complete exchange.
        assert!(matches!(c.set_time(1).await, Err(Error::Radio(6))));
        assert!(!c.is_poisoned());
    });
}

#[test]
fn receive_cancel_does_not_poison() {
    run(async {
        let mut c = stalled(SendStall::None, true);
        assert!(cancel_after_first_wait!(c.next_event()).is_none());
        assert!(!c.is_poisoned());
        c.transport_mut().push_frame(&[0x83]);
        assert_eq!(c.next_event().await.unwrap(), Event::MessagesWaiting);
    });
}

#[test]
fn resync_discards_stale_frames_until_quiet() {
    run(async {
        let clock = FakeClock::new();
        let mut radio = FakeRadio::with_frames(&[&[0], &[0x83]]); // stale answer and push
        radio.stall_when_empty(true);
        let mut c = Companion::with_clock(radio, clock.clone(), Some(100));
        let (r, _) = tokio::join!(c.resync(50), async { clock.advance(50) });
        r.unwrap();
        assert_eq!(c.transport_mut().resyncs, 1);
        assert!(!c.is_poisoned());
        c.transport_mut().push_frame(&[9, 7, 0, 0, 0]);
        assert_eq!(c.get_time().await.unwrap(), 7);
    });
}

#[test]
fn oversize_frame_during_command_does_not_end_it() {
    run(async {
        let big = vec![0x88; 200];
        let mut c = Companion::new(FakeRadio::with_frames(&[&big, &[0x88], &[0]]));
        c.set_time(1).await.unwrap();
        assert_eq!(c.next_event().await.unwrap(), Event::Other(0x88, vec![]));
    });
}

#[test]
fn set_radio_params_keeps_current_repeat() {
    run(async {
        let mut dev = vec![13, 11, 50, 8, 0, 0, 0, 0];
        dev.resize(80, 0);
        dev.extend([1, 2]);
        let mut c = Companion::new(FakeRadio::with_frames(&[&dev, &[0], &[0]]));
        c.set_radio_params(869_618, 62_500, 8, 5, None)
            .await
            .unwrap();
        c.set_radio_params(869_618, 62_500, 8, 5, Some(false))
            .await
            .unwrap();
        let sent = c.into_transport().sent;
        assert_eq!(sent[0], vec![22, 3]);
        assert_eq!(*sent[1].last().unwrap(), 1);
        assert_eq!(*sent[2].last().unwrap(), 0);
        assert_eq!(sent[2].len(), 12);
    });
}

/// The firmware's serial frame parser (ArduinoSerialInterface.cpp:44-70, a2921870), written by
/// hand. Collects every frame it would hand to the command handler.
#[derive(Default)]
struct FirmwareParser {
    state: u8, // 0 idle, 1 header found, 2 length low found, 3 in payload
    len: usize,
    buf: Vec<u8>,
    executed: Vec<Vec<u8>>,
}

impl FirmwareParser {
    fn feed(&mut self, bytes: &[u8]) {
        for &c in bytes {
            match self.state {
                0 => {
                    if c == b'<' {
                        self.state = 1;
                    }
                }
                1 => {
                    self.len = c as usize;
                    self.state = 2;
                }
                2 => {
                    self.len |= (c as usize) << 8;
                    self.buf.clear();
                    self.state = if self.len > 0 { 3 } else { 0 };
                }
                _ => {
                    self.buf.push(c);
                    if self.buf.len() >= self.len {
                        self.executed.push(std::mem::take(&mut self.buf));
                        self.state = 0;
                    }
                }
            }
        }
    }
}

#[test]
fn resync_pad_bytes() {
    assert_eq!(RESYNC_PAD.len(), 179);
    assert!(RESYNC_PAD.iter().all(|&b| b == 0));
}

#[test]
fn resync_pad_leaves_the_parser_idle() {
    let clean = encode_frame(FRAME_TO_RADIO, &[22, 3]);
    for payload_len in [1usize, 8, 100, 176] {
        let payload: Vec<u8> = std::iter::once(65u8)
            .chain((1..payload_len).map(|i| i as u8))
            .collect();
        let wire = encode_frame(FRAME_TO_RADIO, &payload);
        for cut in 0..wire.len() {
            let mut fw = FirmwareParser::default();
            fw.feed(&wire[..cut]);
            fw.feed(&RESYNC_PAD);
            assert_eq!(fw.state, 0, "len {payload_len} cut {cut}: parser not idle");
            // Cut before the payload: only command code 0 can run, which the firmware refuses.
            if cut <= 3 {
                for e in &fw.executed {
                    assert_eq!(e[0], 0, "len {payload_len} cut {cut}");
                }
            }
            fw.executed.clear();
            fw.feed(&clean);
            assert_eq!(
                fw.executed,
                vec![vec![22, 3]],
                "len {payload_len} cut {cut}"
            );
        }
    }
}

/// A transport that accepts a fixed number of bytes, then refuses to complete a write.
struct LimitedWriter {
    zero_when_full: bool,
    sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    room: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl tokio::io::AsyncWrite for LimitedWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::sync::atomic::Ordering::SeqCst;
        let room = self.room.load(SeqCst);
        if room == 0 {
            if self.zero_when_full {
                // Fail promptly even if a future implementation loops on
                // Ok(0). Only the first full write gets that result.
                self.room.store(usize::MAX, SeqCst);
                return std::task::Poll::Ready(Ok(0));
            }
            return std::task::Poll::Pending;
        }
        let n = buf.len().min(room);
        self.room.store(room - n, SeqCst);
        self.sink.lock().unwrap().extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for LimitedWriter {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

#[test]
fn cancelled_send_is_completed_by_resync() {
    run(async {
        // CMD_SET_DEVICE_TIME 0x01020304: [6, 4, 3, 2, 1]
        let payload = [6u8, 4, 3, 2, 1];
        let wire = encode_frame(FRAME_TO_RADIO, &payload);
        for cut in 1..wire.len() {
            let sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let room = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(cut));
            let mut t = StreamTransport::new_serial(LimitedWriter {
                zero_when_full: false,
                sink: sink.clone(),
                room: room.clone(),
            });
            assert!(cancel_after_first_wait!(t.send(&payload)).is_none());
            // The pending write is dropped; give the port room for the resync.
            room.store(1000, std::sync::atomic::Ordering::SeqCst);
            t.resync().await.unwrap();
            let got = sink.lock().unwrap().clone();
            let mut fw = FirmwareParser::default();
            fw.feed(&got);
            assert_eq!(fw.executed, vec![payload.to_vec()], "cut {cut}");
            assert_eq!(fw.state, 0, "cut {cut}");
        }
    });
}

#[test]
fn serial_resync_writes_the_pad_and_tcp_writes_nothing() {
    use tokio::io::AsyncReadExt;
    run(async {
        let (a, mut b) = tokio::io::duplex(1024);
        let mut t = StreamTransport::new_serial(a);
        t.resync().await.unwrap();
        drop(t);
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, RESYNC_PAD.to_vec());

        let (a, mut b) = tokio::io::duplex(1024);
        let mut t = StreamTransport::new(a);
        assert!(!t.resync_recovers_poison());
        t.resync().await.unwrap();
        drop(t);
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
    });
}

#[test]
fn tcp_resync_does_not_clear_poison() {
    run(async {
        let mut radio = FakeRadio::new();
        radio.tcp_like(true);
        radio.stall_send(SendStall::AtFlush);
        let mut c = Companion::new(radio);
        assert!(cancel_after_first_wait!(c.get_time()).is_none());
        assert!(c.is_poisoned());
        assert!(matches!(c.resync(50).await, Err(Error::Poisoned)));
        assert!(c.is_poisoned());
        assert_eq!(c.transport_mut().resyncs, 0);
        // A fresh, unpoisoned TCP connection may still resync.
        let clock = FakeClock::new();
        let mut radio = FakeRadio::new();
        radio.tcp_like(true);
        radio.stall_when_empty(true);
        let mut fresh = Companion::with_clock(radio, clock.clone(), Some(100));
        let (r, _) = tokio::join!(fresh.resync(50), async { clock.advance(50) });
        r.unwrap();
        assert_eq!(fresh.transport_mut().resyncs, 1);
    });
}

#[test]
fn unexpected_code_from_request_code_poisons() {
    run(async {
        // device_query expects code 13 and gets OK (0).
        let mut c = Companion::new(FakeRadio::with_frames(&[&[0]]));
        assert!(matches!(c.device_query(3).await, Err(Error::Unexpected(0))));
        assert!(c.is_poisoned());
        assert!(matches!(c.get_time().await, Err(Error::Poisoned)));
        // A radio error reply still does not poison.
        let mut c = Companion::new(FakeRadio::with_frames(&[&[1, 2]]));
        assert!(matches!(c.device_query(3).await, Err(Error::Radio(2))));
        assert!(!c.is_poisoned());
    });
}

#[test]
fn resync_drops_a_frame_that_never_started() {
    run(async {
        let sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let room = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut t = StreamTransport::new_serial(LimitedWriter {
            zero_when_full: false,
            sink: sink.clone(),
            room: room.clone(),
        });
        assert!(cancel_after_first_wait!(t.send(&[6, 4, 3, 2, 1])).is_none());
        room.store(1000, std::sync::atomic::Ordering::SeqCst);
        t.resync().await.unwrap();
        assert_eq!(*sink.lock().unwrap(), RESYNC_PAD.to_vec());
    });
}

#[test]
fn interrupted_recovery_keeps_the_rest_of_the_same_command() {
    run(async {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering::SeqCst},
        };
        let mut payload = vec![codes::cmd::SEND_RAW_PACKET, 0];
        payload.extend((1..=MAX_RAW_PACKET).map(|n| n as u8));
        let wire = encode_frame(FRAME_TO_RADIO, &payload);
        for sent in 1..wire.len() {
            for resumed in 0..=wire.len() - sent {
                let sink = Arc::new(Mutex::new(Vec::new()));
                let room = Arc::new(AtomicUsize::new(sent));
                let mut stream = StreamTransport::new_serial(LimitedWriter {
                    zero_when_full: false,
                    sink: sink.clone(),
                    room: room.clone(),
                });
                assert!(cancel_after_first_wait!(stream.send(&payload)).is_none());
                room.store(resumed, SeqCst);
                assert!(cancel_after_first_wait!(stream.resync()).is_none());
                room.store(1000, SeqCst);
                stream.resync().await.unwrap();
                let got = sink.lock().unwrap();
                assert!(
                    got.starts_with(&wire),
                    "changed command at {sent} + {resumed}"
                );
                let mut parser = FirmwareParser::default();
                parser.feed(&got);
                assert_eq!(parser.executed.as_slice(), std::slice::from_ref(&payload));
                assert_eq!(parser.state, 0);
            }
        }
    });
}

#[test]
fn interrupted_startup_recovery_blocks_commands_until_the_quiet_interval() {
    run(async {
        let clock = FakeClock::new();
        let mut radio = FakeRadio::new();
        radio.stall_when_empty(true);
        let mut client = Companion::with_clock(radio, clock.clone(), None);
        assert!(cancel_after_first_wait!(client.resync(50)).is_none());
        assert!(client.is_poisoned());
        assert!(matches!(client.get_time().await, Err(Error::Poisoned)));
        let (result, _) = tokio::join!(client.resync(50), async { clock.advance(50) });
        result.unwrap();
        assert!(!client.is_poisoned());
        client.transport_mut().push_frame(&[9, 1, 0, 0, 0]);
        assert_eq!(client.get_time().await.unwrap(), 1);
    });
}

#[test]
fn a_zero_write_stops_send_and_recovery_without_losing_the_tail() {
    run(async {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering::SeqCst},
        };
        let sink = Arc::new(Mutex::new(Vec::new()));
        let room = Arc::new(AtomicUsize::new(4));
        let mut stream = StreamTransport::new_serial(LimitedWriter {
            zero_when_full: true,
            sink: sink.clone(),
            room: room.clone(),
        });
        let payload = [6u8, 4, 3, 2, 1];
        assert_eq!(
            stream.send(&payload).await.unwrap_err().kind(),
            std::io::ErrorKind::WriteZero
        );
        room.store(1, SeqCst);
        assert_eq!(
            stream.resync().await.unwrap_err().kind(),
            std::io::ErrorKind::WriteZero
        );
        room.store(1000, SeqCst);
        stream.resync().await.unwrap();
        let mut parser = FirmwareParser::default();
        parser.feed(&sink.lock().unwrap());
        assert_eq!(parser.executed, [payload.to_vec()]);
        assert_eq!(parser.state, 0);
    });
}

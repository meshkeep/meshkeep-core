//! Server tests on a fake clock, a fixed-seed RNG and a fake node.

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;

use rand_core::{CryptoRng, RngCore};

use super::journal::{JournalStore, MIN_SIZE as MIN_SIZE_CONST};
use super::*;
use crate::depot::record::DepotChannelRecord;
use crate::keys::{ChannelSecret, DepotChannelKeys, MemberKeys};
use crate::types::Path;

struct Xorshift(u64);

impl RngCore for Xorshift {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Xorshift {}

/// A node that holds depot channel records by depot ID, by the provisioning
/// rules' simplest form.
#[derive(Default)]
struct Fake {
    chans: Vec<Vec<u8>>,
    status: StatusInfo,
    member_calls: Vec<(u8, Vec<u8>)>,
    commands: Vec<Vec<u8>>,
    clock_changes: Vec<Now>,
    member_err: Option<i32>,
    command_err: Option<i32>,
}

impl Backend for Fake {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            abi_version: 3,
            capabilities: 0,
            command_version: 0x81,
            event_version: 0x81,
            roles: 0,
            faults: 0,
            clock: 0,
            journal_id: 0x0403_0201,
            first_sequence: 5,
            next_sequence: 9,
        }
    }
    fn status(&self) -> StatusInfo {
        self.status
    }
    fn depot_info(&self) -> DepotInfo {
        DepotInfo {
            channels: self.chans.len() as u8,
            store_state: 0,
            store_bytes: 0x1000,
            store_used: 0x20,
            running_s: 7,
            faults: 0,
        }
    }
    fn configure(&mut self, _now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        match kind {
            CFG_DEPOT_CHANNEL => {
                DepotChannelRecord::from_bytes(bytes).map_err(|_| -5)?;
                let n = self.chans.len();
                match self.chans.iter_mut().find(|c| c[1..5] == bytes[1..5]) {
                    Some(c) => *c = bytes.to_vec(),
                    None if n >= 9 => return Err(-8),
                    None => self.chans.push(bytes.to_vec()),
                }
                Ok(())
            }
            CFG_DEPOT_REMOVE if bytes.len() == 4 => {
                self.chans.retain(|c| c[1..5] != *bytes);
                Ok(())
            }
            _ => Err(-5),
        }
    }
    fn configure_member(&mut self, _now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        if let Some(e) = self.member_err {
            return Err(e);
        }
        self.member_calls.push((kind, bytes.to_vec()));
        Ok(())
    }
    fn command(&mut self, _now: Now, cmd: &[u8]) -> Result<(), i32> {
        if let Some(e) = self.command_err {
            return Err(e);
        }
        if crate::api::Command::decode(cmd).is_err() {
            return Err(-5);
        }
        self.commands.push(cmd.to_vec());
        Ok(())
    }
    fn clock_changed(&mut self, now: Now) {
        self.clock_changes.push(now);
    }
    fn depot_channel(&self, index: u8) -> Option<ChannelRead> {
        let c = self.chans.get(usize::from(index))?;
        Some(ChannelRead {
            hash: c[0],
            depot_id: [c[1], c[2], c[3], c[4]],
            epoch: 0xBEEF,
            held: 0,
            oldest_s: 0,
            path_count: c[85],
            digest: [1, 2, 3, 4],
        })
    }
    fn depot_announcements(&self, index: u8, out: &mut Vec<u8>) {
        if usize::from(index) < self.chans.len() {
            out.extend_from_slice(&[1, 10, 0, 0, 0, 0, 0, 1]);
        }
    }
}

const PW: &[u8] = b"correct horse";
const WRONG: &[u8] = b"wrong horse";

fn at(ms: Millis) -> Now {
    Now::new(ms, None)
}

struct H {
    s: Server,
    b: Fake,
    rng: Xorshift,
}

fn depot() -> H {
    H::new(Config {
        depot: true,
        espnow: true,
        member: false,
    })
}

impl H {
    fn new(cfg: Config) -> Self {
        let mut s = Server::new(cfg);
        s.start(at(0));
        Self {
            s,
            b: Fake::default(),
            rng: Xorshift(0x1905_eed0_0000_0190),
        }
    }

    fn rx(&mut self, t: Millis, client: u8, tr: Transport, frame: &[u8]) -> Rx {
        self.rx_at(at(t), client, tr, frame)
    }

    fn rx_at(&mut self, now: Now, client: u8, tr: Transport, frame: &[u8]) -> Rx {
        self.s
            .rx(now, tr, client, frame, &mut self.b, &mut self.rng)
    }

    /// Answers every record write `ok`; returns how many.
    fn persist(&mut self, t: Millis, ok: bool) -> usize {
        let mut n = 0;
        while self.s.poll_output().is_some() {
            self.s.persist_done(at(t), ok);
            n += 1;
            if !ok {
                break;
            }
        }
        n
    }

    /// Sends one frame, writes what it asks, and returns the reply.
    fn ask(&mut self, t: Millis, client: u8, tr: Transport, frame: &[u8]) -> Vec<u8> {
        self.ask_at(at(t), client, tr, frame)
    }

    fn ask_at(&mut self, now: Now, client: u8, tr: Transport, frame: &[u8]) -> Vec<u8> {
        assert_eq!(self.rx_at(now, client, tr, frame), Rx::Meshkeep);
        self.persist(now.mono, true);
        let r = self.s.poll().expect("a reply");
        assert_eq!(r.client, client);
        assert!(self.s.poll().is_none(), "one reply per frame");
        r.frame
    }

    fn status(&mut self, t: Millis, client: u8, tr: Transport, frame: &[u8]) -> u8 {
        let r = self.ask(t, client, tr, frame);
        r[3]
    }

    /// Sends every part of a chunked op; returns the last reply.
    fn chunked(&mut self, t: Millis, client: u8, tr: Transport, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut last = Vec::new();
        for (i, f) in frames.iter().enumerate() {
            last = self.ask(t, client, tr, f);
            if i + 1 < frames.len() {
                if last[3] != CONTINUE {
                    return last;
                }
                assert_eq!(last[4], i as u8);
            }
        }
        last
    }

    fn hello(&mut self, t: Millis, client: u8, tr: Transport, f: u8) {
        let r = self.ask(t, client, tr, &hello(1, f));
        assert_eq!(r[3], OK);
    }

    fn claim(&mut self, client: u8, tr: Transport) {
        self.hello(0, client, tr, 173);
        let r = self.chunked(0, client, tr, &chunks(OP_SET_PASSWORD, 2, PW, 173));
        assert_eq!(r[3], OK);
    }
}

fn cmd(op: u8, tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![CMD_MESHKEEP, op, tag];
    v.extend_from_slice(body);
    v
}

fn hello(tag: u8, f: u8) -> Vec<u8> {
    cmd(OP_HELLO, tag, &[b'M', b'K', 1, 0x81, f])
}

/// Splits `data` into parts of at most F - 5 bytes.
fn chunks(op: u8, tag: u8, data: &[u8], f: usize) -> Vec<Vec<u8>> {
    let parts: Vec<&[u8]> = data.chunks(f - 5).collect();
    parts
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let mut v = vec![CMD_MESHKEEP, op, tag, i as u8, parts.len() as u8];
            v.extend_from_slice(d);
            v
        })
        .collect()
}

fn configure(kind: u8, bytes: &[u8], tag: u8, f: usize) -> Vec<Vec<u8>> {
    let mut d = vec![kind];
    d.extend_from_slice(bytes);
    chunks(OP_CONFIGURE, tag, &d, f)
}

const D: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// A depot channel record with three 32-hop area paths: 185 bytes, so two
/// parts at F = 173.
fn record(d: [u8; 4]) -> Vec<u8> {
    let keys =
        DepotChannelKeys::for_depot(&MemberKeys::derive(&ChannelSecret([7; 16])), DepotId(d));
    let path = Path::from_wire(32, &[0xAB; 32]).unwrap();
    let r = DepotChannelRecord {
        keys,
        area_paths: vec![path.clone(), path.clone(), path],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(r.len(), 185);
    r
}

const ALL: [Transport; 4] = [
    Transport::Serial,
    Transport::Ble,
    Transport::OwnAp,
    Transport::Station,
];

#[test]
fn claim_and_add_byte_for_byte() {
    let mut h = depot();
    let t = Transport::Serial;
    let rec = record(D);

    // HELLO: magic, protocol 1, ABI 3, this crate's version, capabilities depot,
    // command and event version 0x81, max transfer 1024, roles depot, no
    // faults, clock unset, journal 0x04030201 from 5 to 9.
    let r = h.ask(0, 1, t, &[0xD0, 0x01, 0x10, b'M', b'K', 1, 0x81, 173]);
    let mut want = [
        0x50, 0x01, 0x10, 0x00, b'M', b'K', 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0,
        0, 0x81, 0x81, 0x00, 0x04, 0x02, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 9, 0, 0, 0,
    ];
    for (i, v) in CORE_VERSION_NUMBERS.iter().enumerate() {
        want[11 + 2 * i..13 + 2 * i].copy_from_slice(&v.to_le_bytes());
    }
    assert_eq!(r, want);

    // DEPOT_INFO: no password, locked, serial, 0 of 9 channels, running,
    // store 0x1000 bytes with 0x20 used, 7 s running, no faults, ESP-NOW
    // on, channel 1.
    let r = h.ask(0, 1, t, &[0xD0, 0x07, 0x11]);
    assert_eq!(
        r,
        [
            0x50, 0x07, 0x11, 0x00, 0, 0, 0, 0, 9, 0, 0x00, 0x10, 0, 0, 0x20, 0, 0, 0, 7, 0, 0, 0,
            0, 1, 1
        ]
    );

    // SET_PASSWORD in one part at F = 173.
    let mut f = vec![0xD0, 0x09, 0x12, 0, 1];
    f.extend_from_slice(PW);
    assert_eq!(h.ask(0, 1, t, &f), [0x50, 0x09, 0x12, 0x00]);

    // CONFIGURE 0/2 and 1/2: kind 1 and the record, 168 data bytes then 18.
    let mut p0 = vec![0xD0, 0x04, 0x13, 0, 2, 1];
    p0.extend_from_slice(&rec[..167]);
    assert_eq!(p0.len(), 173);
    assert_eq!(h.ask(0, 1, t, &p0), [0x50, 0x04, 0x13, 0x01, 0x00]);
    let mut p1 = vec![0xD0, 0x04, 0x13, 1, 2];
    p1.extend_from_slice(&rec[167..]);
    assert_eq!(h.ask(0, 1, t, &p1), [0x50, 0x04, 0x13, 0x00]);

    // DEPOT_CHANNEL 0: 1 channel, then hash, D, epoch, held, oldest, path
    // count, digest.
    let r = h.ask(0, 1, t, &[0xD0, 0x0A, 0x14, 0]);
    let mut want = vec![0x50, 0x0A, 0x14, 0x00, 1, rec[0]];
    want.extend_from_slice(&D);
    want.extend_from_slice(&[0xEF, 0xBE, 0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 4]);
    assert_eq!(r, want);
    assert_eq!(r.len(), 4 + 21);

    // HELLO drops the unlock.
    assert_eq!(h.ask(0, 1, t, &hello(0x15, 173))[3], OK);
    assert_eq!(h.status(0, 1, t, &[0xD0, 0x0A, 0x16, 0]), LOCKED);
}

#[test]
fn password_parts_at_each_frame_budget() {
    let pw = [b'p'; 63];
    let small = chunks(OP_SET_PASSWORD, 1, &pw, 64);
    assert_eq!(small.len(), 2);
    assert!(small.iter().all(|f| f.len() <= 64));
    assert_eq!(chunks(OP_SET_PASSWORD, 1, &pw, 173).len(), 1);

    let mut h = depot();
    h.hello(0, 1, Transport::Ble, 64);
    assert_eq!(h.chunked(0, 1, Transport::Ble, &small)[3], OK);
    // A frame longer than F is refused.
    h.hello(0, 1, Transport::Ble, 64);
    let big = chunks(OP_UNLOCK, 2, &pw, 173);
    assert_eq!(h.status(0, 1, Transport::Ble, &big[0]), BAD_FRAME);
    assert_eq!(
        h.chunked(0, 1, Transport::Ble, &chunks(OP_UNLOCK, 3, &pw, 64))[3],
        OK
    );

    let mut h = depot();
    h.hello(0, 1, Transport::Serial, 173);
    let one = chunks(OP_SET_PASSWORD, 1, &pw, 173);
    assert_eq!(h.chunked(0, 1, Transport::Serial, &one)[3], OK);
}

#[test]
fn chunk_rules() {
    let mut h = depot();
    let t = Transport::Serial;
    h.claim(1, t);
    let rec = record(D);
    let parts = configure(CFG_DEPOT_CHANNEL, &rec, 9, 173);
    // A part out of order.
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    // A change of tag before the last part.
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    let mut other = parts[1].clone();
    other[2] = 10;
    assert_eq!(h.status(0, 1, t, &other), BAD_SEQUENCE);
    // The transfer is gone: the last part alone is out of order.
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    // Another op between parts discards the transfer and is handled.
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    assert_eq!(h.status(0, 1, t, &[0xD0, OP_DEPOT_INFO, 1]), OK);
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    // So does a stock frame.
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    assert_eq!(h.rx(0, 1, t, &[0x07]), Rx::Stock);
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    // A chunked op of another kind is a change of op.
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    assert_eq!(
        h.status(0, 1, t, &chunks(OP_UNLOCK, 9, PW, 173)[0]),
        BAD_SEQUENCE
    );
    // parts 0, parts 33, and a part with no data.
    assert_eq!(h.status(0, 1, t, &[0xD0, 4, 1, 0, 0, 1]), BAD_FRAME);
    assert_eq!(h.status(0, 1, t, &[0xD0, 4, 1, 0, 33, 1]), BAD_FRAME);
    assert_eq!(h.status(0, 1, t, &[0xD0, 8, 1, 0, 1]), BAD_FRAME);
    // One transfer per client: another client's parts do not disturb it.
    h.hello(0, 2, t, 173);
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    assert_eq!(h.status(0, 2, t, &[0xD0, OP_DEPOT_INFO, 1]), OK);
    assert_eq!(h.status(0, 1, t, &parts[1]), OK);
    // The end of the session discards a transfer.
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    h.s.session_end(t, 1);
    h.claim_again(1, t);
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
}

impl H {
    fn claim_again(&mut self, client: u8, tr: Transport) {
        self.hello(0, client, tr, 173);
        assert_eq!(
            self.chunked(0, client, tr, &chunks(OP_UNLOCK, 3, PW, 173))[3],
            OK
        );
    }
}

/// The allowed table, on each transport, in a locked and an unlocked
/// session, and with no session.
#[test]
fn allowed_table_on_each_transport() {
    let rec = record(D);
    for tr in ALL {
        let trusted = tr != Transport::Station;
        let mut h = depot();
        // Claimed over serial by another client.
        h.claim(9, Transport::Serial);
        h.s.session_end(Transport::Serial, 9);

        // No session: everything but HELLO.
        for op in [
            OP_STATUS,
            OP_SET_CLOCK,
            OP_CONFIGURE,
            OP_DEPOT_INFO,
            OP_UNLOCK,
            OP_SET_PASSWORD,
            OP_DEPOT_CHANNEL,
            OP_DEPOT_RESET,
            OP_DEPOT_ANNOUNCEMENTS,
            OP_DEPOT_SETTINGS,
        ] {
            assert_eq!(h.status(0, 1, tr, &cmd(op, 1, &[0, 1, 1])), NO_SESSION);
        }

        h.hello(0, 1, tr, 173);
        let refused = |locked: u8| if trusted { locked } else { NOT_ALLOWED };
        // Locked.
        assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_INFO, 1, &[])), OK);
        assert_eq!(
            h.status(
                0,
                1,
                tr,
                &chunks(OP_SET_PASSWORD, 1, b"new password", 173)[0]
            ),
            refused(LOCKED)
        );
        assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_CHANNEL, 1, &[0])), LOCKED);
        assert_eq!(
            h.status(0, 1, tr, &cmd(OP_DEPOT_ANNOUNCEMENTS, 1, &[0])),
            LOCKED
        );
        assert_eq!(
            h.status(0, 1, tr, &cmd(OP_DEPOT_SETTINGS, 1, &[1, 6])),
            LOCKED
        );
        assert_eq!(
            h.status(0, 1, tr, &configure(CFG_DEPOT_CHANNEL, &rec, 1, 173)[0]),
            refused(LOCKED)
        );
        assert_eq!(
            h.status(0, 1, tr, &configure(CFG_DEPOT_REMOVE, &D, 1, 173)[0]),
            LOCKED
        );
        let reset = if tr == Transport::Serial {
            OK
        } else {
            NOT_ALLOWED
        };
        // DEPOT_RESET needs no password; checked last, since it wipes.
        assert_eq!(
            h.status(0, 1, tr, &chunks(OP_UNLOCK, 1, PW, 173)[0]),
            refused(OK)
        );
        if !trusted {
            // Never unlocked: the depot ops stay locked.
            assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_CHANNEL, 1, &[0])), LOCKED);
            assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_RESET, 1, WIPE)), reset);
            continue;
        }
        // Unlocked.
        assert_eq!(
            h.chunked(0, 1, tr, &configure(CFG_DEPOT_CHANNEL, &rec, 2, 173))[3],
            OK
        );
        assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_CHANNEL, 1, &[0])), OK);
        assert_eq!(
            h.status(0, 1, tr, &cmd(OP_DEPOT_ANNOUNCEMENTS, 1, &[0])),
            OK
        );
        assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_SETTINGS, 1, &[1, 6])), OK);
        assert_eq!(
            h.status(0, 1, tr, &configure(CFG_DEPOT_REMOVE, &D, 3, 173)[0]),
            OK
        );
        assert_eq!(
            h.status(
                0,
                1,
                tr,
                &chunks(OP_SET_PASSWORD, 1, b"new password", 173)[0]
            ),
            OK
        );
        let r = h.ask(0, 1, tr, &cmd(OP_DEPOT_RESET, 1, WIPE));
        assert_eq!(r[3], reset);
    }
}

#[test]
fn set_password_on_an_unclaimed_depot() {
    for tr in ALL {
        let mut h = depot();
        h.hello(0, 1, tr, 173);
        let want = if tr.trusted() { OK } else { NOT_ALLOWED };
        assert_eq!(
            h.status(0, 1, tr, &chunks(OP_SET_PASSWORD, 1, PW, 173)[0]),
            want
        );
    }
    // UNLOCK with no password is DENIED, and counts nothing.
    let mut h = depot();
    h.hello(0, 1, Transport::Serial, 173);
    assert_eq!(
        h.status(0, 1, Transport::Serial, &chunks(OP_UNLOCK, 1, PW, 173)[0]),
        DENIED
    );
    assert!(h.s.poll_output().is_none());
}

/// Each step of the status order: NO_SESSION, UNKNOWN_OP, NOT_ALLOWED,
/// LOCKED, BAD_FRAME, with every later condition also true.
#[test]
fn status_order() {
    let short = chunks(OP_SET_PASSWORD, 1, b"short", 173)[0].clone();
    for tr in ALL {
        // A radio without the depot role.
        let mut h = H::new(Config::default());
        assert_eq!(h.status(0, 1, tr, &short), NO_SESSION);
        h.hello(0, 1, tr, 173);
        assert_eq!(h.status(0, 1, tr, &short), UNKNOWN_OP);
        assert_eq!(
            h.status(0, 1, tr, &cmd(OP_DEPOT_RESET, 1, b"WIPX")),
            UNKNOWN_OP
        );
        assert_eq!(
            h.status(0, 1, tr, &configure(CFG_DEPOT_REMOVE, &D, 1, 173)[0]),
            BAD_FRAME
        );

        let mut h = depot();
        h.claim(9, Transport::Serial);
        assert_eq!(h.status(0, 1, tr, &short), NO_SESSION);
        h.hello(0, 1, tr, 173);
        let st = h.status(0, 1, tr, &short);
        if tr.trusted() {
            assert_eq!(st, LOCKED);
            h.claim_again(1, tr);
            assert_eq!(h.status(0, 1, tr, &short), BAD_FRAME);
            assert_eq!(
                h.status(0, 1, tr, &cmd(OP_DEPOT_CHANNEL, 1, &[])),
                BAD_FRAME
            );
            assert_eq!(
                h.status(0, 1, tr, &cmd(OP_DEPOT_SETTINGS, 1, &[2])),
                BAD_FRAME
            );
            assert_eq!(
                h.status(0, 1, tr, &cmd(OP_DEPOT_SETTINGS, 1, &[1, 14])),
                BAD_FRAME
            );
            assert_eq!(
                h.status(0, 1, tr, &cmd(OP_DEPOT_SETTINGS, 1, &[])),
                BAD_FRAME
            );
        } else {
            assert_eq!(st, NOT_ALLOWED);
            assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_CHANNEL, 1, &[])), LOCKED);
        }
        let reset = if tr == Transport::Serial {
            BAD_FRAME
        } else {
            NOT_ALLOWED
        };
        assert_eq!(h.status(0, 1, tr, &cmd(OP_DEPOT_RESET, 1, b"WIPX")), reset);
    }
}

#[test]
fn guessing_is_held_off() {
    let mut h = depot();
    let t = Transport::Ble;
    h.claim(1, t);
    h.s.session_end(t, 1);
    h.hello(0, 2, t, 173);
    let runs = h.s.pbkdf2_runs();
    for i in 0..5 {
        let r = h.chunked(i * 1000, 2, t, &chunks(OP_UNLOCK, 1, WRONG, 173));
        assert_eq!(r[3], DENIED);
    }
    assert_eq!(h.s.pbkdf2_runs(), runs + 5);
    // Held off until 60 s after the last failure, at 4 s: not checked.
    for ms in [4_001, 30_000, 63_999] {
        let r = h.chunked(ms, 2, t, &chunks(OP_UNLOCK, 1, PW, 173));
        assert_eq!(r[3], DENIED);
        assert!(h.s.poll_output().is_none());
    }
    assert_eq!(h.s.pbkdf2_runs(), runs + 5);
    // An out-of-range password is a failure without a PBKDF2 run.
    let r = h.chunked(64_000, 2, t, &chunks(OP_UNLOCK, 1, b"short", 173));
    assert_eq!(r[3], DENIED);
    assert_eq!(h.s.pbkdf2_runs(), runs + 5);
    let r = h.chunked(124_000, 2, t, &chunks(OP_UNLOCK, 1, PW, 173));
    assert_eq!(r[3], OK);
    assert_eq!(h.s.failures, 0);
}

#[test]
fn restart_with_five_failures_is_held_off() {
    let mut h = depot();
    let t = Transport::Serial;
    h.claim(1, t);
    h.s.session_end(t, 1);
    h.hello(0, 2, t, 173);
    // Keep the password record as the host would.
    let mut stored = Vec::new();
    for i in 0..5 {
        assert!(h.rx(i, 2, t, &chunks(OP_UNLOCK, 1, WRONG, 173)[0]) == Rx::Meshkeep);
        let (k, v) = h.s.poll_output().unwrap();
        assert_eq!(k.class, CLASS_PASSWORD);
        stored = v.to_vec();
        h.s.persist_done(at(i), true);
        assert_eq!(h.s.poll().unwrap().frame[3], DENIED);
    }
    assert_eq!(*stored.last().unwrap(), 5);

    // A reboot: monotonic time starts again at 0.
    let mut h2 = depot();
    let key = key(CLASS_PASSWORD, [0; 4]);
    assert_eq!(h2.s.restore(&key, &stored), Ok(true));
    h2.s.start(at(0));
    h2.hello(0, 1, t, 173);
    let runs = h2.s.pbkdf2_runs();
    let r = h2.chunked(59_999, 1, t, &chunks(OP_UNLOCK, 1, PW, 173));
    assert_eq!(r[3], DENIED);
    assert_eq!(h2.s.pbkdf2_runs(), runs);
    // Success clears the count, persisted before the OK.
    // The guess counts first (6), then success clears the count.
    assert!(h2.rx(60_000, 1, t, &chunks(OP_UNLOCK, 1, PW, 173)[0]) == Rx::Meshkeep);
    assert!(h2.s.poll().is_none());
    let (_, v) = h2.s.poll_output().unwrap();
    assert_eq!(*v.last().unwrap(), 6);
    h2.s.persist_done(at(60_000), true);
    assert_eq!(h2.s.poll().unwrap().frame[3], OK);
    let (_, v) = h2.s.poll_output().unwrap();
    assert_eq!(*v.last().unwrap(), 0);
    h2.s.persist_done(at(60_000), true);
    assert_eq!(h2.s.failures, 0);
}

/// A right guess is counted, durably, before its OK, so cutting the power
/// before the answer buys no guess.
#[test]
fn a_right_guess_is_counted_before_its_ok() {
    let mut h = depot();
    let t = Transport::Serial;
    h.claim(1, t);
    h.s.session_end(t, 1);
    h.hello(0, 2, t, 173);
    assert_eq!(h.s.failures, 0);
    assert_eq!(
        h.rx(0, 2, t, &chunks(OP_UNLOCK, 1, PW, 173)[0]),
        Rx::Meshkeep
    );
    assert!(h.s.poll().is_none());
    let (k, v) = h.s.poll_output().unwrap();
    assert_eq!((k.class, v[49]), (CLASS_PASSWORD, 1));
    // Not durable: no OK. A failed write keeps it held.
    assert!(h.s.poll().is_none());
    h.s.persist_done(at(0), false);
    assert!(h.s.poll().is_none());
    h.s.tick(at(1_000));
    let (_, v) = h.s.poll_output().unwrap();
    assert_eq!(v[49], 1);
    assert!(h.s.poll().is_none());
    h.s.persist_done(at(1_000), true);
    assert_eq!(h.s.poll().unwrap().frame, [0x50, OP_UNLOCK, 1, OK]);
    // Then the count is cleared by a second write.
    let (_, v) = h.s.poll_output().unwrap();
    assert_eq!(v[49], 0);
    h.s.persist_done(at(1_000), true);
    assert!(h.s.poll_output().is_none());

    // A record kept from after the count but before the clear holds a count
    // of 1: the guess was counted.
    let mut h = depot();
    h.claim(1, t);
    h.s.session_end(t, 1);
    h.hello(0, 2, t, 173);
    h.rx(0, 2, t, &chunks(OP_UNLOCK, 1, PW, 173)[0]);
    let (_, v) = h.s.poll_output().unwrap();
    let kept = v.to_vec();
    let mut h2 = depot();
    assert_eq!(h2.s.restore(&key(CLASS_PASSWORD, [0; 4]), &kept), Ok(true));
    assert_eq!(h2.s.failures, 1);
}

#[test]
fn a_client_id_on_another_transport_is_another_session() {
    let mut h = depot();
    h.claim(1, Transport::Serial);
    let chan = cmd(OP_DEPOT_CHANNEL, 1, &[0]);
    assert_eq!(h.status(0, 1, Transport::Serial, &chan), OK);
    assert_eq!(h.status(0, 1, Transport::Ble, &chan), NO_SESSION);
    h.hello(0, 1, Transport::Ble, 173);
    assert_eq!(h.status(0, 1, Transport::Ble, &chan), LOCKED);
    // Ending one leaves the other.
    h.s.session_end(Transport::Ble, 1);
    assert_eq!(h.status(0, 1, Transport::Serial, &chan), OK);
    let r = h.s.peek();
    assert!(r.is_none());
    h.rx(0, 1, Transport::Serial, &chan);
    assert_eq!(h.s.poll().unwrap().transport, Transport::Serial);
}

#[test]
fn a_reset_answers_held_replies_locked() {
    let mut h = depot();
    let t = Transport::Serial;
    h.claim(1, t);
    h.hello(0, 2, Transport::Ble, 173);
    // Client 2's UNLOCK waits for its count.
    h.rx(0, 2, Transport::Ble, &chunks(OP_UNLOCK, 5, WRONG, 173)[0]);
    assert!(h.s.poll().is_none());
    // Settings for client 1, also waiting (queued behind the count).
    h.rx(0, 1, t, &cmd(OP_DEPOT_SETTINGS, 6, &[0, 3]));
    assert!(h.s.poll().is_none());
    // Taken without answering the writes.
    h.rx(0, 3, t, &hello(1, 173));
    h.rx(0, 3, t, &cmd(OP_DEPOT_RESET, 7, WIPE));
    let mut got = Vec::new();
    while let Some(r) = h.s.poll() {
        got.push((r.client, r.frame, r.wipe));
    }
    assert!(got.contains(&(2, vec![0x50, OP_UNLOCK, 5, LOCKED], false)));
    assert!(got.contains(&(1, vec![0x50, OP_DEPOT_SETTINGS, 6, LOCKED], false)));
    assert!(got.contains(&(3, vec![0x50, OP_DEPOT_RESET, 7, OK], true)));
}

/// A password record still in flight when DEPOT_RESET wipes is forgotten:
/// a failed answer afterwards must not offer the pre-wipe record again.
#[test]
fn a_write_in_flight_is_not_offered_again_after_a_reset() {
    let mut h = depot();
    let t = Transport::Serial;
    h.claim(1, t);
    h.hello(0, 2, Transport::Ble, 173);
    h.rx(0, 2, Transport::Ble, &chunks(OP_UNLOCK, 5, WRONG, 173)[0]);
    let (k, _) = h.s.poll_output().expect("the guess count is in flight");
    assert_eq!(k.class, CLASS_PASSWORD);
    h.rx(0, 3, t, &hello(1, 173));
    h.rx(0, 3, t, &cmd(OP_DEPOT_RESET, 7, WIPE));
    h.s.persist_done(at(0), false);
    h.s.tick(at(3_600_000));
    assert!(h.s.poll_output().is_none());
}

#[test]
fn hello_reports_the_build_version() {
    assert_eq!(parse_version("v0.3.0-2-g1234abcd"), [0, 3, 0]);
    assert_eq!(parse_version("fieldtest-core-v1"), [1, 0, 0]);
    assert_eq!(parse_version("0.0.0"), [0, 0, 0]);
    assert_eq!(parse_version("1.22.333"), [1, 22, 333]);
    assert_eq!(parse_version("abc123def456"), [0, 0, 0]);
    assert_eq!(parse_version(""), [0, 0, 0]);
    // Bare git hashes are not versions, even when they start with digits.
    assert_eq!(parse_version("26a1b2c3d4e5"), [0, 0, 0]);
    assert_eq!(parse_version("6f3a2b1c4d5e"), [0, 0, 0]);
    assert_eq!(parse_version("bbe9f80"), [0, 0, 0]);
    assert_eq!(
        parse_version("26a1b2c3d4e5f60718293a4b5c6d7e8f90123456"),
        [0, 0, 0]
    );
    assert_eq!(parse_version("6F3A2B1C4D5E"), [0, 0, 0]);
}

#[test]
fn replies_wait_for_durable_records() {
    let mut h = depot();
    let t = Transport::Serial;
    h.hello(0, 1, t, 173);
    // SET_PASSWORD: no OK before the write is answered ok.
    assert_eq!(
        h.rx(0, 1, t, &chunks(OP_SET_PASSWORD, 1, PW, 173)[0]),
        Rx::Meshkeep
    );
    assert!(h.s.poll().is_none());
    assert!(h.s.output_ready());
    let (k, v) = h.s.poll_output().unwrap();
    assert_eq!((k.class, v.len()), (CLASS_PASSWORD, 50));
    assert!(h.s.poll().is_none());
    // A failed write: retried after 1 s, the reply still held.
    h.s.persist_done(at(0), false);
    assert!(h.s.poll().is_none());
    assert!(h.s.poll_output().is_none());
    assert_eq!(h.s.next_deadline(), Some(1_000));
    h.s.tick(at(999));
    assert!(h.s.poll_output().is_none());
    h.s.tick(at(1_000));
    assert!(h.s.poll_output().is_some());
    h.s.persist_done(at(1_000), false);
    assert_eq!(h.s.next_deadline(), Some(11_000));
    h.s.tick(at(11_000));
    assert!(h.s.poll_output().is_some());
    h.s.persist_done(at(11_000), true);
    assert_eq!(h.s.poll().unwrap().frame, [0x50, 9, 1, OK]);

    // DENIED waits for the failure count too.
    h.s.session_end(t, 1);
    h.hello(0, 2, t, 173);
    h.rx(20_000, 2, t, &chunks(OP_UNLOCK, 4, WRONG, 173)[0]);
    assert!(h.s.poll().is_none());
    let (_, v) = h.s.poll_output().unwrap();
    assert_eq!(v[49], 1);
    // Meanwhile another client's DEPOT_INFO is not held up.
    h.hello(20_000, 3, t, 173);
    h.rx(20_000, 3, t, &[0xD0, OP_DEPOT_INFO, 5]);
    assert_eq!(h.s.poll().unwrap().client, 3);
    assert!(h.s.poll().is_none());
    h.s.persist_done(at(20_000), true);
    assert_eq!(h.s.poll().unwrap().frame, [0x50, 8, 4, DENIED]);

    // Four failures in a row set the fault bit; a success clears it.
    h.claim_again(2, t);
    h.rx(30_000, 2, t, &cmd(OP_DEPOT_SETTINGS, 6, &[0, 11]));
    let mut ms = 30_000;
    for _ in 0..4 {
        h.s.tick(at(ms));
        assert!(h.s.poll_output().is_some());
        h.s.persist_done(at(ms), false);
        ms = h.s.next_deadline().unwrap();
    }
    assert_eq!(h.s.faults(), 1);
    assert_eq!(ms, 30_000 + 1_000 + 10_000 + 60_000 + 600_000);
    assert!(h.s.poll().is_none());
    h.s.tick(at(ms));
    h.s.poll_output().unwrap();
    h.s.persist_done(at(ms), true);
    assert_eq!(h.s.faults(), 0);
    assert_eq!(h.s.poll().unwrap().frame, [0x50, 0x0D, 6, OK]);
    assert_eq!(
        h.s.settings(),
        Settings {
            espnow: 0,
            channel: 11
        }
    );
}

#[test]
fn configure_persists_the_record() {
    let mut h = depot();
    let t = Transport::OwnAp;
    h.claim(1, t);
    let rec = record(D);
    for f in &configure(CFG_DEPOT_CHANNEL, &rec, 1, 173) {
        assert_eq!(h.rx(0, 1, t, f), Rx::Meshkeep);
    }
    assert_eq!(h.s.poll().unwrap().frame[3], CONTINUE);
    assert!(h.s.poll().is_none());
    let (k, v) = h.s.poll_output().unwrap();
    assert_eq!(k, key(CLASS_DEPOT_RECORD, D));
    assert_eq!((v[0], &v[1..]), (1, &rec[..]));
    h.s.persist_done(at(0), true);
    assert_eq!(h.s.poll().unwrap().frame[3], OK);
    // The same record again writes nothing.
    assert_eq!(
        h.chunked(0, 1, t, &configure(CFG_DEPOT_CHANNEL, &rec, 2, 173))[3],
        OK
    );
    assert!(h.s.poll_output().is_none());
    // A refused record: the node's error, nothing written.
    let r = h.chunked(0, 1, t, &configure(CFG_DEPOT_CHANNEL, &rec[..100], 3, 173));
    assert_eq!(r[3], 0x85);
    assert!(h.s.poll_output().is_none());
    // Removal deletes it; removing it again writes nothing.
    assert_eq!(
        h.rx(0, 1, t, &configure(CFG_DEPOT_REMOVE, &D, 4, 173)[0]),
        Rx::Meshkeep
    );
    assert!(h.s.poll().is_none());
    let (k, v) = h.s.poll_output().unwrap();
    assert_eq!((k, v.len()), (key(CLASS_DEPOT_RECORD, D), 0));
    h.s.persist_done(at(0), true);
    assert_eq!(h.s.poll().unwrap().frame[3], OK);
    assert_eq!(
        h.status(0, 1, t, &configure(CFG_DEPOT_REMOVE, &D, 5, 173)[0]),
        OK
    );
    // Kinds 2 and 3 come with #75.
    assert_eq!(
        h.status(0, 1, t, &configure(CFG_INVITE, b"MESHKEEP:", 6, 173)[0]),
        UNKNOWN_OP
    );
    assert_eq!(
        h.status(0, 1, t, &configure(CFG_REMOVE_CHANNEL, &[1], 7, 173)[0]),
        UNKNOWN_OP
    );
    assert_eq!(h.status(0, 1, t, &configure(9, &[1], 8, 173)[0]), BAD_FRAME);
}

#[test]
fn restored_records_come_back() {
    let rec = record(D);
    let mut h = depot();
    let mut v = vec![1];
    v.extend_from_slice(&rec);
    assert_eq!(h.s.restore(&key(CLASS_DEPOT_RECORD, D), &v), Ok(true));
    assert_eq!(h.s.depot_records().collect::<Vec<_>>(), [&rec[..]]);
    assert_eq!(
        h.s.restore(&key(CLASS_SETTINGS, [0; 4]), &[1, 0, 13]),
        Ok(true)
    );
    assert_eq!(
        h.s.settings(),
        Settings {
            espnow: 0,
            channel: 13
        }
    );
    assert_eq!(h.s.restore(&key(1, [0; 4]), &[1]), Ok(false));
    // Newer records are kept and never written over.
    let other = [9, 9, 9, 9];
    assert_eq!(
        h.s.restore(&key(CLASS_DEPOT_RECORD, other), &[2, 1]),
        Err(Error::UnknownVersion)
    );
    // A damaged password record locks the depot instead of opening it.
    assert!(
        h.s.restore(&key(CLASS_PASSWORD, [0; 4]), &[1, 2, 3])
            .is_err()
    );
    let t = Transport::Serial;
    h.hello(0, 1, t, 173);
    let info = h.ask(0, 1, t, &cmd(OP_DEPOT_INFO, 1, &[]));
    assert_eq!(info[4], 1);
    assert_eq!(
        h.status(0, 1, t, &chunks(OP_SET_PASSWORD, 1, PW, 173)[0]),
        LOCKED
    );
    assert_eq!(h.status(0, 1, t, &chunks(OP_UNLOCK, 1, PW, 173)[0]), DENIED);
    assert!(h.s.poll_output().is_none());
}

#[test]
fn unlock_lifetime() {
    let t = Transport::Serial;
    let channel = |h: &mut H, ms: Millis, client: u8| {
        h.status(ms, client, t, &cmd(OP_DEPOT_CHANNEL, 1, &[0]))
    };

    // HELLO ends it.
    let mut h = depot();
    h.claim(1, t);
    assert_eq!(channel(&mut h, 0, 1), OK);
    h.hello(0, 1, t, 173);
    assert_eq!(channel(&mut h, 0, 1), LOCKED);

    // So does the end of the session, and a stock handshake command.
    h.claim_again(1, t);
    h.s.session_end(t, 1);
    h.hello(0, 1, t, 173);
    assert_eq!(channel(&mut h, 0, 1), LOCKED);
    h.claim_again(1, t);
    assert_eq!(h.rx(0, 1, t, &[CMD_DEVICE_QUERY, 3]), Rx::Stock);
    assert_eq!(channel(&mut h, 0, 1), NO_SESSION);

    // Ten minutes with no depot op; any depot op restarts the time.
    h.claim_again(1, t);
    assert_eq!(channel(&mut h, 599_999, 1), OK);
    assert_eq!(h.status(1_199_000, 1, t, &cmd(OP_DEPOT_INFO, 1, &[])), OK);
    assert_eq!(channel(&mut h, 1_798_999, 1), OK);
    assert_eq!(channel(&mut h, 2_398_999, 1), LOCKED);

    // A second client is not unlocked by the first.
    let mut h = depot();
    h.claim(1, Transport::Serial);
    h.hello(0, 2, Transport::Ble, 173);
    assert_eq!(channel(&mut h, 0, 1), OK);
    assert_eq!(
        h.status(0, 2, Transport::Ble, &cmd(OP_DEPOT_CHANNEL, 1, &[0])),
        LOCKED
    );
    let info = h.ask(0, 2, Transport::Ble, &cmd(OP_DEPOT_INFO, 1, &[]));
    assert_eq!((info[4], info[5], info[6]), (1, 0, 1));
    // A new password ends other unlocks.
    h.claim_again(2, Transport::Ble);
    assert_eq!(
        h.status(
            0,
            2,
            Transport::Ble,
            &chunks(OP_SET_PASSWORD, 1, b"another one", 173)[0]
        ),
        OK
    );
    assert_eq!(channel(&mut h, 0, 1), LOCKED);
}

#[test]
fn depot_reset() {
    let mut h = depot();
    h.claim(1, Transport::Ble);
    h.hello(0, 2, Transport::OwnAp, 173);
    h.hello(0, 3, Transport::Serial, 173);
    assert_eq!(
        h.status(0, 1, Transport::Ble, &cmd(OP_DEPOT_RESET, 1, WIPE)),
        NOT_ALLOWED
    );
    assert_eq!(
        h.status(0, 2, Transport::OwnAp, &cmd(OP_DEPOT_RESET, 1, WIPE)),
        NOT_ALLOWED
    );
    assert_eq!(
        h.status(0, 3, Transport::Serial, &cmd(OP_DEPOT_RESET, 1, b"WIPX")),
        BAD_FRAME
    );
    assert_eq!(
        h.status(0, 3, Transport::Serial, &cmd(OP_DEPOT_RESET, 1, b"WIPEE")),
        BAD_FRAME
    );
    h.rx(0, 3, Transport::Serial, &cmd(OP_DEPOT_RESET, 7, WIPE));
    let r = h.s.poll().unwrap();
    assert_eq!(
        r,
        Reply {
            transport: Transport::Serial,
            client: 3,
            frame: vec![0x50, 0x0B, 7, OK],
            wipe: true
        }
    );
    assert!(h.s.poll_output().is_none());
    // Nothing more until the reboot.
    assert_eq!(
        h.status(0, 1, Transport::Ble, &cmd(OP_DEPOT_CHANNEL, 1, &[0])),
        LOCKED
    );
}

#[test]
fn status_body_byte_for_byte() {
    let mut h = depot();
    let t = Transport::Ble;
    h.b.status = StatusInfo {
        store_state: 1,
        store_epoch: 0xBEEF,
        held_packets: 0x1122_3344,
        oldest_held_s: 0x5566_7788,
        outbox_messages: 0x0102_0304,
        rx_taken: 0x0506_0708,
        rx_ignored: 0x090A_0B0C,
        heap_budget: 0x0D0E_0F10,
        heap_used: 0x1112_1314,
        heap_peak: 0x1516_1718,
        last_error: -5,
        faults: 2,
    };
    h.hello(0, 1, t, 173);
    let r = h.ask(0, 1, t, &cmd(OP_STATUS, 0x21, &[]));
    let want = [
        0x50, OP_STATUS, 0x21, OK, 1, 0xEF, 0xBE, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x0C, 0x0B, 0x0A, 0x09, 0x10, 0x0F, 0x0E,
        0x0D, 0x14, 0x13, 0x12, 0x11, 0x18, 0x17, 0x16, 0x15, 0xFB, 0xFF, 0xFF, 0xFF, 2,
    ];
    assert_eq!(r, want);
    assert_eq!(r.len(), 4 + 40);
    // Not empty.
    assert_eq!(h.status(0, 1, t, &cmd(OP_STATUS, 0x22, &[0])), BAD_FRAME);
}

#[test]
fn set_clock_unix_and_take() {
    let mut h = depot();
    let t = Transport::Serial;
    h.hello(0, 1, t, 173);
    assert_eq!(h.s.unix(at(5_000)), None);
    assert_eq!(h.s.clock_take(), None);
    // 3-byte and 5-byte bodies are BAD_FRAME.
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_SET_CLOCK, 1, &[1, 2, 3])),
        BAD_FRAME
    );
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_SET_CLOCK, 1, &[1, 2, 3, 4, 5])),
        BAD_FRAME
    );
    // Unix time 0 is not a clock.
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_SET_CLOCK, 1, &[0, 0, 0, 0])),
        BAD_FRAME
    );
    assert_eq!(h.s.unix(at(5_000)), None);
    assert_eq!(h.s.clock_take(), None);
    assert!(h.b.clock_changes.is_empty(), "bad frames change no clock");
    // Forward: set 1_800_000_000 at mono 10_000 ms, whatever unix_s says.
    let r = h.ask_at(
        Now::new(10_000, Some(42)),
        1,
        t,
        &cmd(OP_SET_CLOCK, 2, &1_800_000_000u32.to_le_bytes()),
    );
    assert_eq!(r, [0x50, OP_SET_CLOCK, 2, OK]);
    assert_eq!(
        h.b.clock_changes,
        vec![Now::new(10_000, Some(1_800_000_000))]
    );
    assert_eq!(h.s.unix(Now::new(10_000, None)), Some(1_800_000_000));
    assert_eq!(h.s.unix(Now::new(11_999, Some(1))), Some(1_800_000_001));
    assert_eq!(h.s.clock_take(), Some(1_800_000_000));
    assert_eq!(h.s.clock_take(), None);
    // Backwards: the new offset replaces the old one.
    h.ask_at(
        Now::new(20_000, None),
        1,
        t,
        &cmd(OP_SET_CLOCK, 3, &1_700_000_000u32.to_le_bytes()),
    );
    assert_eq!(
        h.b.clock_changes.last(),
        Some(&Now::new(20_000, Some(1_700_000_000)))
    );
    assert_eq!(h.s.unix(Now::new(20_000, None)), Some(1_700_000_000));
    assert_eq!(h.s.unix(Now::new(22_500, None)), Some(1_700_000_002));
    // A second set still arms the take once.
    assert_eq!(h.s.clock_take(), Some(1_700_000_000));
    assert_eq!(h.s.clock_take(), None);
    // A zero SET_CLOCK is BAD_FRAME and changes neither clock nor pending.
    h.ask_at(
        Now::new(25_000, None),
        1,
        t,
        &cmd(OP_SET_CLOCK, 4, &1_650_000_000u32.to_le_bytes()),
    );
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_SET_CLOCK, 5, &[0, 0, 0, 0])),
        BAD_FRAME
    );
    assert_eq!(h.s.unix(Now::new(25_000, None)), Some(1_650_000_000));
    assert_eq!(h.s.clock_take(), Some(1_650_000_000));
    assert_eq!(h.s.clock_take(), None);
    // Two sets before any take keep only the latest, once.
    h.ask_at(
        Now::new(30_000, None),
        1,
        t,
        &cmd(OP_SET_CLOCK, 6, &1_600_000_000u32.to_le_bytes()),
    );
    h.ask_at(
        Now::new(40_000, None),
        1,
        t,
        &cmd(OP_SET_CLOCK, 7, &1_550_000_000u32.to_le_bytes()),
    );
    assert_eq!(h.s.unix(Now::new(40_000, None)), Some(1_550_000_000));
    assert_eq!(h.s.clock_take(), Some(1_550_000_000));
    assert_eq!(h.s.clock_take(), None);
}

#[test]
fn many_set_clock_frames_without_take_stay_bounded() {
    let mut h = depot();
    let t = Transport::Station;
    h.hello(0, 1, t, 173);
    let mut last = 0;
    for i in 1..=2000u32 {
        let unix = 1_800_000_000 + i;
        last = unix;
        let r = h.ask(
            0,
            1,
            t,
            &cmd(OP_SET_CLOCK, (i & 0x7f) as u8, &unix.to_le_bytes()),
        );
        assert_eq!(r[3], OK);
    }
    assert_eq!(h.s.unix(at(0)), Some(last));
    assert_eq!(h.s.clock_take(), Some(last));
    assert_eq!(h.s.clock_take(), None);
}

#[test]
fn hello_clock_reads_0_1_2() {
    let t = Transport::Serial;
    let mut h = H::new(Config::default());
    let clock = |r: &[u8]| r[4 + 27];
    // 0: no SET_CLOCK and the last unix_s was 0.
    let r = h.ask_at(Now::new(0, None), 1, t, &hello(1, 173));
    assert_eq!(r[3], OK);
    assert_eq!(clock(&r), 0);
    // 1: no SET_CLOCK and the last unix_s was not 0.
    let r = h.ask_at(Now::new(1_000, Some(1_800_000_000)), 1, t, &hello(1, 173));
    assert_eq!(r[3], OK);
    assert_eq!(clock(&r), 1);
    // The last unix_s goes back to 0 before any SET_CLOCK.
    let r = h.ask_at(Now::new(2_000, None), 1, t, &hello(1, 173));
    assert_eq!(clock(&r), 0);
    // 2: after SET_CLOCK, whatever the last unix_s says.
    let r = h.ask_at(
        Now::new(3_000, Some(1_800_000_000)),
        1,
        t,
        &cmd(OP_SET_CLOCK, 2, &1_700_000_000u32.to_le_bytes()),
    );
    assert_eq!(r[3], OK);
    let r = h.ask_at(Now::new(4_000, None), 1, t, &hello(1, 173));
    assert_eq!(clock(&r), 2);
    let r = h.ask_at(Now::new(5_000, Some(1_800_000_000)), 1, t, &hello(1, 173));
    assert_eq!(clock(&r), 2);
}

#[test]
fn status_and_set_clock_no_session_or_any_transport() {
    for tr in ALL {
        let mut h = depot();
        assert_eq!(h.status(0, 1, tr, &cmd(OP_STATUS, 1, &[])), NO_SESSION);
        assert_eq!(
            h.status(
                0,
                1,
                tr,
                &cmd(OP_SET_CLOCK, 1, &1_800_000_000u32.to_le_bytes())
            ),
            NO_SESSION
        );
        h.hello(0, 1, tr, 173);
        let st = h.ask(0, 1, tr, &cmd(OP_STATUS, 2, &[]));
        assert_eq!((st[3], st.len()), (OK, 4 + 40));
        let r = h.ask(
            0,
            1,
            tr,
            &cmd(OP_SET_CLOCK, 3, &1_800_000_000u32.to_le_bytes()),
        );
        assert_eq!(r, [0x50, OP_SET_CLOCK, 3, OK]);
        assert_eq!(h.s.unix(at(0)), Some(1_800_000_000));
        assert_eq!(
            h.status(0, 1, tr, &cmd(OP_SET_CLOCK, 4, &[0, 0, 0])),
            BAD_FRAME
        );
    }
}

#[test]
fn frames_and_hello() {
    let mut h = depot();
    let t = Transport::Serial;
    // Not Meshkeep.
    assert_eq!(h.rx(0, 1, t, &[]), Rx::Stock);
    assert_eq!(h.rx(0, 1, t, &[0x16]), Rx::Stock);
    assert!(h.s.poll().is_none());
    // Too short to carry an op and tag.
    assert_eq!(h.ask(0, 1, t, &[0xD0, 1]), [0x50, 1, 0, BAD_FRAME]);
    // HELLO with F outside 64 to 173, a wrong magic, or no F.
    assert_eq!(h.status(0, 1, t, &hello(1, 63)), BAD_FRAME);
    assert_eq!(h.status(0, 1, t, &hello(1, 174)), BAD_FRAME);
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_HELLO, 1, b"MX\x01\x81\xad")),
        BAD_FRAME
    );
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_HELLO, 1, b"MK\x01\x81")),
        BAD_FRAME
    );
    assert_eq!(h.status(0, 1, t, &cmd(OP_DEPOT_INFO, 1, &[])), NO_SESSION);
    h.hello(0, 1, t, 64);
    // Ops of #75 and unknown ops.
    for op in [OP_COMMAND, OP_READ_EVENTS, 0x0E, 0xFF] {
        assert_eq!(h.status(0, 1, t, &cmd(op, 1, &[0, 1, 1])), UNKNOWN_OP);
    }
    // A depot without ESP-NOW reports 0 and 0 and refuses settings.
    let mut h = H::new(Config {
        depot: true,
        espnow: false,
        member: false,
    });
    h.claim(1, t);
    let info = h.ask(0, 1, t, &cmd(OP_DEPOT_INFO, 1, &[]));
    assert_eq!(info.len(), 4 + 21);
    assert_eq!(&info[23..], [0, 0]);
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_DEPOT_SETTINGS, 1, &[1])),
        BAD_FRAME
    );
    // Announcements: channels, then the node's entries.
    let r = h.ask(0, 1, t, &cmd(OP_DEPOT_ANNOUNCEMENTS, 1, &[0]));
    assert_eq!(r, [0x50, 0x0C, 1, OK, 0]);
}

#[test]
fn settings_are_appended() {
    let mut h = depot();
    let t = Transport::Serial;
    h.claim(1, t);
    assert_eq!(h.status(0, 1, t, &cmd(OP_DEPOT_SETTINGS, 1, &[1, 6])), OK);
    // A shorter body leaves the channel as it was.
    assert_eq!(h.status(0, 1, t, &cmd(OP_DEPOT_SETTINGS, 2, &[0])), OK);
    assert_eq!(
        h.s.settings(),
        Settings {
            espnow: 0,
            channel: 6
        }
    );
    // The same settings again write nothing.
    assert_eq!(
        h.rx(0, 1, t, &cmd(OP_DEPOT_SETTINGS, 3, &[0, 6])),
        Rx::Meshkeep
    );
    assert!(h.s.poll_output().is_none());
    assert_eq!(h.s.poll().unwrap().frame[3], OK);
    // A body longer than this radio knows is refused.
    assert_eq!(
        h.status(0, 1, t, &cmd(OP_DEPOT_SETTINGS, 4, &[1, 6, 0])),
        BAD_FRAME
    );
    let info = h.ask(0, 1, t, &cmd(OP_DEPOT_INFO, 1, &[]));
    assert_eq!(&info[23..], [0, 6]);
}

// ---- CONFIGURE kinds 2 and 3 and COMMAND (S09) ----

fn member() -> H {
    H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    })
}

fn send_command(ch: u8, text: &str) -> Vec<u8> {
    crate::api::Command::Send {
        channel: Some(ch),
        reference: [5; 12],
        text,
    }
    .encode(crate::api::FORMAT_2)
    .unwrap()
}

#[test]
fn member_configure_and_command_need_no_unlock_and_reach_the_backend() {
    let bytes: Vec<u8> = (0..200u8).collect();
    for tr in ALL {
        let mut h = member();
        // Both ops need a session.
        assert_eq!(
            h.status(0, 1, tr, &configure(CFG_INVITE, b"x", 1, 173)[0]),
            NO_SESSION
        );
        assert_eq!(
            h.status(
                0,
                1,
                tr,
                &chunks(OP_COMMAND, 1, &send_command(3, "hi"), 173)[0]
            ),
            NO_SESSION
        );
        h.hello(0, 1, tr, 173);
        // The session is locked for depot ops, yet member ops pass on every
        // transport.
        let parts = configure(CFG_INVITE, &bytes, 2, 173);
        assert_eq!(parts.len(), 2);
        let r = h.chunked(0, 1, tr, &parts);
        assert_eq!(r[3], OK);
        assert_eq!(h.b.member_calls, alloc::vec![(CFG_INVITE, bytes.clone())]);
        assert_eq!(
            h.status(0, 1, tr, &configure(CFG_REMOVE_CHANNEL, &[9], 3, 173)[0]),
            OK
        );
        assert_eq!(
            h.b.member_calls,
            alloc::vec![
                (CFG_INVITE, bytes.clone()),
                (CFG_REMOVE_CHANNEL, alloc::vec![9])
            ]
        );
        let cmd = send_command(7, "on any transport");
        let r = h.chunked(0, 1, tr, &chunks(OP_COMMAND, 4, &cmd, 173));
        assert_eq!(r[3], OK);
        assert_eq!(h.b.commands, alloc::vec![cmd]);
    }
}

#[test]
fn member_configure_and_command_parts_and_errors() {
    let t = Transport::Serial;
    let mut h = member();
    h.hello(0, 1, t, 64);

    // CONFIGURE kind 2 in seven parts at F = 64.
    let bytes = alloc::vec![0xB5u8; 400];
    let parts = configure(CFG_INVITE, &bytes, 1, 64);
    assert_eq!(parts.len(), 7);
    assert!(parts.iter().all(|f| f.len() <= 64));
    // Out of order: BAD_SEQUENCE and nothing reaches the node.
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    assert!(h.b.member_calls.is_empty());
    // A change of tag mid-transfer.
    assert_eq!(h.status(0, 1, t, &parts[0]), CONTINUE);
    let mut other = parts[1].clone();
    other[2] = 99;
    assert_eq!(h.status(0, 1, t, &other), BAD_SEQUENCE);
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    assert!(h.b.member_calls.is_empty());
    assert_eq!(h.chunked(0, 1, t, &parts)[3], OK);
    assert_eq!(h.b.member_calls, alloc::vec![(CFG_INVITE, bytes)]);

    // COMMAND Send: 413 bytes take seven parts at F = 64.
    let text = "x".repeat(398);
    let cmd = send_command(4, &text);
    assert_eq!(cmd.len(), 413);
    let parts = chunks(OP_COMMAND, 2, &cmd, 64);
    assert_eq!(parts.len(), 7);
    assert!(parts.iter().all(|f| f.len() <= 64));
    assert_eq!(h.status(0, 1, t, &parts[1]), BAD_SEQUENCE);
    assert!(h.b.commands.is_empty());
    assert_eq!(h.chunked(0, 1, t, &parts)[3], OK);
    assert_eq!(h.b.commands, alloc::vec![cmd]);

    // A Transmitted command is refused without reaching the node.
    let tx = crate::api::Command::Transmitted { handle: 0x1234 }
        .encode(crate::api::FORMAT_2)
        .unwrap();
    let before = h.b.commands.len();
    let r = h.chunked(0, 1, t, &chunks(OP_COMMAND, 3, &tx, 64));
    assert_eq!(r[3], 0x85);
    assert_eq!(h.b.commands.len(), before);
    let tx1 = crate::api::Command::Transmitted { handle: 0x1234 }
        .encode(crate::api::FORMAT_1)
        .unwrap();
    assert_eq!(
        h.chunked(0, 1, t, &chunks(OP_COMMAND, 4, &tx1, 64))[3],
        0x85
    );
    assert_eq!(h.b.commands.len(), before);

    // Core errors come back as 0x80 + n.
    h.b.member_err = Some(-8);
    assert_eq!(
        h.status(0, 1, t, &configure(CFG_INVITE, b"good", 5, 173)[0]),
        0x88
    );
    h.b.member_err = Some(-5);
    assert_eq!(
        h.status(0, 1, t, &configure(CFG_REMOVE_CHANNEL, &[1], 6, 173)[0]),
        0x85
    );
    h.b.member_err = None;
    h.b.command_err = Some(-6);
    assert_eq!(
        h.status(
            0,
            1,
            t,
            &chunks(OP_COMMAND, 7, &send_command(4, "x"), 173)[0]
        ),
        0x86
    );
    h.b.command_err = None;
    // Malformed command bytes are the node's input error.
    assert_eq!(
        h.status(0, 1, t, &chunks(OP_COMMAND, 8, &[0x82, 1], 173)[0]),
        0x85
    );
}

#[test]
fn member_reply_waits_for_records_settled_and_errors_do_not() {
    let t = Transport::Serial;
    let mut h = member();
    h.hello(0, 1, t, 173);
    let frame = configure(CFG_INVITE, b"invite", 5, 173)[0].clone();
    assert_eq!(h.rx(0, 1, t, &frame), Rx::Meshkeep);
    assert!(h.s.poll_output().is_none());
    h.s.set_member_settled(false);
    assert!(h.s.poll().is_none());
    h.s.set_member_settled(true);
    assert_eq!(h.s.poll().unwrap().frame, [0x50, OP_CONFIGURE, 5, OK]);
    // A core error is answered without waiting for a record.
    h.b.member_err = Some(-8);
    assert_eq!(
        h.rx(0, 1, t, &configure(CFG_INVITE, b"x", 6, 173)[0]),
        Rx::Meshkeep
    );
    h.s.set_member_settled(false);
    assert_eq!(h.s.poll().unwrap().frame, [0x50, OP_CONFIGURE, 6, 0x88]);
}

#[test]
fn no_member_role_answers_member_ops_unknown_locked_or_unlocked() {
    for tr in [Transport::Serial, Transport::OwnAp] {
        let mut h = H::new(Config {
            depot: true,
            espnow: false,
            member: false,
        });
        h.hello(0, 1, tr, 173);
        for frame in [
            configure(CFG_INVITE, b"invite", 1, 173)[0].clone(),
            configure(CFG_REMOVE_CHANNEL, &[1], 2, 173)[0].clone(),
            chunks(OP_COMMAND, 3, &send_command(1, "hi"), 173)[0].clone(),
        ] {
            assert_eq!(h.status(0, 1, tr, &frame), UNKNOWN_OP);
        }
        // A two-part invite is refused at its first part.
        let long = alloc::vec![b'A'; 200];
        let parts = configure(CFG_INVITE, &long, 4, 173);
        assert_eq!(parts.len(), 2);
        assert_eq!(h.status(0, 1, tr, &parts[0]), UNKNOWN_OP);
        assert!(h.b.member_calls.is_empty() && h.b.commands.is_empty());
        // Unlock the depot session; the member ops stay UNKNOWN_OP.
        let r = h.chunked(0, 1, tr, &chunks(OP_SET_PASSWORD, 5, PW, 173));
        assert_eq!(r[3], OK);
        for frame in [
            configure(CFG_INVITE, b"invite", 6, 173)[0].clone(),
            configure(CFG_REMOVE_CHANNEL, &[1], 7, 173)[0].clone(),
            chunks(OP_COMMAND, 8, &send_command(1, "hi"), 173)[0].clone(),
        ] {
            assert_eq!(h.status(0, 1, tr, &frame), UNKNOWN_OP);
        }
        assert!(h.b.member_calls.is_empty() && h.b.commands.is_empty());
    }
}

// ---- event journal and READ_EVENTS / EVENT push (S10) ----

#[derive(Default)]
struct VecJournal {
    files: [Vec<u8>; 2],
    fail_read: Option<Rc<Cell<bool>>>,
}

impl JournalStore for VecJournal {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        if self.fail_read.as_ref().is_some_and(|f| f.get()) {
            return Err(());
        }
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        Ok(self.files[f].len() as u32)
    }

    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        if self.fail_read.as_ref().is_some_and(|f| f.get()) {
            return Err(());
        }
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        let start = off as usize;
        let end = start.checked_add(buf.len()).ok_or(())?;
        let data = self.files[f].get(start..end).ok_or(())?;
        buf.copy_from_slice(data);
        Ok(())
    }

    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        self.files[f].extend_from_slice(bytes);
        Ok(())
    }

    fn reset(&mut self, file: u8) -> Result<(), ()> {
        let f = usize::from(file);
        if f > 1 {
            return Err(());
        }
        self.files[f].clear();
        Ok(())
    }
}

fn journal(size: u32, seed: u64) -> JournalHandle {
    let mut rng = Xorshift(seed);
    JournalHandle::open(Box::new(VecJournal::default()), size, &mut rng).unwrap()
}

fn flaky_journal(size: u32, seed: u64) -> (JournalHandle, Rc<Cell<bool>>) {
    let flag = Rc::new(Cell::new(false));
    let mut rng = Xorshift(seed);
    let handle = JournalHandle::open(
        Box::new(VecJournal {
            files: [Vec::new(), Vec::new()],
            fail_read: Some(flag.clone()),
        }),
        size,
        &mut rng,
    )
    .unwrap();
    (handle, flag)
}

fn read_events_body(id: u32, cursor: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(8);
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&cursor.to_le_bytes());
    b
}

fn read_events_frame(tag: u8, id: u32, cursor: u32) -> Vec<u8> {
    cmd(OP_READ_EVENTS, tag, &read_events_body(id, cursor))
}

fn send_rx(h: &mut H, t: Millis, client: u8, tr: Transport, frame: &[u8]) -> Vec<u8> {
    assert_eq!(h.rx(t, client, tr, frame), Rx::Meshkeep);
    h.persist(t, true);
    let r = h.s.poll().expect("a reply");
    assert_eq!((r.transport, r.client), (tr, client));
    r.frame
}

fn push_parts(frame: &[u8]) -> (u32, u8, u8, Vec<u8>) {
    assert_eq!((frame[0], frame[1]), (PUSH_CODE_MESHKEEP, PUSH_EVENT));
    let seq = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
    (seq, frame[6], frame[7], frame[8..].to_vec())
}

/// Collects the frames of the next pushed event, checking the parts are
/// consecutive and within the session's frame budget.
fn next_pushed_event(h: &mut H, f: usize) -> (u32, Vec<u8>) {
    let first = h.s.poll().expect("a push part");
    let (seq, part, parts, mut data) = push_parts(&first.frame);
    assert_eq!(part, 0);
    assert!(parts >= 1);
    assert!(first.frame.len() <= f);
    assert!(data.len() <= f - 8);
    for want_part in 1..parts {
        let r = h.s.poll().expect("the next part");
        assert_eq!((r.transport, r.client), (first.transport, first.client));
        let (s2, p2, n2, d2) = push_parts(&r.frame);
        assert_eq!((s2, p2, n2), (seq, want_part, parts));
        assert!(r.frame.len() <= f);
        assert!(d2.len() <= f - 8);
        data.extend_from_slice(&d2);
    }
    (seq, data)
}

#[test]
fn read_events_gap_and_ok_rules_and_streaming() {
    let events = alloc::vec![b"alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec(),];
    let j = journal(64 * 1024, 0x5eed_0317_0000_0001);
    for e in &events {
        j.append(e).unwrap();
    }
    let info = j.info();
    assert_eq!((info.first, info.next), (0, 3));
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j.clone());
    h.hello(0, 1, Transport::Serial, 173);
    // The journal fields of HELLO come from the attached journal.
    let hello_reply = h.ask(0, 2, Transport::Ble, &hello(2, 173));
    assert_eq!(&hello_reply[32..36], &info.id.to_le_bytes());
    assert_eq!(&hello_reply[36..40], &info.first.to_le_bytes());
    assert_eq!(&hello_reply[40..44], &info.next.to_le_bytes());

    // ID 0 with cursor 0 is GAP and replays from first.
    let r = send_rx(&mut h, 0, 1, Transport::Serial, &read_events_frame(1, 0, 0));
    assert_eq!(r[3], GAP);
    assert_eq!(&r[4..8], &0u32.to_le_bytes());
    assert_eq!(&r[8..12], &3u32.to_le_bytes());
    // Client 2 never sent READ_EVENTS, so it gets no push.
    for (i, e) in events.iter().enumerate() {
        let (seq, data) = next_pushed_event(&mut h, 173);
        assert_eq!(seq, i as u32);
        assert_eq!(&data, e);
        // One frame per call and only to client 1 on serial.
    }
    assert!(h.s.poll().is_none());

    // Right ID and cursor is OK and replays from the cursor.
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(2, info.id, 1),
    );
    assert_eq!(r[3], OK);
    assert_eq!(&r[4..8], &0u32.to_le_bytes());
    assert_eq!(&r[8..12], &3u32.to_le_bytes());
    let (seq, data) = next_pushed_event(&mut h, 173);
    assert_eq!((seq, &data), (1, &events[1]));
    let (seq, data) = next_pushed_event(&mut h, 173);
    assert_eq!((seq, &data), (2, &events[2]));
    assert!(h.s.poll().is_none());

    // The same second READ_EVENTS reaches client 2 on BLE now.
    let r = send_rx(
        &mut h,
        0,
        2,
        Transport::Ble,
        &read_events_frame(3, info.id, 2),
    );
    assert_eq!(r[3], OK);
    let r = h.s.poll().expect("client 2's push");
    assert_eq!((r.transport, r.client), (Transport::Ble, 2));
    assert_eq!(push_parts(&r.frame).0, 2);
    assert!(h.s.poll().is_none());

    // A cursor above next with the right ID is GAP.
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(4, info.id, 4),
    );
    assert_eq!(r[3], GAP);
    assert_eq!(&r[4..8], &0u32.to_le_bytes());
    // A wrong journal ID with cursor in range is GAP.
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(5, info.id ^ 1, 1),
    );
    assert_eq!(r[3], GAP);
}

#[test]
fn read_events_cursor_below_first_is_gap_and_replays_from_first() {
    // Minimum journal: two ~1050-byte files. One hundred-byte events fill
    // each file, and two rotations drop the older file's records.
    let j = journal(MIN_SIZE_CONST, 0x5eed_0317_0000_0002);
    let events: Vec<Vec<u8>> = (0..19u8)
        .map(|i| alloc::vec![i.wrapping_mul(7).wrapping_add(3); 100])
        .collect();
    for e in &events {
        j.append(e).unwrap();
    }
    let info = j.info();
    assert!(info.first > 0, "expected rotations, first {}", info.first);
    assert_eq!(info.next, 19);
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j.clone());
    h.hello(0, 1, Transport::Serial, 173);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, info.id, info.first - 1),
    );
    assert_eq!(r[3], GAP);
    assert_eq!(&r[4..8], &info.first.to_le_bytes());
    assert_eq!(&r[8..12], &info.next.to_le_bytes());
    for seq in info.first..info.next {
        let (got, data) = next_pushed_event(&mut h, 173);
        assert_eq!(got, seq);
        assert_eq!(&data, &events[seq as usize]);
    }
    assert!(h.s.poll().is_none());
}

#[test]
fn event_push_halves_a_1024_byte_event_at_f_173_and_f_64() {
    let event: Vec<u8> = (0..1024).map(|i| (i * 37 + 11) as u8).collect();
    let j = journal(64 * 1024, 0x5eed_0317_0000_0003);
    j.append(&event).unwrap();
    let info = j.info();
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j.clone());
    h.hello(0, 1, Transport::Serial, 173);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, info.id, 0),
    );
    assert_eq!(r[3], OK);
    let mut frames = 0;
    let mut next_part = 0;
    let mut parts = 0;
    let mut got = Vec::new();
    while let Some(r) = h.s.poll() {
        assert_eq!((r.transport, r.client), (Transport::Serial, 1));
        let (seq, part, n, data) = push_parts(&r.frame);
        assert_eq!(seq, 0);
        assert_eq!(part, next_part);
        next_part += 1;
        if part == 0 {
            parts = n;
        } else {
            assert_eq!(n, parts);
        }
        assert!(r.frame.len() <= 173);
        assert!(data.len() <= 165);
        got.extend_from_slice(&data);
        frames += 1;
        if frames == 7 {
            break;
        }
    }
    assert_eq!(parts, 7);
    assert_eq!(got, event);
    assert!(h.s.poll().is_none());

    // The same event at F 64 takes 19 parts.
    h.hello(0, 2, Transport::Ble, 64);
    let r = send_rx(
        &mut h,
        0,
        2,
        Transport::Ble,
        &read_events_frame(2, info.id, 0),
    );
    assert_eq!(r[3], OK);
    let mut frames = 0;
    let mut next_part = 0;
    let mut parts = 0;
    let mut got = Vec::new();
    while let Some(r) = h.s.poll() {
        assert_eq!((r.transport, r.client), (Transport::Ble, 2));
        let (seq, part, n, data) = push_parts(&r.frame);
        assert_eq!(seq, 0);
        assert_eq!(part, next_part);
        next_part += 1;
        if part == 0 {
            parts = n;
        } else {
            assert_eq!(n, parts);
        }
        assert!(r.frame.len() <= 64);
        assert!(data.len() <= 56);
        got.extend_from_slice(&data);
        frames += 1;
        if frames == 19 {
            break;
        }
    }
    assert_eq!(parts, 19);
    assert_eq!(got, event);
    assert!(h.s.poll().is_none());
}

#[test]
fn event_pushes_go_only_to_streaming_sessions_and_stop_at_end() {
    let j = journal(64 * 1024, 0x5eed_0317_0000_0004);
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j.clone());
    let info = j.info();
    h.hello(0, 1, Transport::Serial, 173);
    // Client 2 is on another transport and never sent READ_EVENTS.
    h.hello(0, 2, Transport::Ble, 173);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, info.id, 0),
    );
    assert_eq!(r[3], OK);
    j.append(b"live").unwrap();
    let r = h.s.poll().expect("one push");
    assert_eq!((r.transport, r.client), (Transport::Serial, 1));
    assert_eq!(push_parts(&r.frame).3, b"live");
    assert!(h.s.poll().is_none(), "client 2 gets no push");

    // A second READ_EVENTS restarts the stream from its cursor.
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(2, info.id, 0),
    );
    assert_eq!(r[3], OK);
    let r = h.s.poll().expect("replayed");
    assert_eq!(push_parts(&r.frame).0, 0);

    // Ending the session stops the stream and drops its queued push.
    h.s.session_end(Transport::Serial, 1);
    assert!(h.s.poll().is_none());
    j.append(b"after").unwrap();
    assert!(h.s.poll().is_none());
    // Client 2 still gets nothing until it asks.
    assert!(h.s.poll().is_none());
    let r = h.s.poll();
    assert!(r.is_none());
    // A frame after the end has no session.
    let r = h.ask(0, 1, Transport::Serial, &read_events_frame(3, info.id, 0));
    assert_eq!(r[3], NO_SESSION);
}

#[test]
fn read_events_unknown_without_journal_and_bad_requests() {
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.hello(0, 1, Transport::Serial, 173);
    let r = h.ask(0, 1, Transport::Serial, &read_events_frame(1, 1, 0));
    assert_eq!(r[3], UNKNOWN_OP);
    // Outside a session it is NO_SESSION.
    let r = h.ask(0, 2, Transport::Serial, &read_events_frame(2, 1, 0));
    assert_eq!(r[3], NO_SESSION);
    // With a journal, a body that is not 8 bytes is BAD_FRAME.
    let j = journal(64 * 1024, 0x5eed_0317_0000_0005);
    h.s.set_journal(j);
    let r = h.ask(0, 1, Transport::Serial, &cmd(OP_READ_EVENTS, 3, &[0; 7]));
    assert_eq!(r[3], BAD_FRAME);
}

#[test]
fn session_ending_between_parts_sends_no_further_part() {
    for mode in 0..3u64 {
        let j = journal(64 * 1024, 0x5eed_0317_0000_0006 + mode);
        let event = alloc::vec![7u8; 100];
        j.append(&event).unwrap();
        let info = j.info();
        let mut h = H::new(Config {
            depot: false,
            espnow: false,
            member: true,
        });
        h.s.set_journal(j);
        h.hello(0, 1, Transport::Serial, 64);
        let r = send_rx(
            &mut h,
            0,
            1,
            Transport::Serial,
            &read_events_frame(1, info.id, 0),
        );
        assert_eq!(r[3], OK);
        let first = h.s.poll().expect("part 0");
        let (seq, part, parts, data) = push_parts(&first.frame);
        assert_eq!((seq, part, parts), (0, 0, 2));
        assert!(!data.is_empty());
        match mode {
            0 => h.s.session_end(Transport::Serial, 1),
            1 => {
                assert_eq!(h.rx(0, 1, Transport::Serial, &[CMD_APP_START]), Rx::Stock);
            }
            _ => {
                assert_eq!(
                    h.rx(0, 1, Transport::Serial, &[CMD_DEVICE_QUERY]),
                    Rx::Stock
                );
            }
        }
        assert!(h.s.poll().is_none(), "no further part after session end");
    }
}

#[test]
fn read_events_read_failure_keeps_the_stream_for_a_later_poll() {
    let (j, fail) = flaky_journal(64 * 1024, 0x5eed_0317_0000_0007);
    j.append(b"one").unwrap();
    let info = j.info();
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j);
    h.hello(0, 1, Transport::Serial, 173);
    fail.set(true);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, info.id, 0),
    );
    assert_eq!(r[3], OK);
    assert!(h.s.poll().is_none(), "the read error returns no push");
    fail.set(false);
    h.s.tick(at(500));
    assert!(h.s.poll().is_none(), "the retry waits a second");
    h.s.tick(at(1_000));
    let (seq, data) = next_pushed_event(&mut h, 173);
    assert_eq!((seq, data.as_slice()), (0, b"one".as_slice()));
    assert!(h.s.poll().is_none());
}

/// Reads fail for as long as `fail_read` is set; a reset fails while
/// `fail_reset` is.
struct StuckJournal {
    inner: VecJournal,
    fail_reset: Rc<Cell<bool>>,
}

impl JournalStore for StuckJournal {
    fn len(&mut self, file: u8) -> Result<u32, ()> {
        self.inner.len(file)
    }
    fn read(&mut self, file: u8, off: u32, buf: &mut [u8]) -> Result<(), ()> {
        self.inner.read(file, off, buf)
    }
    fn append(&mut self, file: u8, bytes: &[u8]) -> Result<(), ()> {
        self.inner.append(file, bytes)
    }
    fn reset(&mut self, file: u8) -> Result<(), ()> {
        if self.fail_reset.get() {
            return Err(());
        }
        self.inner.reset(file)
    }
}

#[test]
fn read_events_read_that_keeps_failing_ends_in_gap() {
    let (j, fail) = flaky_journal(64 * 1024, 0x5eed_0355_0000_0001);
    for e in [b"one".as_slice(), b"two", b"three"] {
        j.append(e).unwrap();
    }
    let old = j.info();
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j.clone());
    h.hello(0, 1, Transport::Serial, 173);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, old.id, 1),
    );
    assert_eq!(r[3], OK);
    assert_eq!(h.s.faults() & 2, 0);
    fail.set(true);
    // Reads are retried after 1 s, 10 s and 60 s; polls in between do not
    // count. The fourth failure ends the journal.
    for t in [0u64, 1_000, 11_000] {
        h.s.tick(at(t));
        for _ in 0..20 {
            assert!(h.s.poll().is_none());
        }
        assert_eq!(j.info().id, old.id, "still the same journal at {t}");
    }
    h.s.tick(at(70_999));
    assert!(h.s.poll().is_none());
    assert_eq!(j.info().id, old.id, "the third wait is 60 s");
    h.s.tick(at(71_000));
    assert!(h.s.poll().is_none());
    let now = j.info();
    assert_ne!(now.id, old.id, "a new journal");
    assert_eq!((now.first, now.next), (0, 0));
    assert_ne!(
        h.s.faults() & 2,
        0,
        "journal fault bit shows until the app reads"
    );
    fail.set(false);
    // The stream does not run on under the old cursor: nothing is pushed,
    // even for an event of the new journal, until the app asks again.
    j.append(b"fresh").unwrap();
    assert!(h.s.poll().is_none());
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(2, old.id, 1),
    );
    assert_eq!(r[3], GAP, "the old ID with the old cursor is a GAP");
    assert_eq!(h.s.faults() & 2, 0, "the app has heard GAP");
    let (seq, data) = next_pushed_event(&mut h, 173);
    assert_eq!((seq, data.as_slice()), (0, b"fresh".as_slice()));
}

#[test]
fn read_failure_that_cannot_restart_shows_the_journal_fault() {
    let flag = Rc::new(Cell::new(false));
    let fail_reset = Rc::new(Cell::new(false));
    let mut rng = Xorshift(0x5eed_0355_0000_0002);
    let j = JournalHandle::open(
        Box::new(StuckJournal {
            inner: VecJournal {
                files: [Vec::new(), Vec::new()],
                fail_read: Some(flag.clone()),
            },
            fail_reset: fail_reset.clone(),
        }),
        64 * 1024,
        &mut rng,
    )
    .unwrap();
    j.append(b"one").unwrap();
    let old = j.info();
    let mut h = H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    });
    h.s.set_journal(j.clone());
    h.hello(0, 1, Transport::Serial, 173);
    send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, old.id, 0),
    );
    flag.set(true);
    fail_reset.set(true);
    for t in [0u64, 1_000, 11_000, 71_000] {
        h.s.tick(at(t));
        assert!(h.s.poll().is_none());
    }
    assert_ne!(h.s.faults() & 2, 0, "fault bit while the restart fails");
    assert!(j.needs_restart());
    // The stream stopped with the failed restart: nothing goes down it, and
    // the journal takes no append until a restart works.
    assert!(j.append(b"no").is_err());
    h.s.tick(at(200_000));
    assert!(h.s.poll().is_none());
    // The device comes back: the next append restarts the journal first.
    fail_reset.set(false);
    flag.set(false);
    assert_eq!(j.append(b"new"), Ok(0));
    assert!(!j.needs_restart());
    h.s.tick(at(300_000));
    assert!(h.s.poll().is_none(), "the old stream stays stopped");
    assert_ne!(j.info().id, old.id);
}

// ---- client ops 0x02 to 0x06 and the event reader (S11) ----

use crate::proto::client::{
    Client, EventReader, Failure, HelloReply, ReadEventsReply, StatusReply, Step, may_resend,
};

fn member_server() -> H {
    H::new(Config {
        depot: false,
        espnow: false,
        member: true,
    })
}

#[test]
fn client_ops_request_bytes_and_replies_parse() {
    let mut h = member_server();
    let j = journal(64 * 1024, 0x5eed_0318_0000_0001);
    j.append(b"first").unwrap();
    j.append(b"second").unwrap();
    let info = j.info();
    h.s.set_journal(j);
    h.hello(0, 1, Transport::Serial, 173);
    let mut c = Client::new(173, 0x10);

    // STATUS: empty request; reply parses every field in wire order.
    h.b.status = StatusInfo {
        store_state: 0x12,
        store_epoch: 0x3456,
        held_packets: 0x0102_0304,
        oldest_held_s: 0x0506_0708,
        outbox_messages: 0x090A_0B0C,
        rx_taken: 0x0D0E_0F10,
        rx_ignored: 0x1112_1314,
        heap_budget: 0x1516_1718,
        heap_used: 0x191A_1B1C,
        heap_peak: 0x1D1E_1F20,
        last_error: -5,
        faults: 0x21,
    };
    let mut e = c.status();
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    assert_eq!(f, vec![CMD_MESHKEEP, OP_STATUS, tag]);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_STATUS, tag, OK));
    let st = StatusReply::parse(&r.body).expect("STATUS body");
    assert_eq!(
        st,
        StatusReply {
            store_state: 0x12,
            store_epoch: 0x3456,
            held_packets: 0x0102_0304,
            oldest_held_s: 0x0506_0708,
            outbox_messages: 0x090A_0B0C,
            rx_taken: 0x0D0E_0F10,
            rx_ignored: 0x1112_1314,
            heap_budget: 0x1516_1718,
            heap_used: 0x191A_1B1C,
            heap_peak: 0x1D1E_1F20,
            last_error: -5,
            faults: 0x21,
        }
    );
    assert!(StatusReply::parse(&r.body[..StatusReply::LEN - 1]).is_none());

    // SET_CLOCK: four little-endian bytes; the server takes the clock.
    let mut e = c.set_clock(0x1234_5678);
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    let mut want = vec![CMD_MESHKEEP, OP_SET_CLOCK, tag];
    want.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    assert_eq!(f, want);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_SET_CLOCK, tag, OK));
    assert!(r.body.is_empty());
    assert_eq!(h.s.clock_take(), Some(0x1234_5678));
    assert_eq!(h.s.unix(at(0)), Some(0x1234_5678));

    // CONFIGURE kind 2: chunked one-part invite.
    let invite = b"MESHKEEP:ABC123";
    let mut e = c.configure_invite(invite);
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    let mut want = vec![CMD_MESHKEEP, OP_CONFIGURE, tag, 0, 1, CFG_INVITE];
    want.extend_from_slice(invite);
    assert_eq!(f, want);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_CONFIGURE, tag, OK));
    assert_eq!(
        h.b.member_calls.last(),
        Some(&(CFG_INVITE, invite.to_vec()))
    );

    // CONFIGURE kind 3: one channel hash byte.
    let mut e = c.configure_remove(0xA3);
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    assert_eq!(
        f,
        vec![
            CMD_MESHKEEP,
            OP_CONFIGURE,
            tag,
            0,
            1,
            CFG_REMOVE_CHANNEL,
            0xA3
        ]
    );
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_CONFIGURE, tag, OK));
    assert_eq!(
        h.b.member_calls.last(),
        Some(&(CFG_REMOVE_CHANNEL, vec![0xA3]))
    );

    // COMMAND: one chunked core command.
    let command = crate::api::Command::ReportState {
        all: true,
        channel: Some(0x42),
    }
    .encode(crate::api::FORMAT_2)
    .unwrap();
    let mut e = c.command(&command);
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    let mut want = vec![CMD_MESHKEEP, OP_COMMAND, tag, 0, 1];
    want.extend_from_slice(&command);
    assert_eq!(f, want);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_COMMAND, tag, OK));
    assert_eq!(h.b.commands, vec![command]);

    // READ_EVENTS: journal ID and cursor, eight bytes; OK parses.
    let mut e = c.read_events(info.id, info.next);
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    let mut want = vec![CMD_MESHKEEP, OP_READ_EVENTS, tag];
    want.extend_from_slice(&info.id.to_le_bytes());
    want.extend_from_slice(&info.next.to_le_bytes());
    assert_eq!(f, want);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_READ_EVENTS, tag, OK));
    let re = ReadEventsReply::parse(&r.body).expect("READ_EVENTS body");
    assert_eq!(
        re,
        ReadEventsReply {
            first_sequence: info.first,
            next_sequence: info.next,
        }
    );
    assert!(ReadEventsReply::parse(&r.body[..ReadEventsReply::LEN - 1]).is_none());

    // GAP carries the same body shape and parses.
    let mut e = c.read_events(info.id, info.next + 5);
    let tag = e.tag();
    let Step::Send(f) = e.start() else { panic!() };
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!((r.op, r.tag, r.status), (OP_READ_EVENTS, tag, GAP));
    assert_eq!(
        ReadEventsReply::parse(&r.body),
        Some(ReadEventsReply {
            first_sequence: info.first,
            next_sequence: info.next,
        })
    );
}

#[test]
fn client_configure_invite_chunks_and_reaches_the_backend() {
    let mut h = member_server();
    h.hello(0, 1, Transport::Serial, 64);
    let mut c = Client::new(64, 0x40);
    let invite: Vec<u8> = (0..130u8).map(|i| b'a' + i % 26).collect();
    let mut e = c.configure_invite(&invite);
    let tag = e.tag();
    let mut sent = 0u8;
    let mut step = e.start();
    loop {
        match step {
            Step::Send(f) => {
                assert!(f.len() <= 64);
                assert_eq!(f[2], tag);
                assert_eq!(f[4], 3);
                let part = f[3];
                assert_eq!(part, sent);
                let start = usize::from(part) * 59;
                let end = (start + 59).min(1 + invite.len());
                let data = if part == 0 {
                    let mut d = vec![CFG_INVITE];
                    d.extend_from_slice(&invite[..(end - 1).min(invite.len())]);
                    d
                } else {
                    let mut d = Vec::new();
                    let from = start - 1;
                    let to = (end - 1).min(invite.len());
                    if from < to {
                        d.extend_from_slice(&invite[from..to]);
                    }
                    d
                };
                assert_eq!(&f[5..], data.as_slice());
                let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
                sent += 1;
                if part + 1 < 3 {
                    assert_eq!(reply[3], CONTINUE);
                    assert_eq!(reply[4], part);
                } else {
                    assert_eq!(reply[3], OK);
                }
                step = e.on_frame(&reply);
            }
            Step::Done(r) => {
                assert_eq!(r.status, OK);
                break;
            }
            other => panic!("unexpected step {other:?}"),
        }
    }
    assert_eq!(sent, 3);
    assert_eq!(h.b.member_calls, vec![(CFG_INVITE, invite)]);
}

#[test]
fn chunked_command_restarts_after_bad_sequence() {
    let mut h = member_server();
    h.hello(0, 1, Transport::Serial, 64);
    let text = "A".repeat(200);
    let command = crate::api::Command::Send {
        channel: Some(0x21),
        reference: [0xAB; 12],
        text: &text,
    }
    .encode(crate::api::FORMAT_2)
    .unwrap();
    assert_eq!(command.len(), 215);
    let parts = command.len().div_ceil(59);
    assert_eq!(parts, 4);
    let mut c = Client::new(64, 0x30);
    let mut e = c.command(&command);
    let tag0 = e.tag();

    let Step::Send(p0) = e.start() else { panic!() };
    assert_eq!(&p0[..5], &[CMD_MESHKEEP, OP_COMMAND, tag0, 0, 4]);
    assert_eq!(&p0[5..], &command[..59]);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &p0);
    assert_eq!(
        &reply[..4],
        &[RESP_CODE_MESHKEEP, OP_COMMAND, tag0, CONTINUE]
    );
    assert_eq!(reply[4], 0);
    let Step::Send(p1) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!(&p1[..5], &[CMD_MESHKEEP, OP_COMMAND, tag0, 1, 4]);
    assert_eq!(&p1[5..], &command[59..118]);

    // The reply to part 1 is lost; the timeout resends part 1 and the
    // server answers BAD_SEQUENCE. The exchange starts again at part 0
    // under a new tag and the server accepts it.
    let lost = send_rx(&mut h, 0, 1, Transport::Serial, &p1);
    assert_eq!(lost[3], CONTINUE);
    let Step::Send(p1_again) = e.on_timeout() else {
        panic!()
    };
    assert_eq!(p1_again, p1);
    let bad = send_rx(&mut h, 0, 1, Transport::Serial, &p1_again);
    assert_eq!(bad[3], BAD_SEQUENCE);
    let Step::Send(restart) = e.on_frame(&bad) else {
        panic!()
    };
    let tag1 = tag0.wrapping_add(1);
    assert_eq!(&restart[..5], &[CMD_MESHKEEP, OP_COMMAND, tag1, 0, 4]);
    assert_eq!(&restart[5..], &command[..59]);
    let mut step = Step::Send(restart);
    loop {
        match step {
            Step::Send(f) => {
                assert_eq!(f[2], tag1);
                assert!(f.len() <= 64);
                let reply = send_rx(&mut h, 0, 1, Transport::Serial, &f);
                step = e.on_frame(&reply);
            }
            Step::Done(r) => {
                assert_eq!((r.op, r.tag, r.status), (OP_COMMAND, tag1, OK));
                break;
            }
            other => panic!("unexpected step {other:?}"),
        }
    }
    assert_eq!(h.b.commands, vec![command]);
}

fn heard_event(fill: u8) -> Vec<u8> {
    let event = crate::api::Event::Heard {
        channel: Some(0x42),
        received: u32::from_le_bytes([fill, fill ^ 1, fill ^ 2, fill ^ 3]),
        payload: vec![fill; 1017],
    }
    .encode();
    assert_eq!(event.len(), 1024);
    event
}

fn collect_pushes(h: &mut H) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    while let Some(r) = h.s.poll() {
        frames.push(r.frame);
    }
    frames
}

fn feed_pushes(frames: &[Vec<u8>], reader: &mut EventReader) -> Vec<(u32, Vec<u8>)> {
    let mut got = Vec::new();
    for frame in frames {
        if let Some(event) = reader.on_frame(frame) {
            got.push(event);
        }
    }
    got
}

fn read_events_reply(h: &mut H, c: &mut Client, id: u32, cursor: u32) -> (u8, ReadEventsReply) {
    let mut e = c.read_events(id, cursor);
    let Step::Send(f) = e.start() else { panic!() };
    let reply = send_rx(h, 0, 1, Transport::Serial, &f);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    (
        r.status,
        ReadEventsReply::parse(&r.body).expect("READ_EVENTS body"),
    )
}

#[test]
fn event_reader_reassembles_one_seven_and_nineteen_parts() {
    let small = crate::api::Event::ChannelRemoved { channel: Some(9) }.encode();
    let big = heard_event(0x5A);

    // F 173: one part and seven parts.
    let j = journal(64 * 1024, 0x5eed_0318_0000_0002);
    j.append(&small).unwrap();
    j.append(&big).unwrap();
    let info = j.info();
    let mut h = member_server();
    h.s.set_journal(j);
    h.hello(0, 1, Transport::Serial, 173);
    let mut c = Client::new(173, 0x20);
    let (status, reply) = read_events_reply(&mut h, &mut c, info.id, 0);
    assert_eq!(status, OK);
    let mut reader = EventReader::new(0);
    reader.restart(status, &reply);
    let frames = collect_pushes(&mut h);
    assert_eq!(frames.len(), 1 + 7);
    let got = feed_pushes(&frames, &mut reader);
    assert_eq!(got, vec![(0, small.clone()), (1, big.clone())]);
    assert_eq!(reader.next_sequence(), 2);
    assert!(!reader.needs_resync());
    assert!(matches!(
        crate::api::Event::decode(&got[0].1),
        Ok(Some(crate::api::Event::ChannelRemoved { .. }))
    ));
    assert!(matches!(
        crate::api::Event::decode(&got[1].1),
        Ok(Some(crate::api::Event::Heard { .. }))
    ));

    // F 64: nineteen parts for the same event.
    let j2 = journal(64 * 1024, 0x5eed_0318_0000_0003);
    j2.append(&big).unwrap();
    let info2 = j2.info();
    let mut h2 = member_server();
    h2.s.set_journal(j2);
    h2.hello(0, 1, Transport::Serial, 64);
    let mut c2 = Client::new(64, 0x30);
    let (status2, reply2) = read_events_reply(&mut h2, &mut c2, info2.id, 0);
    assert_eq!(status2, OK);
    let mut reader2 = EventReader::new(0);
    reader2.restart(status2, &reply2);
    let frames2 = collect_pushes(&mut h2);
    assert_eq!(frames2.len(), 19);
    for f in &frames2 {
        assert!(f.len() <= 64);
    }
    let got2 = feed_pushes(&frames2, &mut reader2);
    assert_eq!(got2, vec![(0, big)]);
}

fn frames_for(seq: u32, data: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    let parts = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(chunk) as u8
    };
    (0..parts)
        .map(|p| push_frame(seq, p, parts, chunk, data))
        .collect()
}

#[test]
fn event_reader_duplicates_part_zero_and_resync() {
    let big: Vec<u8> = (0..1024).map(|i| (i * 13 + 7) as u8).collect();
    let frames = frames_for(3, &big, 165);
    assert_eq!(frames.len(), 7);

    // Events below the next sequence are skipped; a repeated part is ignored
    // and the whole event arrives once.
    let mut r = EventReader::new(3);
    assert!(r.on_frame(&frames_for(2, b"old", 165)[0]).is_none());
    let mut out = None;
    for (i, f) in frames.iter().enumerate() {
        let got = r.on_frame(f);
        if i == 2 {
            assert!(got.is_none());
            assert!(r.on_frame(f).is_none());
        }
        if let Some(g) = got {
            assert!(out.is_none());
            out = Some(g);
        }
    }
    assert_eq!(out, Some((3, big.clone())));
    assert_eq!(r.next_sequence(), 4);
    assert!(!r.needs_resync());
    // The whole event repeated is below the reader's next sequence.
    for f in &frames {
        assert!(r.on_frame(f).is_none());
    }

    // Part 0 always starts the event again, even with a different part count.
    let frames0 = frames_for(0, &big, 165);
    let mut r = EventReader::new(0);
    assert!(r.on_frame(&frames0[0]).is_none());
    assert!(r.on_frame(&frames0[1]).is_none());
    let small = vec![0x77; 100];
    let one_part = frames_for(0, &small, 165);
    let mut out = None;
    for f in &one_part {
        if let Some(g) = r.on_frame(f) {
            out = Some(g);
        }
    }
    assert_eq!(out, Some((0, small)));

    // A part ahead of the expected one drops the partial event and asks for
    // READ_EVENTS again; later events are not yielded until then.
    let mut r = EventReader::new(3);
    assert!(r.on_frame(&frames[0]).is_none());
    assert!(r.on_frame(&frames[2]).is_none());
    assert!(r.needs_resync());
    assert_eq!(r.next_sequence(), 3);
    let next = frames_for(4, b"next", 165);
    for f in &next {
        assert!(r.on_frame(f).is_none());
    }
    assert!(r.needs_resync());
    // Restarting at the cursor clears the flag and replays the torn event.
    r.reset(3);
    assert!(!r.needs_resync());
    let mut out = None;
    for f in &frames {
        if let Some(g) = r.on_frame(f) {
            assert!(out.is_none());
            out = Some(g);
        }
    }
    assert_eq!(out, Some((3, big)));
}

#[test]
fn event_reader_later_sequence_sets_resync_without_yielding() {
    let mut r = EventReader::new(3);
    let later = frames_for(4, b"later", 165);
    let mut got = Vec::new();
    for f in &later {
        if let Some(ev) = r.on_frame(f) {
            got.push(ev);
        }
    }
    assert!(got.is_empty());
    assert!(r.needs_resync());
    assert_eq!(r.next_sequence(), 3);
    // Restarting at the cursor clears the flag and accepts the expected event.
    r.reset(3);
    assert!(!r.needs_resync());
    let expected = frames_for(3, b"current", 165);
    let mut out = None;
    for f in &expected {
        if let Some(ev) = r.on_frame(f) {
            out = Some(ev);
        }
    }
    assert_eq!(out, Some((3, b"current".to_vec())));
    assert_eq!(r.next_sequence(), 4);
}

#[test]
fn event_reader_gap_restarts_at_new_journal_first_sequence() {
    let first_events = vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
    let j1 = journal(64 * 1024, 0x5eed_0318_0000_0011);
    for e in &first_events {
        j1.append(e).unwrap();
    }
    let info1 = j1.info();
    let mut h = member_server();
    h.s.set_journal(j1);
    h.hello(0, 1, Transport::Serial, 173);
    let mut c = Client::new(173, 0x50);
    let (status, reply) = read_events_reply(&mut h, &mut c, info1.id, 0);
    assert_eq!(status, OK);
    let mut reader = EventReader::new(0);
    reader.restart(status, &reply);
    let mut got = feed_pushes(&collect_pushes(&mut h), &mut reader);
    assert_eq!(
        got.drain(..).map(|(s, _)| s).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_eq!(reader.next_sequence(), 3);

    // The radio's journal is recreated: new ID, sequences from 0.
    let new_events = vec![b"x".to_vec(), b"yy".to_vec()];
    let j2 = journal(64 * 1024, 0x5eed_0318_0000_0012);
    for e in &new_events {
        j2.append(e).unwrap();
    }
    let info2 = j2.info();
    assert_ne!(info2.id, info1.id);
    h.s.set_journal(j2);
    let (status, reply) = read_events_reply(&mut h, &mut c, info1.id, reader.next_sequence());
    assert_eq!(status, GAP);
    assert_eq!(reply.first_sequence, 0);
    assert_eq!(reply.next_sequence, 2);
    reader.restart(status, &reply);
    assert_eq!(reader.next_sequence(), 0);
    let got2 = feed_pushes(&collect_pushes(&mut h), &mut reader);
    assert_eq!(got2, vec![(0, b"x".to_vec()), (1, b"yy".to_vec())]);
    assert_eq!(reader.next_sequence(), 2);
    assert!(!reader.needs_resync());
}

#[test]
fn event_reader_torn_event_never_skips_the_next_one() {
    let first = vec![0x5A; 200];
    let second = b"next".to_vec();
    let j = journal(64 * 1024, 0x5eed_0318_0000_0013);
    j.append(&first).unwrap();
    j.append(&second).unwrap();
    let info = j.info();
    let mut h = member_server();
    h.s.set_journal(j);
    h.hello(0, 1, Transport::Serial, 64);
    let mut c = Client::new(64, 0x60);
    let (status, reply) = read_events_reply(&mut h, &mut c, info.id, 0);
    assert_eq!(status, OK);
    let frames = collect_pushes(&mut h);
    // Sequence 0 has four parts at F 64; sequence 1 one part.
    assert_eq!(frames.len(), 5);
    assert!(frames[..4].iter().all(|f| push_parts(f).0 == 0));
    assert_eq!(push_parts(&frames[4]).0, 1);

    let mut reader = EventReader::new(0);
    reader.restart(status, &reply);
    // Deliver part 0 and part 2 of sequence 0, skipping part 1.
    assert!(reader.on_frame(&frames[0]).is_none());
    assert!(reader.on_frame(&frames[2]).is_none());
    assert!(reader.needs_resync());
    assert_eq!(reader.next_sequence(), 0);
    // Sequence 1 arrives whole but must not be yielded, as that would skip 0.
    assert!(reader.on_frame(&frames[4]).is_none());
    assert_eq!(reader.next_sequence(), 0);

    // Resync from next_sequence() replays both events in order.
    let frames2 = {
        let (status2, reply2) = read_events_reply(&mut h, &mut c, info.id, reader.next_sequence());
        assert_eq!(status2, OK);
        reader.restart(status2, &reply2);
        assert!(!reader.needs_resync());
        collect_pushes(&mut h)
    };
    let got = feed_pushes(&frames2, &mut reader);
    assert_eq!(got, vec![(0, first), (1, second)]);
    assert_eq!(reader.next_sequence(), 2);
}

#[test]
fn event_reader_dropped_event_never_yields_the_next_one() {
    let first = vec![0x5A; 200];
    let second = vec![0x6B; 150];
    let j = journal(64 * 1024, 0x5eed_0318_0000_0015);
    j.append(&first).unwrap();
    j.append(&second).unwrap();
    let info = j.info();
    let mut h = member_server();
    h.s.set_journal(j);
    h.hello(0, 1, Transport::Serial, 64);
    let mut c = Client::new(64, 0x68);
    let (status, reply) = read_events_reply(&mut h, &mut c, info.id, 0);
    assert_eq!(status, OK);
    let frames = collect_pushes(&mut h);
    // Sequence 0 has four parts at F 64; sequence 1 has three.
    assert_eq!(frames.len(), 7);
    assert!(frames[..4].iter().all(|f| push_parts(f).0 == 0));
    assert!(frames[4..].iter().all(|f| push_parts(f).0 == 1));

    let mut reader = EventReader::new(0);
    reader.restart(status, &reply);
    // Every part of event 0 is lost; event 1 arrives whole.
    let got = feed_pushes(&frames[4..], &mut reader);
    assert!(got.is_empty());
    assert!(reader.needs_resync());
    assert_eq!(reader.next_sequence(), 0);

    // Resync from next_sequence() replays both events in order.
    let (status2, reply2) = read_events_reply(&mut h, &mut c, info.id, reader.next_sequence());
    assert_eq!(status2, OK);
    reader.restart(status2, &reply2);
    assert!(!reader.needs_resync());
    let got = feed_pushes(&collect_pushes(&mut h), &mut reader);
    assert_eq!(got, vec![(0, first), (1, second)]);
    assert_eq!(reader.next_sequence(), 2);
}

#[test]
fn event_reader_session_end_then_new_f_keeps_part_zero() {
    let big = heard_event(0x3C);
    let j = journal(64 * 1024, 0x5eed_0318_0000_0014);
    j.append(&big).unwrap();
    let info = j.info();
    let mut h = member_server();
    h.s.set_journal(j);
    h.hello(0, 1, Transport::Serial, 173);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(1, info.id, 0),
    );
    assert_eq!(r[3], OK);
    let p0 = h.s.poll().expect("part 0");
    let p1 = h.s.poll().expect("part 1");
    assert_eq!(push_parts(&p0.frame).0, 0);
    assert_eq!(push_parts(&p0.frame).1, 0);
    assert_eq!(push_parts(&p0.frame).2, 7);
    assert_eq!(push_parts(&p1.frame).1, 1);
    let mut reader = EventReader::new(0);
    assert!(reader.on_frame(&p0.frame).is_none());
    assert!(reader.on_frame(&p1.frame).is_none());
    assert_eq!(reader.next_sequence(), 0);
    assert!(!reader.needs_resync());

    // The session ends mid-event, then a new session starts at F 64 without
    // resetting the reader.
    assert_eq!(h.rx(0, 1, Transport::Serial, &[CMD_APP_START]), Rx::Stock);
    assert!(h.s.poll().is_none());
    h.hello(0, 1, Transport::Serial, 64);
    let r = send_rx(
        &mut h,
        0,
        1,
        Transport::Serial,
        &read_events_frame(2, info.id, 0),
    );
    assert_eq!(r[3], OK);
    let frames = collect_pushes(&mut h);
    assert_eq!(frames.len(), 19);
    let got = feed_pushes(&frames, &mut reader);
    assert_eq!(got, vec![(0, big)]);
    assert_eq!(reader.next_sequence(), 1);
    assert!(!reader.needs_resync());
}

#[test]
fn non_idempotent_ops_surface_a_lost_reply() {
    let mut h = member_server();
    h.hello(0, 1, Transport::Serial, 173);
    let mut c = Client::new(173, 0x70);

    // A single-part COMMAND with no client reference is not idempotent.
    let command = crate::api::Command::ReportState {
        all: true,
        channel: Some(0x42),
    }
    .encode(crate::api::FORMAT_2)
    .unwrap();
    let mut e = c.command(&command);
    let Step::Send(f) = e.start() else { panic!() };
    let lost = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    assert_eq!(lost[3], OK);
    assert_eq!(h.b.commands.len(), 1);
    // The OK was lost: the exchange reports LostReply and does not resend.
    assert_eq!(e.on_timeout(), Step::Failed(Failure::LostReply));
    assert_eq!(h.b.commands.len(), 1);

    // CONFIGURE is not idempotent either.
    let mut e = c.configure_remove(0x55);
    let Step::Send(f) = e.start() else { panic!() };
    let lost = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    assert_eq!(lost[3], OK);
    assert_eq!(h.b.member_calls.len(), 1);
    assert_eq!(e.on_timeout(), Step::Failed(Failure::LostReply));
    assert_eq!(h.b.member_calls.len(), 1);

    // A COMMAND Send with a client reference is idempotent: a lost OK is
    // resent with the same frame.
    let mut reference = [0u8; 12];
    reference[0] = 0x7A;
    let command = crate::api::Command::Send {
        channel: Some(0x42),
        reference,
        text: "hello",
    }
    .encode(crate::api::FORMAT_2)
    .unwrap();
    let mut e = c.command(&command);
    let Step::Send(f) = e.start() else { panic!() };
    let lost = send_rx(&mut h, 0, 1, Transport::Serial, &f);
    assert_eq!(lost[3], OK);
    let Step::Send(again) = e.on_timeout() else {
        panic!()
    };
    assert_eq!(again, f);
    let reply = send_rx(&mut h, 0, 1, Transport::Serial, &again);
    let Step::Done(r) = e.on_frame(&reply) else {
        panic!()
    };
    assert_eq!(r.status, OK);

    // A chunked non-idempotent op resends an earlier part but not the last.
    let mut c64 = Client::new(64, 0x80);
    let invite = vec![b'a'; 130];
    let mut e = c64.configure_invite(&invite);
    let Step::Send(p0) = e.start() else { panic!() };
    let lost = send_rx(&mut h, 0, 1, Transport::Serial, &p0);
    assert_eq!(lost[3], CONTINUE);
    let Step::Send(again) = e.on_timeout() else {
        panic!()
    };
    assert_eq!(again, p0);
    let bad = send_rx(&mut h, 0, 1, Transport::Serial, &again);
    assert_eq!(bad[3], BAD_SEQUENCE);
    let Step::Send(restart) = e.on_frame(&bad) else {
        panic!()
    };
    let mut step = Step::Send(restart);
    loop {
        match step {
            Step::Send(frame) => {
                let reply = send_rx(&mut h, 0, 1, Transport::Serial, &frame);
                if reply[3] == CONTINUE {
                    step = e.on_frame(&reply);
                } else {
                    assert_eq!(reply[3], OK);
                    // The OK to the last part is lost: no resend, LostReply.
                    assert_eq!(e.on_timeout(), Step::Failed(Failure::LostReply));
                    break;
                }
            }
            other => panic!("unexpected step {other:?}"),
        }
    }
    assert_eq!(h.b.member_calls.len(), 2);
    assert_eq!(e.on_timeout(), Step::Failed(Failure::LostReply));
    assert_eq!(h.b.member_calls.len(), 2);
}

#[test]
fn may_resend_truth_table() {
    struct Case {
        sent: u8,
        connected: u8,
        caught_up: bool,
        queued_seen: bool,
        want: bool,
    }
    let a = [0x11u8; 32];
    let b = [0x22u8; 32];
    let cases = [
        Case {
            sent: 0,
            connected: 0,
            caught_up: false,
            queued_seen: false,
            want: false,
        },
        Case {
            sent: 0,
            connected: 0,
            caught_up: false,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 0,
            connected: 0,
            caught_up: true,
            queued_seen: false,
            want: true,
        },
        Case {
            sent: 0,
            connected: 0,
            caught_up: true,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 0,
            connected: 1,
            caught_up: false,
            queued_seen: false,
            want: false,
        },
        Case {
            sent: 0,
            connected: 1,
            caught_up: false,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 0,
            connected: 1,
            caught_up: true,
            queued_seen: false,
            want: false,
        },
        Case {
            sent: 0,
            connected: 1,
            caught_up: true,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 1,
            connected: 0,
            caught_up: false,
            queued_seen: false,
            want: false,
        },
        Case {
            sent: 1,
            connected: 0,
            caught_up: false,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 1,
            connected: 0,
            caught_up: true,
            queued_seen: false,
            want: false,
        },
        Case {
            sent: 1,
            connected: 0,
            caught_up: true,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 1,
            connected: 1,
            caught_up: false,
            queued_seen: false,
            want: false,
        },
        Case {
            sent: 1,
            connected: 1,
            caught_up: false,
            queued_seen: true,
            want: false,
        },
        Case {
            sent: 1,
            connected: 1,
            caught_up: true,
            queued_seen: false,
            want: true,
        },
        Case {
            sent: 1,
            connected: 1,
            caught_up: true,
            queued_seen: true,
            want: false,
        },
    ];
    for c in cases {
        let sent_to = if c.sent == 0 { &a } else { &b };
        let connected = if c.connected == 0 { &a } else { &b };
        assert_eq!(
            may_resend(sent_to, connected, c.caught_up, c.queued_seen),
            c.want,
            "sent {} connected {} caught_up {} queued_seen {}",
            c.sent,
            c.connected,
            c.caught_up,
            c.queued_seen
        );
    }
}

#[test]
fn hello_reply_needs_app_update() {
    let mut body = vec![0u8; HelloReply::LEN];
    body[0..2].copy_from_slice(b"MK");
    body[22] = crate::api::FORMAT_2;
    let h = HelloReply::parse(&body).unwrap();
    assert!(h.needs_app_update(crate::api::FORMAT_1));
    assert!(!h.needs_app_update(crate::api::FORMAT_2));
    assert!(!h.needs_app_update(0x83));
    body[22] = crate::api::FORMAT_1;
    let h = HelloReply::parse(&body).unwrap();
    assert!(!h.needs_app_update(crate::api::FORMAT_1));
}

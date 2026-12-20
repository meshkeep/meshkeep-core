//! Bench c3: companion journal reset trial.
//!
//! Joins the invite's channel, streams `ReportState` commands and records every
//! event the companion pushes, with its sequence number. Resets the radio,
//! reconnects and checks the journal against the pushed events:
//!
//! - same journal ID: every pushed event the ring still should hold must be
//!   readable from the starting cursor with the same content. A lost event, a
//!   rotation that drops the last pushed event, or a sequence number reused for
//!   a different event fails. A run that pushed no events fails;
//! - a cursor rotated out of the ring (first sequence past it) gives a GAP
//!   with the same ID, reported, with the retained pushed events checked and
//!   the last pushed event required to still be readable;
//! - a new journal ID with a GAP for the old cursor is allowed and reported;
//! - faults or a nonzero last error after the reset fail.
//!
//! With `--rts-seed <seed>`, and a node on a serial line, the stream runs for a
//! seeded offset in milliseconds and the radio is reset over the serial RTS
//! line mid-stream (DTR low, RTS high for 100 ms, RTS low), as the S19 reset
//! trials did. On a native USB CDC port, where RTS resets nothing, the run is
//! NOT RUN. Without a seed or a serial line, the radio is reset with
//! `CMD_REBOOT` after 20 commands.

use meshkeep_core::api::Event as ApiEvent;
use meshkeep_core::proto::client::status_name;
use meshkeep_core::proto::{GAP, OK};
use meshkeep_core::{Invite, channel_hash};

use super::rig::{LinkSession, MKCOMPANION};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "c3";
/// ReportState commands sent when the reset is CMD_REBOOT after the stream.
pub const STREAM_COMMANDS: usize = 20;
/// Seeded serial RTS reset offset range in milliseconds, as the S19 append plan.
pub const RTS_OFFSET_MIN_MS: u64 = 150;
pub const RTS_OFFSET_MAX_MS: u64 = 2_500;
/// How long RTS stays high during the hardware reset, as trial.py did.
pub const RTS_HOLD_MS: u64 = 100;
/// Why a native USB CDC port cannot run the RTS reset trial.
pub const RTS_UNAVAILABLE: &str = "RTS reset not available on this port, use CMD_REBOOT";
const STREAM_PUMP_MS: u64 = 20;
const STREAM_MAX_COMMANDS: usize = 500;
const REBOOT_FRAME: [u8; 7] = [19, b'r', b'e', b'b', b'o', b'o', b't'];
const RESET_WAIT_MS: u64 = 5_000;
const RECONNECT_WAIT_MS: u64 = 5_000;
const RECONNECT_TRIES: usize = 6;
/// HELLO `clock` after SET_CLOCK, until the next boot.
const CLOCK_SET: u8 = 2;
const READ_WAIT_MS: u64 = 10_000;

/// Draws the RTS reset offset in milliseconds from `seed`: 150 to 2500 ms,
/// deterministic (splitmix64), so a trial's seed fixes its offset before it runs.
pub fn seeded_offset_ms(seed: u64) -> u64 {
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    RTS_OFFSET_MIN_MS + x % (RTS_OFFSET_MAX_MS - RTS_OFFSET_MIN_MS + 1)
}

/// What the post-reset journal check is judged on.
pub struct JournalCheck<'a> {
    pub journal_before: u32,
    pub cursor: u32,
    pub pushed: &'a [(u32, ApiEvent)],
    pub journal_after: u32,
    pub status: u8,
    pub first_after: u32,
    pub next_after: u32,
    pub read: &'a [(u32, ApiEvent)],
}

/// Judges the journal after the reset against the events pushed during the
/// stream. Returns a line for `notes.txt`, or the failure reason.
pub fn check_journal(c: &JournalCheck<'_>) -> Result<String, String> {
    let Some((last_seq, last_ev)) = c.pushed.last() else {
        return Err("no events pushed during the stream".into());
    };
    if c.journal_after != c.journal_before {
        if c.status != GAP {
            return Err(format!(
                "journal ID changed from {:08x} to {:08x} but old cursor {:08x}:{} did not get GAP (status {})",
                c.journal_before,
                c.journal_after,
                c.journal_before,
                c.cursor,
                status_name(c.status)
            ));
        }
        return Ok(format!(
            "new journal ID {:08x} (was {:08x}), GAP for old cursor {:08x}:{} reported, allowed",
            c.journal_after, c.journal_before, c.journal_before, c.cursor
        ));
    }
    if c.next_after < c.cursor {
        return Err(format!(
            "sequence numbers reused under journal {:08x}: next sequence went backwards from {} to {}",
            c.journal_before, c.cursor, c.next_after
        ));
    }
    let rotated = c.first_after > c.cursor;
    if c.status == GAP && !rotated {
        return Err(format!(
            "GAP for cursor {} the journal still holds (first {}, next {})",
            c.cursor, c.first_after, c.next_after
        ));
    }
    if c.status != GAP && rotated {
        return Err(format!(
            "cursor {} is below first sequence {} but READ_EVENTS returned {}",
            c.cursor,
            c.first_after,
            status_name(c.status)
        ));
    }
    if c.status != OK && c.status != GAP {
        return Err(format!(
            "READ_EVENTS for old cursor returned {}",
            status_name(c.status)
        ));
    }
    let start = if c.status == GAP {
        c.first_after
    } else {
        c.cursor
    };
    if c.next_after < start {
        return Err(format!(
            "next sequence {} is below the journal start {}",
            c.next_after, start
        ));
    }
    let want: Vec<u32> = (start..c.next_after).collect();
    let got: Vec<u32> = c.read.iter().map(|(seq, _)| *seq).collect();
    if got != want {
        let first = got.first().copied();
        let last = got.last().copied();
        return Err(format!(
            "events not consecutive from {} to {}: read {} events (first {:?}, last {:?})",
            start,
            c.next_after,
            got.len(),
            first,
            last
        ));
    }
    for (seq, ev) in c.pushed {
        if let Some((_, got)) = c.read.iter().find(|(s, _)| s == seq)
            && got != ev
        {
            return Err(format!(
                "sequence number {seq} reused under journal {:08x}: pushed event differs from the journal event",
                c.journal_before
            ));
        }
    }
    if *last_seq < c.first_after {
        return Err(format!(
            "last pushed event at seq {last_seq} lost after rotation: first sequence {} advanced past it",
            c.first_after
        ));
    }
    match c.read.iter().find(|(seq, _)| seq == last_seq) {
        None => {
            return Err(format!(
                "last pushed event at seq {last_seq} lost after reset: not readable (journal holds {start}..{})",
                c.next_after
            ));
        }
        Some((_, got)) if got != last_ev => {
            return Err(format!(
                "sequence number {last_seq} reused under journal {:08x}: pushed event differs from the journal event",
                c.journal_before
            ));
        }
        Some(_) => {}
    }
    let mut rotated_out = 0usize;
    let mut retained = 0usize;
    for (seq, ev) in c.pushed {
        if *seq < c.first_after {
            rotated_out += 1;
            continue;
        }
        retained += 1;
        match c.read.iter().find(|(s, _)| s == seq) {
            None => {
                return Err(format!(
                    "event pushed at seq {seq} lost after reset (journal holds {start}..{})",
                    c.next_after
                ));
            }
            Some((_, got)) if got != ev => {
                return Err(format!(
                    "sequence number {seq} reused under journal {:08x}: pushed event differs from the journal event",
                    c.journal_before
                ));
            }
            Some(_) => {}
        }
    }
    if c.status == GAP {
        Ok(format!(
            "same journal {:08x}, cursor rotated out: GAP reported, first sequence now {}, {rotated_out} pushed events rotated out, {retained} retained and present",
            c.journal_before, c.first_after
        ))
    } else {
        Ok(format!(
            "same journal {:08x}, {} pushed events present in order from cursor {} to {}",
            c.journal_before,
            c.pushed.len(),
            c.cursor,
            c.next_after
        ))
    }
}

pub struct C3 {
    run: u32,
    invite: Invite,
    rts_seed: Option<u64>,
}

impl C3 {
    pub fn new(run: u32, invite: Invite) -> Self {
        C3 {
            run,
            invite,
            rts_seed: None,
        }
    }

    /// Requests a hardware serial RTS reset mid-stream at the offset drawn from `seed`.
    pub fn with_rts_seed(mut self, seed: u64) -> Self {
        self.rts_seed = Some(seed);
        self
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        clock: &C,
    ) -> Result<Verdict, BenchError> {
        let mk = nodes.role(MKCOMPANION)?;
        nodes.note(format!("bench c3 run {}", self.run));
        if self.rts_seed.is_some() && nodes.native_usb_cdc(mk) {
            nodes.note(RTS_UNAVAILABLE);
            return Ok(Verdict::NotRun(RTS_UNAVAILABLE.into()));
        }
        let use_rts = self.rts_seed.is_some() && nodes.has_rts(mk);
        let rts_offset = self.rts_seed.map(seeded_offset_ms);
        match (self.rts_seed, rts_offset) {
            (Some(seed), Some(offset)) if use_rts => nodes.note(format!(
                "reset: hardware serial RTS seed {seed}, offset {offset} ms into the stream (before the run)"
            )),
            (Some(seed), Some(offset)) => nodes.note(format!(
                "reset: hardware serial RTS seed {seed}, offset {offset} ms requested, but {} has no serial line; using CMD_REBOOT after the stream (before the run)",
                nodes.nodes[mk].spec.name
            )),
            _ => nodes.note("reset: CMD_REBOOT after the stream (before the run)"),
        }
        nodes.check_settings_now(mk).await?;
        let inv_text = self.invite.to_text();
        let channel = channel_hash(&self.invite.secret);

        let first_hello;
        let journal;
        let cursor;
        let pushed;
        let reboot_err;
        let stream_note;
        let reset_note;
        {
            let mut s = LinkSession::new(nodes, mk, clock.clone())?;
            if let Err(e) = s.hello().await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion HELLO: {e}")));
            }
            if let Err(e) = s.set_clock(self.run).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion SET_CLOCK: {e}")));
            }
            if let Err(e) = s.configure_invite(inv_text.as_bytes()).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion join: {e}")));
            }
            first_hello = match s.hello().await {
                Ok(h) => h,
                Err(e) => return Ok(Verdict::Inconclusive(format!("mkcompanion HELLO: {e}"))),
            };
            journal = first_hello.journal_id;
            cursor = first_hello.next_sequence;
            let mut out: Vec<(u32, ApiEvent)> = Vec::new();
            if use_rts {
                let offset = rts_offset.expect("offset with seed");
                let start = clock.now_ms();
                let due = start.saturating_add(offset);
                let mut commands = 0usize;
                loop {
                    let now = clock.now_ms();
                    if now >= due {
                        break;
                    }
                    if commands >= STREAM_MAX_COMMANDS {
                        return Ok(Verdict::Inconclusive(format!(
                            "stream did not reach the seeded reset offset {offset} ms in {STREAM_MAX_COMMANDS} commands"
                        )));
                    }
                    let remaining = due - now;
                    let step = tokio::select! {
                        biased;
                        r = s.report_events_into(&mut out) => Some(r),
                        _ = clock.sleep_ms(remaining) => None,
                    };
                    match step {
                        Some(Ok(())) => {
                            commands += 1;
                        }
                        Some(Err(e)) => {
                            return Ok(Verdict::Inconclusive(format!(
                                "mkcompanion ReportState command {}: {e}",
                                commands + 1
                            )));
                        }
                        None => break,
                    }
                    let now = clock.now_ms();
                    if now >= due {
                        break;
                    }
                    clock.sleep_ms(STREAM_PUMP_MS.min(due - now)).await;
                }
                let elapsed = clock.now_ms().saturating_sub(start);
                let count = out.len();
                match s.pulse_rts(RTS_HOLD_MS).await {
                    Ok(true) => {}
                    Ok(false) => {
                        return Ok(Verdict::Inconclusive(
                            "hardware RTS reset: node has no serial line".into(),
                        ));
                    }
                    Err(e) => {
                        return Ok(Verdict::Inconclusive(format!("hardware RTS reset: {e}")));
                    }
                }
                stream_note = format!(
                    "mkcompanion: hardware RTS stream sent {commands} ReportState commands, companion pushed {count} events"
                );
                reset_note = format!(
                    "mkcompanion: hardware RTS reset over the serial line after {elapsed} ms (seeded offset {offset} ms)"
                );
                reboot_err = None;
            } else {
                for i in 1..=STREAM_COMMANDS {
                    match s.report_events().await {
                        Ok(events) => out.extend(events),
                        Err(e) => {
                            return Ok(Verdict::Inconclusive(format!(
                                "mkcompanion ReportState command {i}: {e}"
                            )));
                        }
                    }
                }
                stream_note = format!(
                    "mkcompanion: sent {STREAM_COMMANDS} ReportState commands, companion pushed {} events",
                    out.len()
                );
                reset_note = String::new();
                reboot_err = s.send_frame(&REBOOT_FRAME).await.err();
            }
            pushed = out;
        }
        nodes.note(format!(
            "mkcompanion: joined channel {channel:02x}, starting cursor {:08x}:{} (first sequence {})",
            first_hello.journal_id, first_hello.next_sequence, first_hello.first_sequence
        ));
        let range = match (pushed.first(), pushed.last()) {
            (Some(a), Some(b)) => format!(" (seq {}..{})", a.0, b.0),
            _ => String::new(),
        };
        nodes.note(format!("{stream_note}{range}"));
        if let Some(e) = reboot_err {
            nodes.note(format!("mkcompanion: reboot frame: {e}"));
        }
        if !reset_note.is_empty() {
            nodes.note(reset_note);
        }
        nodes.disconnect(mk);
        nodes.note("mkcompanion: reset, port closed");
        nodes.sleep(RESET_WAIT_MS).await;
        let mut last_err = None;
        let mut connected = false;
        for attempt in 1..=RECONNECT_TRIES {
            match nodes.connect(mk).await {
                Ok(()) => {
                    connected = true;
                    break;
                }
                Err(e) => {
                    nodes.note(format!(
                        "mkcompanion: reconnect attempt {attempt} failed: {e}"
                    ));
                    last_err = Some(e);
                    if attempt < RECONNECT_TRIES {
                        nodes.sleep(RECONNECT_WAIT_MS).await;
                    }
                }
            }
        }
        if !connected {
            return Err(last_err.expect("connect error"));
        }
        nodes.note("mkcompanion: port reopened");

        let (hello_after, status, first_after, next_after, read, st) = {
            let mut s = LinkSession::new(nodes, mk, clock.clone())?;
            let h = match s.hello().await {
                Ok(h) => h,
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!(
                        "mkcompanion HELLO after reset: {e}"
                    )));
                }
            };
            if h.clock == CLOCK_SET {
                return Ok(Verdict::Inconclusive(
                    "radio did not reset: HELLO after the reset still reports the clock set".into(),
                ));
            }
            if let Err(e) = s.set_clock(self.run).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion SET_CLOCK: {e}")));
            }
            let st = match s.status().await {
                Ok(st) => st,
                Err(e) => return Ok(Verdict::Inconclusive(format!("mkcompanion STATUS: {e}"))),
            };
            let (status, first, next, events) =
                match s.read_events_from(journal, cursor, READ_WAIT_MS).await {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(Verdict::Inconclusive(format!(
                            "mkcompanion READ_EVENTS: {e}"
                        )));
                    }
                };
            (h, status, first, next, events, st)
        };
        nodes.note(format!(
            "HELLO after reset: journal {:08x}, first {}, next {}; READ_EVENTS old cursor {:08x}:{cursor} status {}, {} events",
            hello_after.journal_id,
            hello_after.first_sequence,
            hello_after.next_sequence,
            journal,
            status_name(status),
            read.len()
        ));

        let mut failed: Vec<String> = Vec::new();
        let check = check_journal(&JournalCheck {
            journal_before: journal,
            cursor,
            pushed: &pushed,
            journal_after: hello_after.journal_id,
            status,
            first_after,
            next_after,
            read: &read,
        });
        match check {
            Ok(s) => nodes.note(format!("journal after reset: pass, {s}")),
            Err(s) => {
                nodes.note(format!("journal after reset: FAIL, {s}"));
                failed.push(format!("journal after reset: {s}"));
            }
        }
        if st.faults != 0 || st.last_error != 0 {
            let s = format!("faults 0x{:02x}, last error {}", st.faults, st.last_error);
            nodes.note(format!("no faults after reset: FAIL, {s}"));
            failed.push(format!("no faults after reset: {s}"));
        } else {
            nodes.note("no faults after reset: pass, faults 0x00, last error 0");
        }
        Ok(Verdict::from_checks(failed, Vec::new()))
    }
}

impl Scenario for C3 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn roles(&self) -> &'static [&'static str] {
        &[MKCOMPANION]
    }

    fn reboot_roles(&self) -> &'static [&'static str] {
        &[MKCOMPANION]
    }

    fn meshkeep_roles(&self) -> &'static [&'static str] {
        &[MKCOMPANION]
    }

    fn plan(&self) -> Vec<Planned> {
        vec![
            Planned {
                role: MKCOMPANION,
                what: format!(
                    "HELLO, SET_CLOCK {}, CONFIGURE invite for channel {:02x}, HELLO cursor, stream ReportState commands recording every pushed event{}",
                    self.run,
                    channel_hash(&self.invite.secret),
                    match self.rts_seed {
                        Some(seed) => format!(
                            "; with a serial line reset over RTS at the offset drawn from seed {seed} ({} ms)",
                            seeded_offset_ms(seed)
                        ),
                        None => format!(" ({STREAM_COMMANDS} commands) then CMD_REBOOT"),
                    }
                ),
                raw: Vec::new(),
            },
            Planned {
                role: MKCOMPANION,
                what: "reset the radio, reconnect, HELLO and READ_EVENTS from the starting cursor; check the journal against the pushed events for lost or reused sequence numbers".into(),
                raw: Vec::new(),
            },
        ]
    }

    async fn run<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        clock: &C,
    ) -> Verdict {
        match self.steps(nodes, clock).await {
            Ok(v) => v,
            Err(e) => Verdict::Inconclusive(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(seqs: impl Iterator<Item = u32>) -> Vec<(u32, ApiEvent)> {
        seqs.map(|seq| {
            (
                seq,
                ApiEvent::ChannelRemoved {
                    channel: Some(seq as u8),
                },
            )
        })
        .collect()
    }

    #[test]
    fn next_sequence_going_backwards_fails() {
        let pushed = events(1578..=1600);
        let c = JournalCheck {
            journal_before: 0x11,
            cursor: 1578,
            pushed: &pushed,
            journal_after: 0x11,
            status: GAP,
            first_after: 1500,
            next_after: 1568,
            read: &[],
        };
        let err = check_journal(&c).unwrap_err();
        assert!(err.contains("went backwards from 1578 to 1568"), "{err}");
    }

    #[test]
    fn healthy_rotation_passes() {
        let pushed = events(100..=114);
        let read = events(110..=114);
        let c = JournalCheck {
            journal_before: 0x22,
            cursor: 100,
            pushed: &pushed,
            journal_after: 0x22,
            status: GAP,
            first_after: 110,
            next_after: 115,
            read: &read,
        };
        let ok = check_journal(&c).unwrap();
        assert!(ok.contains("cursor rotated out"), "{ok}");
        assert!(ok.contains("10 pushed events rotated out"), "{ok}");
        assert!(ok.contains("5 retained and present"), "{ok}");
    }

    #[test]
    fn gap_for_a_cursor_the_journal_still_holds_fails() {
        let pushed = events(10..=14);
        let read = events(5..=19);
        let c = JournalCheck {
            journal_before: 0x33,
            cursor: 10,
            pushed: &pushed,
            journal_after: 0x33,
            status: GAP,
            first_after: 5,
            next_after: 20,
            read: &read,
        };
        let err = check_journal(&c).unwrap_err();
        assert!(
            err.contains("GAP for cursor 10 the journal still holds"),
            "{err}"
        );
    }

    #[test]
    fn non_consecutive_read_fails() {
        let pushed = events(5..=10);
        let mut read = events(5..=10);
        read.remove(2);
        let c = JournalCheck {
            journal_before: 0x44,
            cursor: 5,
            pushed: &pushed,
            journal_after: 0x44,
            status: OK,
            first_after: 0,
            next_after: 11,
            read: &read,
        };
        let err = check_journal(&c).unwrap_err();
        assert!(err.contains("events not consecutive from 5 to 11"), "{err}");
    }

    #[test]
    fn rotation_that_drops_every_pushed_event_fails() {
        let pushed = events(1..=20);
        let c = JournalCheck {
            journal_before: 0x55,
            cursor: 1,
            pushed: &pushed,
            journal_after: 0x55,
            status: GAP,
            first_after: 21,
            next_after: 21,
            read: &[],
        };
        let err = check_journal(&c).unwrap_err();
        assert!(
            err.contains("last pushed event at seq 20 lost after rotation"),
            "{err}"
        );
    }

    #[test]
    fn rotation_that_keeps_some_but_not_the_last_pushed_event_fails() {
        let pushed = events(1..=25);
        let read = events(20..=22);
        let c = JournalCheck {
            journal_before: 0x56,
            cursor: 1,
            pushed: &pushed,
            journal_after: 0x56,
            status: GAP,
            first_after: 20,
            next_after: 23,
            read: &read,
        };
        let err = check_journal(&c).unwrap_err();
        assert!(
            err.contains("last pushed event at seq 25 lost after reset"),
            "{err}"
        );
        assert!(!err.contains("0 retained"));
    }

    #[test]
    fn zero_pushed_events_fails() {
        let pushed = Vec::new();
        let read = Vec::new();
        let c = JournalCheck {
            journal_before: 0x66,
            cursor: 1,
            pushed: &pushed,
            journal_after: 0x66,
            status: OK,
            first_after: 0,
            next_after: 1,
            read: &read,
        };
        let err = check_journal(&c).unwrap_err();
        assert!(err.contains("no events pushed during the stream"), "{err}");
    }

    #[test]
    fn seeded_offset_is_deterministic_and_in_range() {
        for seed in [0u64, 1, 20261219, u64::MAX] {
            let a = seeded_offset_ms(seed);
            assert_eq!(a, seeded_offset_ms(seed));
            assert!(
                (RTS_OFFSET_MIN_MS..=RTS_OFFSET_MAX_MS).contains(&a),
                "{seed}: {a}"
            );
        }
    }
}

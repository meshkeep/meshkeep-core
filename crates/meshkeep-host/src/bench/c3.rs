//! Bench c3: companion journal reset trial.
//!
//! Joins the invite's channel, streams `ReportState` commands and records every
//! event the companion pushes, with its sequence number. Resets the radio,
//! reconnects and checks the journal against the pushed events:
//!
//! - same journal ID: every pushed event the ring still should hold must be
//!   readable from the starting cursor with the same content. A lost event or
//!   a sequence number reused for a different event fails;
//! - a cursor rotated out of the ring (first sequence past it) gives a GAP
//!   with the same ID, reported, with the retained pushed events checked;
//! - a new journal ID with a GAP for the old cursor is allowed and reported;
//! - faults or a nonzero last error after the reset fail.

use meshkeep_core::api::Event as ApiEvent;
use meshkeep_core::proto::client::status_name;
use meshkeep_core::proto::{GAP, OK};
use meshkeep_core::{Invite, channel_hash};

use super::rig::{LinkSession, MKCOMPANION};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "c3";
/// ReportState commands sent during the stream.
pub const STREAM_COMMANDS: usize = 20;
const REBOOT_FRAME: [u8; 7] = [19, b'r', b'e', b'b', b'o', b'o', b't'];
const RESET_WAIT_MS: u64 = 5_000;
const READ_WAIT_MS: u64 = 10_000;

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
}

impl C3 {
    pub fn new(run: u32, invite: Invite) -> Self {
        C3 { run, invite }
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        clock: &C,
    ) -> Result<Verdict, BenchError> {
        let mk = nodes.role(MKCOMPANION)?;
        nodes.note(format!("bench c3 run {}", self.run));
        nodes.check_settings_now(mk).await?;
        let inv_text = self.invite.to_text();
        let channel = channel_hash(&self.invite.secret);

        let first_hello;
        let journal;
        let cursor;
        let pushed;
        let reboot_err;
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
            pushed = out;
            reboot_err = s.send_frame(&REBOOT_FRAME).await.err();
        }
        nodes.note(format!(
            "mkcompanion: joined channel {channel:02x}, starting cursor {:08x}:{} (first sequence {})",
            first_hello.journal_id, first_hello.next_sequence, first_hello.first_sequence
        ));
        let range = match (pushed.first(), pushed.last()) {
            (Some(a), Some(b)) => format!(" (seq {}..{})", a.0, b.0),
            _ => String::new(),
        };
        nodes.note(format!(
            "mkcompanion: sent {STREAM_COMMANDS} ReportState commands, companion pushed {} events{range}",
            pushed.len()
        ));
        if let Some(e) = reboot_err {
            nodes.note(format!("mkcompanion: reboot frame: {e}"));
        }
        nodes.disconnect(mk);
        nodes.note("mkcompanion: reset, port closed");
        nodes.sleep(RESET_WAIT_MS).await;
        nodes.connect(mk).await?;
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
                    "HELLO, SET_CLOCK {}, CONFIGURE invite for channel {:02x}, HELLO cursor, send {STREAM_COMMANDS} ReportState commands recording every pushed event",
                    self.run,
                    channel_hash(&self.invite.secret)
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

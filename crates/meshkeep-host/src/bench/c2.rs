//! Bench c2: the companion survives a reset, and a resend with the same
//! client reference queues only one message.
//!
//! Two runs on the same bench: first the radio is reset after the flood,
//! then second the radio is reset before the Send is acknowledged and the
//! Send is repeated with the same reference. Each run passes when exactly
//! one message with its text is announced, and the journal shows Sent then
//! Stored (n >= 1) for it. The observer check is reported as not run when no
//! observer companion is on the bench, and a clean run is then NOT RUN, not PASS.

use meshkeep_core::api::{Command, Event as ApiEvent, FORMAT_2};
use meshkeep_core::link::{self, LinkKind};
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::raw::PT_GRP_DATA;
use meshkeep_core::record::{Content, Opened};
use meshkeep_core::{Invite, MemberKeys, channel, channel_hash, content_hash};

use super::c1::{test_reference, test_text, wait_and_pump};
use super::compat::Heard;
use super::rig::{DEPOT, LinkSession, MKCOMPANION, REPEATER};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "c2";

/// How long the port stays closed after each reset. A companion still
/// starting when the depot first announces the message (`HOLD`, 20 s after
/// the flood) hears its second announcement `ANN_GAP` (60 s) later, so the
/// wait covers both with room for the start (spec #343: a Wio Tracker L1
/// takes about 20 s to start).
pub const RESET_WAIT_MS: u64 = 100_000;

/// How long the companion has after the reset before the resend to answer.
const RESET_ANSWER_MS: u64 = 40_000;

const REBOOT_FRAME: [u8; 7] = [19, b'r', b'e', b'b', b'o', b'o', b't'];

pub struct C2 {
    run: u32,
    invite: Invite,
    host_depot_dir: Option<std::path::PathBuf>,
}

impl C2 {
    pub fn new(run: u32, invite: Invite) -> Self {
        C2 {
            run,
            invite,
            host_depot_dir: None,
        }
    }

    /// Where the host depot keeps its state between runs. Without one each
    /// run starts a new store in the system temporary directory.
    pub fn with_host_depot_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.host_depot_dir = Some(dir);
        self
    }

    async fn steps<K: Connector, C: HostClock>(
        &mut self,
        nodes: &mut Nodes<K, C>,
        clock: &C,
    ) -> Result<Verdict, BenchError> {
        let mk = nodes.role(MKCOMPANION)?;
        let dep = nodes.role(DEPOT)?;
        let rep = nodes.role(REPEATER)?;
        let aux_observer = nodes
            .nodes
            .iter()
            .position(|n| n.spec.role == "observer" || n.spec.role == "companion");
        nodes.note(format!("bench c2 run {}", self.run));
        nodes.check_settings_now(mk).await?;
        let dep_is_cli = nodes.nodes[dep].is_cli;
        let depot_id = match self.invite.depots.first().copied() {
            Some(d) => d,
            None => {
                return Ok(Verdict::Inconclusive(
                    "invite names no depot to join".into(),
                ));
            }
        };
        let mut host = if dep_is_cli {
            None
        } else {
            Some(super::rig::open_host_depot(
                self.host_depot_dir.as_deref(),
                self.invite.secret.0,
                depot_id,
                self.run,
            )?)
        };
        let observer = if dep_is_cli { aux_observer } else { Some(dep) };
        let keys = MemberKeys::derive(&self.invite.secret);
        let channel = channel_hash(&self.invite.secret);
        let inv_text = self.invite.to_text();
        let mut failed: Vec<String> = Vec::new();
        let mut not_run: Vec<String> = Vec::new();
        let mut result = |nodes: &Nodes<K, C>, part: &str, r: Result<String, String>| match r {
            Ok(s) => nodes.note(format!("{part}: pass, {s}")),
            Err(s) => {
                nodes.note(format!("{part}: FAIL, {s}"));
                failed.push(format!("{part}: {s}"));
            }
        };

        for (run_no, tag) in [(1u32, "reset-after-flood"), (2u32, "reset-before-ack")] {
            let text = test_text(self.run, &format!("c2 {tag}"));
            let reference = test_reference(self.run, 100 + run_no);
            let part_prefix = format!("run {tag}");
            let mut run_heard: Vec<Heard> = Vec::new();

            // Prepare a Meshkeep session. The second run's channel was persisted
            // by the first, so only the first run sends the invite.
            let (journal, cursor) = {
                let mut s = LinkSession::new(nodes, mk, clock.clone())?;
                let h = match s.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(Verdict::Inconclusive(format!("HELLO: {e}"))),
                };
                if let Err(e) = s.set_clock(self.run).await {
                    return Ok(Verdict::Inconclusive(format!("SET_CLOCK: {e}")));
                }
                if run_no == 1
                    && let Err(e) = s.configure_invite(inv_text.as_bytes()).await
                {
                    return Ok(Verdict::Inconclusive(format!("join: {e}")));
                }
                (h.journal_id, h.next_sequence)
            };

            if run_no == 1 {
                // Send, then wait until the flood has gone out (Sent in the journal),
                // then reset the radio after the flood.
                let sent_before_reset = {
                    let mut s = LinkSession::new(nodes, mk, clock.clone())?;
                    let cmd = Command::Send {
                        channel: Some(channel),
                        reference,
                        text: &text,
                    };
                    let bytes = cmd
                        .encode(FORMAT_2)
                        .map_err(|e| BenchError::Config(format!("encode Send: {e:?}")))?;
                    if let Err(e) = s.command(&bytes).await {
                        return Ok(Verdict::Inconclusive(format!("Send: {e}")));
                    }
                    // Wait until the flood has gone out (Sent in the journal) before
                    // resetting, so the reset is after the flood and not before it.
                    let mut live = cursor;
                    let deadline = clock.now_ms().saturating_add(10_000);
                    let mut message_id = None;
                    let mut sent = false;
                    loop {
                        let (_st, _f, _n, evs) =
                            match s.read_events_from(journal, live, 1_000).await {
                                Ok(v) => v,
                                Err(_) => break,
                            };
                        for (seq, ev) in &evs {
                            if *seq + 1 > live {
                                live = *seq + 1;
                            }
                            match ev {
                                ApiEvent::Queued {
                                    id, reference: r, ..
                                } if *r == reference => message_id = Some(*id),
                                ApiEvent::State {
                                    id,
                                    state: OutboxState::Sent,
                                    ..
                                } if Some(*id) == message_id => sent = true,
                                _ => {}
                            }
                        }
                        if sent || clock.now_ms() >= deadline {
                            break;
                        }
                        if evs.is_empty() {
                            clock.sleep_ms(200).await;
                        }
                    }
                    let reboot_err = s.send_frame(&REBOOT_FRAME).await.err();
                    (sent, reboot_err)
                };
                let (sent_before_reset, reboot_err) = sent_before_reset;
                if let Some(e) = reboot_err {
                    nodes.note(format!("mkcompanion: reboot frame: {e}"));
                }
                nodes.disconnect(mk);
                nodes.note(format!(
                    "mkcompanion: sent {text:?} ref {}, flood {}, reset after the flood, port closed",
                    crate::depot_cmd::hex(&reference),
                    if sent_before_reset { "sent" } else { "not seen sent" }
                ));
            } else {
                // Reset before the Send is acknowledged: write the first frame, then
                // reboot immediately, reconnect and repeat the same reference.
                {
                    let mut s = LinkSession::new(nodes, mk, clock.clone())?;
                    let cmd = Command::Send {
                        channel: Some(channel),
                        reference,
                        text: &text,
                    };
                    let bytes = cmd
                        .encode(FORMAT_2)
                        .map_err(|e| BenchError::Config(format!("encode Send: {e:?}")))?;
                    if let Err(e) = s.command_start_only(&bytes).await {
                        return Ok(Verdict::Inconclusive(format!("Send: {e}")));
                    }
                    let _ = s.send_frame(&REBOOT_FRAME).await;
                }
                nodes.disconnect(mk);
                nodes.note(format!(
                    "mkcompanion: sent {text:?} ref {} and reset before the reply, port closed",
                    crate::depot_cmd::hex(&reference)
                ));
                wait_and_pump(nodes, observer, host.as_mut(), clock, 5_000, &mut run_heard).await?;
                // A companion with a long journal takes over 10 s to start
                // (spec #343): keep asking until it answers, pumping the host
                // depot meanwhile. A settings refusal is never retried.
                let deadline = clock.now_ms().saturating_add(RESET_ANSWER_MS);
                loop {
                    match nodes.connect(mk).await {
                        Ok(()) => break,
                        Err(BenchError::Radio(..)) if clock.now_ms() < deadline => {
                            wait_and_pump(
                                nodes,
                                observer,
                                host.as_mut(),
                                clock,
                                1_000,
                                &mut run_heard,
                            )
                            .await?;
                        }
                        Err(e) => return Err(e),
                    }
                }
                {
                    let mut s = LinkSession::new(nodes, mk, clock.clone())?;
                    if let Err(e) = s.hello().await {
                        return Ok(Verdict::Inconclusive(format!("HELLO after reset: {e}")));
                    }
                    if let Err(e) = s.set_clock(self.run).await {
                        return Ok(Verdict::Inconclusive(format!("SET_CLOCK: {e}")));
                    }
                    let cmd = Command::Send {
                        channel: Some(channel),
                        reference,
                        text: &text,
                    };
                    let bytes = cmd
                        .encode(FORMAT_2)
                        .map_err(|e| BenchError::Config(format!("encode Send: {e:?}")))?;
                    if let Err(e) = s.command(&bytes).await {
                        return Ok(Verdict::Inconclusive(format!("resend Send: {e}")));
                    }
                }
                nodes.note(format!(
                    "mkcompanion: reopened and resent {text:?} with the same ref {}",
                    crate::depot_cmd::hex(&reference)
                ));
            }

            // Close the port and let the radio finish on its own.
            nodes.disconnect(mk);
            wait_and_pump(
                nodes,
                observer,
                host.as_mut(),
                clock,
                RESET_WAIT_MS,
                &mut run_heard,
            )
            .await?;

            nodes.connect(mk).await?;
            let (hello2, status, events) = {
                let mut s = LinkSession::new(nodes, mk, clock.clone())?;
                let h = match s.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(Verdict::Inconclusive(format!("HELLO reopen: {e}"))),
                };
                if let Err(e) = s.set_clock(self.run).await {
                    return Ok(Verdict::Inconclusive(format!("SET_CLOCK: {e}")));
                }
                match s.read_events_from(journal, cursor, 10_000).await {
                    Ok((st, _, _, evs)) => (h, st, evs),
                    Err(e) => {
                        return Ok(Verdict::Inconclusive(format!("READ_EVENTS: {e}")));
                    }
                }
            };
            let _ = (status, hello2);
            nodes.note(format!(
                "{tag}: READ_EVENTS replayed {} events from cursor {cursor}",
                events.len()
            ));

            let ids_with_text: Vec<_> = {
                let mut v = Vec::new();
                for (_, ev) in &events {
                    if let ApiEvent::Queued { id, text: t, .. } = ev
                        && (*t == text || t.contains(tag))
                        && !v.contains(id)
                    {
                        v.push(*id);
                    }
                }
                v
            };
            let journal_one = if ids_with_text.len() == 1 {
                let id = ids_with_text[0];
                let mut sent = None;
                let mut stored = None;
                let mut stored_n = 0u8;
                for (i, (seq, ev)) in events.iter().enumerate() {
                    if let ApiEvent::State { id: got, state, .. } = ev
                        && *got == id
                    {
                        match state {
                            OutboxState::Sent if sent.is_none() => sent = Some((i, *seq)),
                            OutboxState::Stored(n) if stored.is_none() => {
                                stored = Some((i, *seq));
                                stored_n = *n;
                            }
                            _ => {}
                        }
                    }
                }
                match (sent, stored) {
                    (Some((si, sseq)), Some((ti, tseq))) if si < ti && stored_n >= 1 => {
                        Ok(format!(
                            "one message queued, Sent seq {sseq} then Stored ({stored_n}) seq {tseq}"
                        ))
                    }
                    (None, _) => Err("one message queued but no Sent state".into()),
                    (_, None) => Err("one message queued but no Stored state".into()),
                    _ => Err(format!("Stored n was {stored_n}, want at least 1")),
                }
            } else if ids_with_text.is_empty() {
                Err("no message with that text in the journal".into())
            } else {
                Err(format!(
                    "{} distinct messages with that text were queued, want 1",
                    ids_with_text.len()
                ))
            };
            result(
                nodes,
                &format!("{part_prefix}: exactly one message announced"),
                journal_one,
            );

            // On-air/observer evidence when a stock companion is present.
            if observer.is_some() {
                let (count, announced) = on_air_messages(&run_heard, &keys, &text, depot_id);
                let r = if count == 1 {
                    if announced {
                        Ok(
                            "exactly one message with that text on air, named by an announcement"
                                .into(),
                        )
                    } else {
                        Err("the message was on air but no announcement named it".into())
                    }
                } else if count == 0 {
                    Err("no message with that text was heard on air".into())
                } else {
                    Err(format!(
                        "{count} distinct messages with that text were heard on air, want 1"
                    ))
                };
                result(nodes, &format!("{part_prefix}: announced on air once"), r);
            } else {
                nodes.note(format!(
                    "{part_prefix}: announced on air once: not run, no observer companion on this bench"
                ));
                not_run.push(format!(
                    "{part_prefix}: announced on air once: no observer companion on this bench"
                ));
            }

            if run_no == 1 {
                // Leave the connection usable for the second run's fresh session.
                // Nothing to do: nodes.connect above reopened it.
            }
        }

        let _ = rep;
        Ok(Verdict::from_checks(failed, not_run))
    }
}

/// Distinct message identities with `text` heard in GRP_DATA packets, and
/// whether at least one of their packet prefixes was named by an announcement.
fn on_air_messages(
    heard: &[Heard],
    keys: &MemberKeys,
    text: &str,
    depot: meshkeep_core::DepotId,
) -> (usize, bool) {
    let prefixes = announced_prefixes(heard, keys, depot);
    let mut seen: Vec<([u8; 4], u16, u32, String)> = Vec::new();
    let mut named: Vec<bool> = Vec::new();
    for h in heard {
        let Some(p) = h.pkt.as_ref() else {
            continue;
        };
        if p.payload_type != PT_GRP_DATA {
            continue;
        }
        let Ok(rec) = channel::open(keys, &p.payload) else {
            continue;
        };
        let Ok(Opened::Known { hdr, content, .. }) = meshkeep_core::record::open(keys, &rec) else {
            continue;
        };
        if let Content::Text(t) = content
            && t.as_str().contains(text)
        {
            let key = (
                hdr.sender_prefix,
                hdr.sender_epoch,
                hdr.sequence,
                t.to_string(),
            );
            let prefix = content_hash(&p.payload).prefix();
            let in_announcement = prefixes.contains(&prefix);
            if let Some(i) = seen.iter().position(|k| *k == key) {
                named[i] |= in_announcement;
            } else {
                seen.push(key);
                named.push(in_announcement);
            }
        }
    }
    (seen.len(), named.iter().any(|&b| b))
}

/// Prefixes named in any announcement heard.
fn announced_prefixes(
    heard: &[Heard],
    keys: &MemberKeys,
    depot: meshkeep_core::DepotId,
) -> Vec<meshkeep_core::Prefix> {
    let mut out = Vec::new();
    let lk = keys.link(depot);
    for h in heard {
        let Some(p) = h.pkt.as_ref() else {
            continue;
        };
        if p.payload_type != meshkeep_core::PT_RAW_CUSTOM {
            continue;
        }
        let Ok(hdr) = link::peek(&p.payload) else {
            continue;
        };
        if hdr.kind != LinkKind::Announce {
            continue;
        }
        let Ok((_, body)) = link::open(&lk, &p.payload, 0, true) else {
            continue;
        };
        if let Ok(ann) = link::Announce::decode_body(&body) {
            for pref in &ann.prefixes {
                if !out.contains(pref) {
                    out.push(*pref);
                }
            }
        }
    }
    out
}

impl Scenario for C2 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn roles(&self) -> &'static [&'static str] {
        &[MKCOMPANION, DEPOT, REPEATER]
    }

    fn cli_roles(&self) -> &'static [&'static str] {
        &[REPEATER]
    }

    fn probe_roles(&self) -> &'static [&'static str] {
        &[DEPOT]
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
                    "run 1: join channel {:02x}, send {}, wait for the flood, reset the radio, wait, reopen, READ_EVENTS",
                    channel_hash(&self.invite.secret),
                    test_text(self.run, "c2 reset-after-flood")
                ),
                raw: Vec::new(),
            },
            Planned {
                role: MKCOMPANION,
                what: format!(
                    "run 2: send {} with ref {}, reset before the reply, reconnect and resend the same reference",
                    test_text(self.run, "c2 reset-before-ack"),
                    crate::depot_cmd::hex(&test_reference(self.run, 102))
                ),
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

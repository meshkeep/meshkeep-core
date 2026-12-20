//! Bench c1: a Meshkeep companion with no app reaches Stored.
//!
//! Roles: `mkcompanion` (our companion), `depot` (either a CLI firmware
//! depot, or a stock companion on which this scenario runs the host depot),
//! and `repeater` (stock repeater). An optional `observer` or `companion`
//! stock companion is read for rx-log evidence; without one, the observer
//! check is reported as not run.
//!
//! Steps: connect and check settings (the harness guard), join from the
//! invite, send with a client reference, close the port, wait on the host
//! clock, reopen, then READ_EVENTS from the journal cursor taken at HELLO.
//! Pass when the journal shows Queued, Sent and then Stored (n >= 1) for
//! the message, and the depot's announcement was heard by an observer when
//! one is present (otherwise the observer check is not run and a clean run
//! is NOT RUN, not PASS).

use meshkeep_companion::Event;
use meshkeep_core::api::{Command, Event as ApiEvent, FORMAT_2};
use meshkeep_core::outbox::OutboxState;
use meshkeep_core::{Invite, channel_hash};

use super::compat::Heard;
use super::rig::{DEPOT, HostDepot, LinkSession, MKCOMPANION, REPEATER};
use super::{BenchError, Connector, Nodes, Planned, Scenario, Verdict};
use crate::clock::HostClock;

pub const NAME: &str = "c1";
/// How long the host waits after the send is flushed, for the depot's HOLD
/// announcement and the return path.
pub const WAIT_MS: u64 = 45_000;

pub fn test_reference(run: u32, counter: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[0..4].copy_from_slice(&run.to_le_bytes());
    r[8..12].copy_from_slice(&counter.to_le_bytes());
    r
}

pub fn test_text(run: u32, tag: &str) -> String {
    format!("mkhost {tag} run {run}")
}

pub struct C1 {
    run: u32,
    invite: Invite,
    host_depot_dir: Option<std::path::PathBuf>,
}

impl C1 {
    pub fn new(run: u32, invite: Invite) -> Self {
        C1 {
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
        nodes.note(format!("bench c1 run {}", self.run));
        nodes.check_settings_now(mk).await?;
        for n in &nodes.nodes {
            let what = if let Some(r) = &n.cli_report {
                format!(
                    "cli {} freq {:.3} MHz bw {:.1} kHz sf {} cr 4/{} tx {} dBm repeat {}",
                    r.ver,
                    r.radio.freq_mhz,
                    r.radio.bw_khz,
                    r.radio.sf,
                    r.radio.cr,
                    r.radio.tx_dbm,
                    if r.repeat { "on" } else { "off" }
                )
            } else if let Some(r) = &n.report {
                format!(
                    "firmware {} freq {} kHz bw {} Hz sf {} cr 4/{} tx {} dBm",
                    r.device.version,
                    r.me.freq_khz,
                    r.me.bw_hz,
                    r.me.sf,
                    r.me.cr,
                    r.me.tx_power_dbm
                )
            } else {
                "not read".into()
            };
            nodes.note(format!(
                "settings {} ({}): {what}",
                n.spec.name, n.spec.role
            ));
        }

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
        let channel = channel_hash(&self.invite.secret);
        let text = test_text(self.run, "c1");
        let reference = test_reference(self.run, 1);
        let mut failed: Vec<String> = Vec::new();
        let mut not_run: Vec<String> = Vec::new();
        let mut result = |nodes: &Nodes<K, C>, part: &str, r: Result<String, String>| match r {
            Ok(s) => nodes.note(format!("{part}: pass, {s}")),
            Err(s) => {
                nodes.note(format!("{part}: FAIL, {s}"));
                failed.push(format!("{part}: {s}"));
            }
        };

        // Join and send. The journal cursor is the sequence before the join's
        // Channel event, so the replay after reopening sees everything.
        let (journal, cursor) = {
            let mut s = LinkSession::new(nodes, mk, clock.clone())?;
            let h = match s.hello().await {
                Ok(h) => h,
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!("mkcompanion HELLO: {e}")));
                }
            };
            if let Err(e) = s.set_clock(self.run).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion SET_CLOCK: {e}")));
            }
            let inv_text = self.invite.to_text();
            if let Err(e) = s.configure_invite(inv_text.as_bytes()).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion join: {e}")));
            }
            let cmd = Command::Send {
                channel: Some(channel),
                reference,
                text: &text,
            };
            let bytes = match cmd.encode(FORMAT_2) {
                Ok(b) => b,
                Err(e) => return Ok(Verdict::Inconclusive(format!("encode Send: {e:?}"))),
            };
            if let Err(e) = s.command(&bytes).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion Send: {e}")));
            }
            (h.journal_id, h.next_sequence)
        };
        nodes.note(format!(
            "mkcompanion: joined channel {channel:02x}, sent ref {}, journal {journal:08x} cursor {cursor}",
            crate::depot_cmd::hex(&reference)
        ));

        // Close the port and let the radio run with no app.
        nodes.disconnect(mk);
        nodes.note("mkcompanion: port closed");
        let rep_before = nodes.cli(rep, "stats-packets").await?;
        let mut heard: Vec<Heard> = Vec::new();
        wait_and_pump(nodes, observer, host.as_mut(), clock, WAIT_MS, &mut heard).await?;
        let rep_after = nodes.cli(rep, "stats-packets").await?;
        nodes.note(format!(
            "stock repeater stats-packets before {rep_before:?} after {rep_after:?}"
        ));
        nodes.note(format!(
            "observer: {} raw packets heard while the port was closed",
            heard.len()
        ));
        let anns = super::compat::announcements(&heard);
        let observer_present = observer.is_some();

        // Reopen, take a fresh session and replay from the old cursor.
        nodes.connect(mk).await?;
        nodes.note("mkcompanion: port reopened");
        let (hello2, status, first, next, events) = {
            let mut s = LinkSession::new(nodes, mk, clock.clone())?;
            let h = match s.hello().await {
                Ok(h) => h,
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!(
                        "mkcompanion HELLO after reopen: {e}"
                    )));
                }
            };
            if let Err(e) = s.set_clock(self.run).await {
                return Ok(Verdict::Inconclusive(format!("mkcompanion SET_CLOCK: {e}")));
            }
            match s.read_events_from(journal, cursor, 10_000).await {
                Ok((st, f, n, evs)) => (h, st, f, n, evs),
                Err(e) => {
                    return Ok(Verdict::Inconclusive(format!(
                        "mkcompanion READ_EVENTS: {e}"
                    )));
                }
            }
        };
        nodes.note(format!(
            "READ_EVENTS status {status} window {first}..{next} events {} (journal {journal:08x}, now {:08x})",
            events.len(),
            hello2.journal_id
        ));
        let id = events
            .iter()
            .find_map(|(_, ev)| match ev {
                ApiEvent::Queued {
                    id, reference: r, ..
                } if *r == reference => Some(*id),
                _ => None,
            })
            .or_else(|| {
                events.iter().find_map(|(_, ev)| match ev {
                    ApiEvent::Queued { id, text: t, .. } if *t == text => Some(*id),
                    _ => None,
                })
            });
        let Some(id) = id else {
            result(
                nodes,
                "journal shows Sent then Stored",
                Err("no Queued event for the message in the replayed journal".into()),
            );
            return Ok(Verdict::Fail(failed.join("; ")));
        };
        let mut sent_at = None;
        let mut stored_at = None;
        let mut stored_n = 0u8;
        for (i, (seq, ev)) in events.iter().enumerate() {
            if let ApiEvent::State { id: got, state, .. } = ev
                && *got == id
            {
                match state {
                    OutboxState::Sent if sent_at.is_none() => sent_at = Some((i, *seq)),
                    OutboxState::Stored(n) if stored_at.is_none() => {
                        stored_at = Some((i, *seq));
                        stored_n = *n;
                    }
                    _ => {}
                }
            }
        }
        let part = match (sent_at, stored_at) {
            (Some((si, sseq)), Some((ti, tseq))) if si < ti && stored_n >= 1 => Ok(format!(
                "Sent at seq {sseq}, Stored ({stored_n}) at seq {tseq}, in order"
            )),
            (None, _) => Err("no Sent state for the message".into()),
            (_, None) => Err("no Stored state for the message".into()),
            (Some((_, sseq)), Some((_, tseq))) if sseq > tseq => Err(format!(
                "Stored at seq {tseq} came before Sent at seq {sseq}"
            )),
            _ => Err(format!("Stored n was {stored_n}, want at least 1")),
        };
        result(nodes, "journal shows Sent then Stored", part);
        if observer_present {
            result(
                nodes,
                "depot announcement heard by the observer",
                if anns.is_empty() {
                    Err("no announcement packet in the observer's rx log".into())
                } else {
                    Ok(format!("{} announcement packet(s)", anns.len()))
                },
            );
        } else {
            nodes.note(
                "depot announcement heard by the observer: not run, no observer companion on this bench",
            );
            not_run.push(
                "depot announcement heard by the observer: no observer companion on this bench"
                    .into(),
            );
        }

        Ok(Verdict::from_checks(failed, not_run))
    }
}

/// Waits `ms` on the host clock, pumping the optional stock companion
/// (observer or host depot) so its rx log and depot timers run.
pub(crate) async fn wait_and_pump<K: Connector, C: HostClock>(
    nodes: &mut Nodes<K, C>,
    aux: Option<usize>,
    mut host: Option<&mut HostDepot>,
    clock: &C,
    ms: u64,
    heard: &mut Vec<Heard>,
) -> Result<(), BenchError> {
    let Some(idx) = aux else {
        nodes.sleep(ms).await;
        return Ok(());
    };
    let end = clock.now_ms().saturating_add(ms);
    loop {
        let now = clock.now_ms();
        if now >= end {
            break;
        }
        let mut wait = end - now;
        if let Some(h) = host.as_ref()
            && let Some(d) = h.next_deadline()
        {
            wait = wait.min(d.saturating_sub(now).max(1));
        }
        let ev = {
            let comp = nodes.comp(idx)?;
            let clock2 = clock.clone();
            let sleep = clock2.sleep_ms(wait);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                e = comp.next_event() => Some(e),
                _ = &mut sleep => None,
            }
        };
        match ev {
            Some(Ok(Event::RxLog { raw, .. })) => {
                heard.push(Heard::new(clock.now_ms(), raw.clone()));
                if let Some(h) = host.as_mut() {
                    let now = clock.now_ms();
                    for out in h.on_raw(now, &raw) {
                        // The host depot's own transmissions are observed here too;
                        // its stock companion does not log its own sends.
                        heard.push(Heard::new(now, out.clone()));
                        nodes.send_raw(idx, &out).await?;
                    }
                }
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                return Err(BenchError::Radio(nodes.nodes[idx].spec.name.clone(), e));
            }
            None => {
                if let Some(h) = host.as_mut() {
                    let now = clock.now_ms();
                    for out in h.on_tick(now) {
                        heard.push(Heard::new(now, out.clone()));
                        nodes.send_raw(idx, &out).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

impl Scenario for C1 {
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

    fn meshkeep_roles(&self) -> &'static [&'static str] {
        &[MKCOMPANION]
    }

    fn plan(&self) -> Vec<Planned> {
        vec![
            Planned {
                role: MKCOMPANION,
                what: format!(
                    "HELLO, SET_CLOCK {}, CONFIGURE invite for channel {:02x}, then COMMAND Send ref {}",
                    self.run,
                    channel_hash(&self.invite.secret),
                    crate::depot_cmd::hex(&test_reference(self.run, 1))
                ),
                raw: Vec::new(),
            },
            Planned {
                role: MKCOMPANION,
                what:
                    "close the port, wait on the host clock, reopen and READ_EVENTS from the cursor"
                        .into(),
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

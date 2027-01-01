//! Local status from the author's journal only. No depot inspection,
//! transport guesses, sealed bytes or original report text.
use super::*;
use std::fmt::Write;

fn elapsed(seconds: u64) -> String {
    format!(
        "+{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

impl Sender {
    /// Render from a committed snapshot. Times are relative to submission,
    /// including the requested horizon and any conservative receipt bound.
    pub fn status_text(&self, key: &str, current: &Site, now: Option<u64>) -> Option<String> {
        let task = self.task(key)?;
        let view = self.view(key, current, now)?;
        let since = |time: u64| elapsed(time.saturating_sub(task.created));
        let clock = now.filter(|n| !task.clock_uncertain && *n >= task.observed_through);
        let mut lines = format!(
            "Report {} · {:?} generation {} · period {}\n",
            task.report, task.site.name, task.site.generation, task.period
        );
        match view {
            View::Saved => lines.push_str("Saved here. No attempt reserved yet.\n"),
            View::Unconfirmed => {
                lines.push_str("No confirmation yet. The site may already have a copy.\n")
            }
            View::Held => {
                let reason = match task.stop(clock?)? {
                    Stop::AttemptsSpent => "All attempt reservations used.",
                    Stop::SearchEnded => "The search window ended.",
                    Stop::ClockUncertain => return None,
                };
                writeln!(lines, "Held here. {reason} No more automatic attempts.").unwrap();
                lines.push_str("No qualifying confirmation. Review before retrying.\n");
            }
            View::Refused(reason) => {
                let why = match reason {
                    Refusal::Full => "The site is full.",
                    Refusal::Invalid => "The site rejected the request.",
                    Refusal::Unavailable => "The site cannot make this commitment.",
                    Refusal::Conflict => "The site reported a conflict.",
                    Refusal::Expired => "The request expired.",
                };
                writeln!(
                    lines,
                    "Protection refused. {why} Automatic attempts stopped."
                )
                .unwrap();
            }
            View::Protected(end) => {
                writeln!(
                    lines,
                    "Site commitment verified through {}. The requested period is covered.",
                    since(end)
                )
                .unwrap();
                lines.push_str("This does not confirm that anyone has read the report.\n");
            }
            View::Historical => lines.push_str("Past commitment. Current availability unknown.\n"),
            View::Cancelled => {
                lines.push_str("Cancelled here. A copy already sent may still exist.\n")
            }
            View::Review => {
                lines.push_str("Needs review. Automatic attempts stopped.\n");
                if task.site != *current {
                    writeln!(
                        lines,
                        "The selected site is now {:?} generation {}.",
                        current.name, current.generation
                    )
                    .unwrap();
                }
                if !self.membership.allows(&self.author, task.period) {
                    lines.push_str("The original membership is no longer active or is disputed.\n");
                }
                if clock.is_none() {
                    lines.push_str(
                        "Elapsed time is uncertain. Current protection cannot be verified.\n",
                    );
                }
            }
        }
        if let Some(end) = task.settled {
            if let Some(seen) = task
                .attempts
                .iter()
                .filter_map(|a| a.evidence.as_ref())
                .find(|e| e.assessment == Assessment(Decision::Satisfied, Some(end)))
                .and_then(|e| e.first_seen)
            {
                writeln!(
                    lines,
                    "Site proof recorded at {} with a conservative end of {}.",
                    since(seen),
                    since(end)
                )
                .unwrap();
            }
        } else if let Some(evidence) = task.attempts.iter().rev().find_map(|a| a.evidence.as_ref())
        {
            let detail = match evidence.assessment.0 {
                Decision::Late => "The site answered after the required deadline.",
                Decision::Insufficient => "The commitment falls short of the requested period.",
                Decision::Expired => "The commitment had expired when checked.",
                Decision::Unknown => "Receipt timing could not be established.",
                Decision::Cancelled => "A site reply arrived for cancelled work.",
                _ => "A recorded reply does not establish current protection.",
            };
            writeln!(lines, "{detail}").unwrap();
        }
        writeln!(
            lines,
            "Original retained here. {} of {} reservations used.",
            task.spent(),
            ATTEMPTS
        )
        .unwrap();
        write!(
            lines,
            "Requested through {} from submission.",
            since(task.deadline)
        )
        .unwrap();
        if let Some(now) = clock {
            write!(lines, " Checked at {}.", since(now)).unwrap();
        }
        Some(lines)
    }
}

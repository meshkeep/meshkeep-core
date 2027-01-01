//! Each command starts a separate executable with no shared memory.
use std::{env, fs, path::PathBuf, process::Command};

struct Exercise(PathBuf);
impl Exercise {
    fn new(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("handover-lab-{}-{name}", std::process::id()));
        assert!(!dir.exists());
        Self(dir)
    }

    fn call(&self, cmd: &str, success: bool) -> String {
        let result = Command::new(env!("CARGO_BIN_EXE_handover-lab"))
            .arg(cmd)
            .arg(&self.0)
            .output()
            .unwrap();
        assert_eq!(result.status.success(), success, "{cmd} {result:?}");
        String::from_utf8(if success {
            result.stdout
        } else {
            result.stderr
        })
        .unwrap()
    }
    fn run(&self, cmd: &str) -> String {
        self.call(cmd, true)
    }
}

impl Drop for Exercise {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn loss_is_indistinguishable_at_the_author_but_visible_to_the_reader() {
    let lost = Exercise::new("outward");
    let kept = Exercise::new("return");
    assert_eq!(lost.run("start"), kept.run("start"));
    kept.call("start", false);
    let unknown = kept.run("lose-reply");
    assert!(unknown.contains("No confirmation yet"));
    assert!(!unknown.contains("South gate locked"));
    assert_eq!(unknown, lost.run("lose-offer"));
    assert_eq!(unknown, kept.run("status"));
    assert!(!lost.run("read").contains("South gate locked"));
    assert!(kept.run("read").contains("South gate locked"));
    assert_eq!(unknown, kept.run("status"));
    let confirmed = kept.run("exchange");
    assert!(confirmed.contains("Site commitment verified"));
    assert!(confirmed.contains("2 of 7"));
    assert!(confirmed.contains("does not confirm that anyone has read"));
    assert_eq!(confirmed, kept.run("status"));
    kept.call("exchange", false);
    assert_eq!(confirmed, kept.run("status"));
    let past = kept.run("age");
    assert!(past.contains("Past commitment"));
    assert!(past.contains("Site proof recorded"));
    assert!(!past.contains("The requested period is covered"));
}

#[test]
fn independent_offline_views_do_not_consult_other_stations() {
    let e = Exercise::new("gap");
    assert!(e.run("start").contains("Saved here"));
    let settled = e.run("exchange");
    fs::rename(e.0.join("author"), e.0.join("away")).unwrap();
    let visible = e.run("gap");
    assert!(visible.contains("Checked through position 0 of 3"));
    assert!(visible.contains("#1  [Missing]"));
    assert!(visible.contains("#2  \"Water at the shelter\""));
    assert!(visible.contains("#3  [Missing]"));
    let full = e.run("read");
    assert!(full.contains("Checked through position 3 of 3"));
    assert!(!full.contains("[Missing]"));
    assert!(full.contains("South gate locked"));
    fs::rename(e.0.join("east"), e.0.join("closed")).unwrap();
    assert_eq!(full, e.run("history"));
    fs::rename(e.0.join("away"), e.0.join("author")).unwrap();
    assert_eq!(settled, e.run("status"));
}

#[test]
fn refusal_cancel_hold_and_clock_fault_are_distinct_and_persist() {
    for (action, phrase) in [
        ("exchange", "The site is full"),
        ("wait", "search window ended"),
        ("clock-fault", "Elapsed time is uncertain"),
        ("cancel", "Cancelled here"),
    ] {
        let e = Exercise::new(action);
        e.run(if action == "exchange" {
            "start-full"
        } else {
            "start"
        });
        if action == "wait" {
            e.run("lose-offer");
        }
        let outcome = e.run(action);
        assert!(outcome.contains(phrase));
        assert!(outcome.contains("Original retained here"));
        e.call("exchange", false);
        assert_eq!(outcome, e.run("status"));
    }
}

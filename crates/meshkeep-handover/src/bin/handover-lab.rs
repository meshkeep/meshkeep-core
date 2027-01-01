//! Local walkthrough of the reference model. Three independent directories,
//! synthetic reports and injected verification. No credentials or radio.
use meshkeep_handover::{
    Offer, Site, TERM,
    depot::Depot,
    membership::{Membership, Period},
    reader::Reader,
    sender::{Sender, Via},
    store::{Cut, Store},
};
use serde::{Deserialize, Serialize};
use std::{env, fs, io, path::Path, process::ExitCode};

const HELP: &str = "Offline handover lab · simulated time and verification

handover-lab COMMAND DIRECTORY

  start        Create a new private exercise with a saved report
  start-full   Start with a full site
  status       Show only the author's evidence
  lose-offer   Spend an attempt and lose it on the way to East
  lose-reply   Let East accept the report but lose the answer
  exchange     Deliver the request and the answer
  wait         Advance the author's clock by forty minutes
  age          Advance the author's clock by one day
  clock-fault  Record uncertain time
  cancel       Stop automatic work locally
  gap          Read only the second position from East as Bob
  read         Retrieve the whole available inventory as Bob
  history      Show only Bob's saved history

Use a fresh directory for each exercise. No transmissions or background tasks.";
const KEY: &str = "button";
const TEXT: &str = "South gate locked";

fn east() -> Site {
    Site {
        name: "East".into(),
        generation: 4,
    }
}

fn members() -> Membership {
    Membership::new(Period {
        version: 8,
        admin: "Admin".into(),
        successor: "Spare".into(),
        members: ["Alice".into(), "Bob".into()].into(),
    })
}

// Opaque fixture identifiers. Only this member-side operation has the
// mapping. No user text, production cryptography or reusable secrets.
fn open(bytes: &[u8]) -> Option<(String, String)> {
    let (id, text) = match bytes {
        [1] => ("8-1", "Footbridge clear"),
        [2] => ("8-2", "Water at the shelter"),
        [3] => ("7-1", TEXT),
        _ => return None,
    };
    Some((id.into(), text.into()))
}

#[derive(Serialize, Deserialize)]
struct Desk {
    sender: Sender,
    now: u64,
}

impl Desk {
    fn status(&self) -> io::Result<String> {
        self.sender
            .status_text(KEY, &east(), Some(self.now))
            .ok_or_else(|| io::Error::other("Local task unavailable"))
    }

    fn advance(&mut self, seconds: u64) {
        self.now = self.now.saturating_add(seconds);
        self.sender.tick(KEY, Some(self.now));
    }

    fn reserve(&mut self) -> Option<Offer> {
        let via = if self.sender.task(KEY)?.spent() == 0 {
            Via::ScopedFlood
        } else {
            Via::Directed
        };
        self.sender
            .reserve_via(KEY, &east(), Some(self.now), via, 60)
    }
}

fn create_private(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn start(dir: &Path, full: bool) -> io::Result<()> {
    create_private(dir)?;
    for name in ["author", "east", "bob"] {
        create_private(&dir.join(name))?;
    }
    let mut site = Depot::new(east(), members(), if full { 2 } else { 3 });
    let mut earlier = Sender::new("Alice".into(), 8, members());
    for byte in [1, 2] {
        let (id, text) = open(&[byte]).unwrap();
        earlier.submit(&id, &text, &[byte], east(), 0).unwrap();
        let offer = earlier.reserve(&id, &east(), Some(0)).unwrap();
        site.admit("Alice", &offer, Some(0)).unwrap();
    }
    Store::create(&dir.join("east"), site)?;
    Store::create(&dir.join("bob"), Reader::default())?;
    let mut sender = Sender::new("Alice".into(), 7, members());
    sender.submit(KEY, TEXT, &[3], east(), 0).unwrap();
    Store::create(&dir.join("author"), Desk { sender, now: 0 })?;
    Ok(())
}

fn transfer(dir: &Path, desk: &mut Store<Desk>, action: &str) -> io::Result<()> {
    let Some(offer) = desk.update(Cut::None, Desk::reserve)? else {
        return Err(io::Error::other("No eligible attempt. Check status."));
    };
    // A successful reservation is already spent if a later step fails.
    // A sixty-second wait is a scripted opportunity, not measured latency.
    let reply = if action == "lose-offer" {
        None
    } else {
        let result = Store::<Depot>::open(&dir.join("east"))?.update(Cut::None, |site| {
            site.admit("Alice", &offer, Some(offer.started + 10))
        })?;
        (action == "exchange").then_some(result)
    };
    desk.update(Cut::None, |state| {
        state.advance(60);
        match reply {
            Some(Ok(receipt)) => {
                state
                    .sender
                    .observe(KEY, &east(), Some(state.now), true, receipt);
            }
            Some(Err(reason)) => state.sender.refuse(KEY, &offer.binding, reason),
            None => {}
        }
    })
}

fn member(dir: &Path, action: &str) -> io::Result<String> {
    let mut bob = Store::<Reader>::open(&dir.join("bob"))?;
    if action != "history" {
        let site = Store::<Depot>::open(&dir.join("east"))?.read()?;
        let denied = || io::Error::other("No authorised inventory");
        let accepted = if action == "gap" {
            let page = site.page("Bob", 8, 1, None, 1).map_err(|_| denied())?;
            bob.update(Cut::None, |reader| {
                reader.begin(&east(), 8, page.inventory.through)
                    && reader.read_later(&east(), 8, &page, open)
            })?
        } else {
            let snapshot = site.snapshot("Bob", 8).map_err(|_| denied())?;
            bob.update(Cut::None, |reader| reader.read(&east(), 8, &snapshot, open))?
        };
        if !accepted {
            return Err(io::Error::other(
                "Inventory could not be applied. Check history.",
            ));
        }
    }
    Ok(bob.read()?.timeline_text())
}

fn run(action: &str, dir: &Path) -> io::Result<String> {
    match action {
        "start" | "start-full" => start(dir, action == "start-full")?,
        "read" | "history" | "gap" => return member(dir, action),
        "status" | "lose-offer" | "lose-reply" | "exchange" | "cancel" | "wait" | "age"
        | "clock-fault" => {}
        _ => return Err(io::Error::other(HELP)),
    }
    let mut desk = Store::<Desk>::open(&dir.join("author"))?;
    match action {
        "lose-offer" | "lose-reply" | "exchange" => transfer(dir, &mut desk, action)?,
        "wait" | "age" => desk.update(Cut::None, |s| {
            s.advance(if action == "wait" { 40 * 60 } else { TERM })
        })?,
        "cancel" => desk.update(Cut::None, |s| s.sender.cancel(KEY))?,
        "clock-fault" => desk.update(Cut::None, |s| s.sender.tick(KEY, None))?,
        _ => {}
    }
    desk.read()?.status()
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.is_empty() || args == ["--help"] {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let [action, dir] = args.as_slice() else {
        eprintln!("{HELP}");
        return ExitCode::FAILURE;
    };
    match run(action.to_str().unwrap_or(""), Path::new(dir)) {
        Ok(text) => {
            println!("Offline exercise · simulated time and verification\n{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Offline exercise failed. {err}");
            ExitCode::FAILURE
        }
    }
}

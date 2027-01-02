//! Two-directory recovery experiment for a station with a separately
//! retained witness. Trust the writer, the witness and directory selection.
//! This model cannot detect coordinated rollback of both directories.
use super::{Checkpoint, Cut, Depot, Governed, Sender, Store, reference};
use crate::sender::Task;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{io, path::Path};

#[derive(Serialize, Deserialize)]
struct Image<T> {
    incarnation: [u8; 32],
    revision: u64,
    state: T,
}

#[derive(Serialize, Deserialize)]
struct Head {
    trusted: Checkpoint,
    digest: String,
}

impl<T: Serialize> Image<T> {
    fn digest(&self) -> io::Result<String> {
        // Sender and depot use deterministic structures. Include the
        // provisioning instance and revision even on a no-op update.
        Ok(reference(&serde_json::to_vec(self)?))
    }
}

pub struct Witnessed<T> {
    station: Store<Image<T>>,
    witness: Store<Head>,
}

#[derive(Default, Clone, Copy)]
pub struct Cuts {
    pub witness: Cut,
    pub station: Cut,
}

fn review() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "station continuity requires review",
    )
}

impl<T: Governed + Serialize + DeserializeOwned> Witnessed<T> {
    /// Both directories must be new and independently retained. Supply
    /// a unique incarnation for each new station and an external policy pin.
    pub fn create(
        station: &Path,
        witness: &Path,
        incarnation: [u8; 32],
        trusted: Checkpoint,
        initial: T,
    ) -> io::Result<Self> {
        if !initial.policy().extends(trusted) {
            return Err(review());
        }
        let pair = Self {
            station: Store::lock(station)?,
            witness: Store::lock(witness)?,
        };
        for path in [station, witness] {
            if path.join("committed").try_exists()? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
        }
        let image = Image {
            incarnation,
            revision: 0,
            state: initial,
        };
        pair.commit(image, trusted, Cuts::default())?;
        Ok(pair)
    }

    /// No implicit creation or repair. On failure keep both directories.
    pub fn open(station: &Path, witness: &Path) -> io::Result<Self> {
        let pair = Self {
            station: Store::lock(station)?,
            witness: Store::lock(witness)?,
        };
        pair.checked()?;
        Ok(pair)
    }

    fn checked(&self) -> io::Result<(Image<T>, Checkpoint)> {
        let head = self.witness.read()?;
        let image = self.station.read()?;
        if head.digest != image.digest()? || !image.state.policy().extends(head.trusted) {
            return Err(review());
        }
        Ok((image, head.trusted))
    }

    /// Checked offline context for incoming frames. Recheck the decision
    /// at commit time before admitting work against this checkpoint.
    pub fn checkpoint(&self) -> io::Result<Checkpoint> {
        self.read()?.policy().checkpoint().ok_or_else(review)
    }

    /// Inspect a verified snapshot without reserving a new revision. Use
    /// update for any change that must precede an external effect.
    pub fn inspect<R>(&self, read: impl FnOnce(&T) -> R) -> io::Result<R> {
        Ok(read(&self.read()?))
    }

    pub(crate) fn read(&self) -> io::Result<T> {
        Ok(self.checked()?.0.state)
    }

    /// Only compute a proposed effect in the closure. Never perform I/O
    /// there. An outbound frame or acknowledgement may leave only on Ok.
    pub fn update<R>(&mut self, cuts: Cuts, transition: impl FnOnce(&mut T) -> R) -> io::Result<R> {
        let (mut image, trusted) = self.checked()?;
        image.revision = image.revision.checked_add(1).ok_or_else(review)?;
        let output = transition(&mut image.state);
        self.commit(image, trusted, cuts)?;
        Ok(output)
    }

    fn commit(&self, image: Image<T>, trusted: Checkpoint, cuts: Cuts) -> io::Result<()> {
        self.commit_with(image, trusted, cuts, |_, _| {})
    }

    fn commit_with(
        &self,
        image: Image<T>,
        trusted: Checkpoint,
        cuts: Cuts,
        observe: impl Fn(&str, &str),
    ) -> io::Result<()> {
        // Publish the expected next image *before* replacing the station.
        // An interruption between the two leaves a visible disagreement.
        let head = Head {
            trusted,
            digest: image.digest()?,
        };
        self.witness
            .replace(&head, cuts.witness, |phase| observe("witness", phase))?;
        self.station
            .replace(&image, cuts.station, |phase| observe("station", phase))
    }
}

/// Unverified local history only. No dispatch, current promise or free
/// capacity can be inferred from a restored snapshot on its own.
pub struct Archive<T>(pub(crate) T);

impl<T: Governed + Serialize + DeserializeOwned> Archive<T> {
    pub fn inspect(station: &Path) -> io::Result<Self> {
        Ok(Self(Store::<Image<T>>::open(station)?.read()?.state))
    }

    pub fn conflict_files(&self) -> Option<(&[u8], &[u8])> {
        self.0.policy().conflict_files()
    }
}

impl Archive<Sender> {
    pub fn task(&self, key: &str) -> Option<&Task> {
        self.0.task(key)
    }
}

impl Archive<Depot> {
    pub fn recorded_reservations(&self) -> usize {
        self.0.count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Site,
        membership::{Membership, signed::Policy},
    };
    use ed25519_dalek::SigningKey;
    use std::{
        env, fs,
        process::{self, Command},
    };

    fn east() -> Site {
        Site {
            name: "East".into(),
            generation: 4,
        }
    }

    #[test]
    fn exit_inside_either_replacement() {
        let _guard = super::super::EXIT_TEST.lock().unwrap();
        const CHILD: &str = "MESHKEEP_PAIR_EXIT";
        const ROOT: &str = "MESHKEEP_PAIR_ROOT";
        if let Ok(phase) = env::var(CHILD) {
            let base = env::var_os(ROOT).unwrap();
            let path = Path::new(&base);
            let pair =
                Witnessed::<Sender>::open(&path.join("station"), &path.join("witness")).unwrap();
            let (mut image, pin) = pair.checked().unwrap();
            image.revision += 1;
            image.state.reserve("cmd", &east(), Some(1)).unwrap();
            pair.commit_with(image, pin, Cuts::default(), |which, point| {
                if format!("{which}-{point}") == phase {
                    process::exit(73);
                }
            })
            .unwrap();
            panic!("writer missed checkpoint");
        }
        let authority = |n| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        let access = Membership::enrol(
            [7; 32],
            Policy {
                version: 8,
                admin: authority(1),
                successor: authority(2),
                members: [[10; 32]].into(),
            },
        )
        .unwrap();
        let pin = access.checkpoint().unwrap();
        let root = env::temp_dir().join(format!("handover-pair-{}", process::id()));
        fs::create_dir(&root).unwrap();
        for (phase, spend) in [
            ("witness-header", Some(0)),
            ("witness-synced", Some(0)),
            ("witness-renamed", None),
            ("witness-committed", None),
            ("station-header", None),
            ("station-synced", None),
            ("station-renamed", Some(1)),
            ("station-committed", Some(1)),
        ] {
            let path = root.join(phase);
            let station = path.join("station");
            let witness = path.join("witness");
            fs::create_dir_all(&station).unwrap();
            fs::create_dir(&witness).unwrap();
            let mut sender = Sender::new(reference(&[10; 32]), 7, access.clone());
            sender.submit("cmd", "gate", &[42], east(), 0).unwrap();
            Witnessed::create(&station, &witness, [31; 32], pin, sender).unwrap();
            let result = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store::witnessed::tests::exit_inside_either_replacement",
                ])
                .env(CHILD, phase)
                .env(ROOT, &path)
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(73), "{phase}: {result:?}");
            let archive = Archive::<Sender>::inspect(&station).unwrap();
            assert_eq!(archive.task("cmd").unwrap().original(), "gate");
            match Witnessed::<Sender>::open(&station, &witness) {
                Ok(pair) => assert_eq!(
                    Some(pair.checked().unwrap().0.state.task("cmd").unwrap().spent()),
                    spend,
                    "{phase}"
                ),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(spend, None, "{phase}");
                }
            }
        }
        fs::remove_dir_all(root).unwrap();
    }
}

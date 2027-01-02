//! One small snapshot per station in a private, previously created directory.
//! The exclusive lock survives snapshot replacement. No in-memory write is
//! authoritative. A failed transaction never returns the proposed output.
pub mod witnessed;

use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File},
    io::{self, Write},
    marker::PhantomData,
    path::{Path, PathBuf},
};

use crate::{
    depot::Depot,
    membership::{Membership, signed::Checkpoint},
    reference,
    sender::Sender,
};

pub trait Governed {
    fn policy(&self) -> &Membership;
}

impl Governed for Sender {
    fn policy(&self) -> &Membership {
        &self.membership
    }
}

impl Governed for Depot {
    fn policy(&self) -> &Membership {
        self.membership()
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    #[default]
    None,
    PartialWrite,
    BeforeRename,
    AfterCommit,
}

pub struct Store<T> {
    path: PathBuf,
    directory: File,
    _lock: File,
    _state: PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> Store<T> {
    fn lock(path: &Path) -> io::Result<Self> {
        let directory = File::open(path)?;
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.join("lock"))?;
        lock.try_lock()?;
        Ok(Self {
            path: path.to_owned(),
            directory,
            _lock: lock,
            _state: PhantomData,
        })
    }

    /// Provision explicitly. Missing or corrupt state on reopen is a fault.
    pub fn create(path: &Path, initial: T) -> io::Result<Self> {
        let store = Self::lock(path)?;
        if store.path.join("committed").try_exists()? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        store.write(&initial, Cut::None)?;
        Ok(store)
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let store = Self::lock(path)?;
        store.read()?;
        Ok(store)
    }

    pub fn read(&self) -> io::Result<T> {
        // Also complete a pending directory sync after an ambiguous OS error.
        self.directory.sync_all()?;
        let encoded = fs::read(self.path.join("committed"))?;
        let Some((hash, rest)) = encoded.split_at_checked(64) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if reference(rest).as_bytes() != hash {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(serde_json::from_slice(rest)?)
    }

    pub fn update<R>(&mut self, cut: Cut, transition: impl FnOnce(&mut T) -> R) -> io::Result<R> {
        let mut state = self.read()?;
        let output = transition(&mut state);
        self.write(&state, cut)?;
        Ok(output)
    }

    /// Require the independently held membership checkpoint on the exact
    /// snapshot about to act. A transition may itself commit a freeze.
    pub fn update_pinned<R>(
        &mut self,
        minimum: Checkpoint,
        cut: Cut,
        transition: impl FnOnce(&mut T) -> R,
    ) -> io::Result<R>
    where
        T: Governed,
    {
        let mut state = self.read()?;
        if !state.policy().extends(minimum) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "membership requires review",
            ));
        }
        let output = transition(&mut state);
        self.write(&state, cut)?;
        Ok(output)
    }

    fn write(&self, state: &T, cut: Cut) -> io::Result<()> {
        self.replace(state, cut, |_| {})
    }

    fn replace(&self, state: &T, cut: Cut, checkpoint: impl Fn(&str)) -> io::Result<()> {
        let data = serde_json::to_vec(state)?;
        let staging = self.path.join("staging");
        let mut file = File::create(&staging)?;
        file.write_all(reference(&data).as_bytes())?;
        if cut == Cut::PartialWrite {
            file.write_all(&data[..data.len() / 2])?;
            return Err(io::Error::other("injected short write"));
        }
        checkpoint("header");
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        checkpoint("synced");
        if cut == Cut::BeforeRename {
            return Err(io::Error::other("interrupted before replacement"));
        }
        fs::rename(staging, self.path.join("committed"))?;
        checkpoint("renamed");
        self.directory.sync_all()?;
        checkpoint("committed");
        if cut == Cut::AfterCommit {
            return Err(io::Error::other("interrupted before returning result"));
        }
        Ok(())
    }
}

// Parallel child creation can briefly inherit the other test's file locks
// between fork and exec. Keep these two process-exit experiments separate.
#[cfg(test)]
static EXIT_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

// Exit inside the writer with no unwind or destructors. The parent cannot
// inspect a return value and has to reopen the station from disk.
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        process::{self, Command},
    };

    use crate::{
        ATTEMPTS, Site,
        membership::{Membership, Period},
        sender::{Sender, View},
    };

    fn site() -> Site {
        Site {
            name: "East".into(),
            generation: 4,
        }
    }

    #[test]
    fn process_exit_during_replacement() {
        let _guard = EXIT_TEST.lock().unwrap();
        const CHILD: &str = "MESHKEEP_INTERRUPTED_WRITER";
        if let Ok(phase) = env::var(CHILD) {
            let dir = env::var_os("MESHKEEP_TEST_STATE").unwrap();
            let store = Store::<Sender>::open(Path::new(&dir)).unwrap();
            let mut state = store.read().unwrap();
            state.reserve("cmd", &site(), Some(100)).unwrap();
            store
                .replace(&state, Cut::None, |point| {
                    if point == phase {
                        process::exit(73);
                    }
                })
                .unwrap();
            panic!("checkpoint never reached");
        }
        let path = env::temp_dir().join(format!("handover-exit-{}", process::id()));
        fs::create_dir(&path).unwrap();
        let access = Membership::new(Period {
            version: 8,
            admin: "Admin".into(),
            successor: "Bob".into(),
            members: ["Alice".into()].into(),
        });
        for (phase, committed) in [
            ("header", false),
            ("synced", false),
            ("renamed", true),
            ("committed", true),
        ] {
            let dir = path.join(phase);
            fs::create_dir(&dir).unwrap();
            let mut initial = Sender::new("Alice".into(), 42, access.clone());
            initial.submit("cmd", "gate", &[41], site(), 0).unwrap();
            Store::create(&dir, initial).unwrap();
            for before in 0..ATTEMPTS {
                let result = Command::new(env::current_exe().unwrap())
                    .args(["--exact", "store::tests::process_exit_during_replacement"])
                    .env(CHILD, phase)
                    .env("MESHKEEP_TEST_STATE", &dir)
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(73), "{phase}: {result:?}");
                let mut store = Store::<Sender>::open(&dir).unwrap();
                let state = store.read().unwrap();
                let task = state.task("cmd").unwrap();
                assert_eq!(task.original(), "gate");
                assert_eq!(task.spent(), before + usize::from(committed), "{phase}");
                if !committed {
                    store
                        .update(Cut::None, |s| s.reserve("cmd", &site(), Some(100)))
                        .unwrap()
                        .unwrap();
                }
            }
            let mut store = Store::<Sender>::open(&dir).unwrap();
            assert!(
                store
                    .update(Cut::None, |s| s.reserve("cmd", &site(), Some(101)))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                store.read().unwrap().view("cmd", &site(), Some(102)),
                Some(View::Held)
            );
        }
        fs::remove_dir_all(path).unwrap();
    }
}

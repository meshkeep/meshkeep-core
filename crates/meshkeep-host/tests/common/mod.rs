//! Scratch space shared by the host test harnesses.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub struct Root(PathBuf);

impl Root {
    pub fn claim(parent: &Path) -> Self {
        // PID namespaces can share the same temporary filesystem. Claim the
        // directory atomically and never clean up a directory we found.
        for n in 0u64.. {
            let path = parent.join(format!("mkhost-tests-{}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create {}: {e}", path.display()),
            }
        }
        unreachable!()
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A fresh path whose parent belongs to this test thread. Some tests need
/// the child not to exist until the host opens it.
pub fn temp_path(tag: &str) -> PathBuf {
    thread_local! {
        static ROOT: Root = Root::claim(&std::env::temp_dir());
    }
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    ROOT.with(|root| root.path().join(format!("{n}-{tag}")))
}

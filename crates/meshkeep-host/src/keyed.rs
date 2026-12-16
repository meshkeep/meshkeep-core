//! The depot store's keyed record (docs/depot-store.md, What persists and
//! where): one small file beside the log that remembers what the log alone
//! cannot.
//!
//! - Per channel: its slot, its current store epoch and the last 16 earlier
//!   ones, so a lost or rolled-back log never lets an old epoch be drawn
//!   again.
//! - The newest send counter ceiling of each channel's current epoch and the
//!   depot's time ceiling, so losing both checkpoint copies of a raise on a
//!   card that drops a run of trailing records cannot let a counter value be
//!   reused or an old request be answered again.
//!
//! Ceilings in this record only ever go up, and it is written before the
//! checkpoints it covers. Every write is a temp file, `fsync`, rename over the
//! old file, then `fsync` of the directory, so a failed or interrupted write
//! leaves the previous record whole. A record that is damaged or newer than
//! this build is refused, never replaced: the operator decides.
//!
//! Format, little-endian: `version (1) || time ceiling (4) || n (1) ||
//! n * (slot (1) || has epoch (1) || epoch (2) || send ceiling (4) ||
//! m (1) || m * earlier epoch (2)) || CRC-32 of everything before (4)`.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path as FsPath, PathBuf};

use meshkeep_core::depot::MAX_EARLIER_EPOCHS;
use meshkeep_core::depot::store::Slot;

use crate::filestore::crc32;

const VERSION: u8 = 1;
const FIXED: usize = 1 + 4 + 1 + 4;
/// Entries a record holds: slots are one byte and retired channels stay.
const MAX_ENTRIES: usize = 255;
const CHAN_FIXED: usize = 1 + 1 + 2 + 4 + 1;

/// Why a record could not be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyedError {
    Truncated,
    /// Written by a newer build.
    UnknownVersion,
    BadCrc,
    Invalid,
}

impl std::fmt::Display for KeyedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated",
            Self::UnknownVersion => "written by a newer version",
            Self::BadCrc => "checksum mismatch",
            Self::Invalid => "invalid content",
        })
    }
}

/// One channel's entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyedChan {
    pub slot: Slot,
    /// The epoch in use or drawn for use; `None` when the channel's records
    /// are gone and a new epoch is needed.
    pub epoch: Option<u16>,
    /// Newest send ceiling of `epoch`.
    pub send: u32,
    /// Earlier epochs, oldest first, at most 16.
    pub earlier: Vec<u16>,
}

/// The whole record.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct KeyedRecord {
    /// Newest time ceiling, in seconds of running time.
    pub time: u32,
    pub chans: Vec<KeyedChan>,
}

impl KeyedRecord {
    pub fn chan(&self, slot: Slot) -> Option<&KeyedChan> {
        self.chans.iter().find(|c| c.slot == slot)
    }

    fn entry(&mut self, slot: Slot) -> &mut KeyedChan {
        if let Some(i) = self.chans.iter().position(|c| c.slot == slot) {
            return &mut self.chans[i];
        }
        self.chans.push(KeyedChan {
            slot,
            epoch: None,
            send: 0,
            earlier: Vec::new(),
        });
        let last = self.chans.len() - 1;
        &mut self.chans[last]
    }

    /// True when `epoch` is one the channel used before.
    pub fn remembers(&self, slot: Slot, epoch: u16) -> bool {
        self.chan(slot).is_some_and(|c| c.earlier.contains(&epoch))
    }

    /// Makes `epoch` the channel's current one; the previous one is
    /// remembered and the send ceiling restarts.
    pub fn set_epoch(&mut self, slot: Slot, epoch: u16) {
        let c = self.entry(slot);
        if c.epoch == Some(epoch) {
            return;
        }
        c.retire();
        c.epoch = Some(epoch);
        c.send = 0;
    }

    /// Raises the time ceiling; never lowers it.
    pub fn raise_time(&mut self, t: u32) {
        self.time = self.time.max(t);
    }

    /// Raises the send ceiling of the channel's current epoch, which must be
    /// `epoch`; never lowers it.
    pub fn raise_send(&mut self, slot: Slot, epoch: u16, v: u32) {
        let c = self.entry(slot);
        if c.epoch != Some(epoch) {
            c.retire();
            c.epoch = Some(epoch);
            c.send = 0;
        }
        c.send = c.send.max(v);
    }

    pub fn remove(&mut self, slot: Slot) {
        self.chans.retain(|c| c.slot != slot);
    }

    /// Fails rather than drop entries (and their remembered epochs) past
    /// the limit.
    pub fn encode(&self) -> Result<Vec<u8>, KeyedError> {
        if self.chans.len() > MAX_ENTRIES {
            return Err(KeyedError::Invalid);
        }
        let mut v = Vec::with_capacity(FIXED + self.chans.len() * (CHAN_FIXED + 32));
        v.push(VERSION);
        v.extend_from_slice(&self.time.to_le_bytes());
        v.push(self.chans.len() as u8);
        for c in &self.chans {
            v.push(c.slot);
            v.push(u8::from(c.epoch.is_some()));
            v.extend_from_slice(&c.epoch.unwrap_or(0).to_le_bytes());
            v.extend_from_slice(&c.send.to_le_bytes());
            let n = c.earlier.len().min(MAX_EARLIER_EPOCHS);
            v.push(n as u8);
            for e in &c.earlier[c.earlier.len() - n..] {
                v.extend_from_slice(&e.to_le_bytes());
            }
        }
        let crc = crc32(&[&v]);
        v.extend_from_slice(&crc.to_le_bytes());
        Ok(v)
    }

    /// Reads a record. Any content is handled without panicking.
    pub fn decode(b: &[u8]) -> Result<Self, KeyedError> {
        let (&version, _) = b.split_first().ok_or(KeyedError::Truncated)?;
        if version > VERSION {
            return Err(KeyedError::UnknownVersion);
        }
        if version == 0 {
            return Err(KeyedError::Invalid);
        }
        if b.len() < FIXED {
            return Err(KeyedError::Truncated);
        }
        let (body, tail) = b.split_at(b.len() - 4);
        let want = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
        if crc32(&[body]) != want {
            return Err(KeyedError::BadCrc);
        }
        let mut r = Reader { b: body, at: 1 };
        let time = r.u32()?;
        let n = usize::from(r.u8()?);
        if n > MAX_ENTRIES {
            return Err(KeyedError::Invalid);
        }
        let mut chans: Vec<KeyedChan> = Vec::with_capacity(n);
        for _ in 0..n {
            let slot = r.u8()?;
            let has = r.u8()?;
            let epoch = r.u16()?;
            let send = r.u32()?;
            let m = usize::from(r.u8()?);
            if has > 1 || m > MAX_EARLIER_EPOCHS || chans.iter().any(|c| c.slot == slot) {
                return Err(KeyedError::Invalid);
            }
            let mut earlier = Vec::with_capacity(m);
            for _ in 0..m {
                earlier.push(r.u16()?);
            }
            chans.push(KeyedChan {
                slot,
                epoch: (has == 1).then_some(epoch),
                send,
                earlier,
            });
        }
        if r.at != body.len() {
            return Err(KeyedError::Invalid);
        }
        Ok(Self { time, chans })
    }
}

impl KeyedChan {
    /// Moves the current epoch to the remembered ones.
    pub fn retire(&mut self) {
        if let Some(e) = self.epoch.take() {
            self.remember(e);
        }
        self.send = 0;
    }

    pub fn remember(&mut self, e: u16) {
        self.earlier.retain(|x| *x != e);
        self.earlier.push(e);
        let extra = self.earlier.len().saturating_sub(MAX_EARLIER_EPOCHS);
        self.earlier.drain(..extra);
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], KeyedError> {
        let end = self.at.checked_add(n).ok_or(KeyedError::Truncated)?;
        let s = self.b.get(self.at..end).ok_or(KeyedError::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, KeyedError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, KeyedError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, KeyedError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
}

/// How a write ended when it did not succeed.
#[derive(Debug)]
pub struct WriteFailed {
    pub error: io::Error,
    /// The new record had replaced the old one before the failure, so the
    /// file may hold it. It is never lower than the old one.
    pub replaced: bool,
}

/// The keyed record on disk, with its in-memory copy.
pub struct KeyedFile {
    path: PathBuf,
    tmp: PathBuf,
    /// Test hook: fail at this step once (see [`Self::fail_at`]).
    inject: Option<(u8, bool)>,
}

/// Steps of a write, for [`KeyedFile::fail_at`].
pub const STEP_CREATE: u8 = 0;
pub const STEP_WRITE: u8 = 1;
pub const STEP_SYNC_FILE: u8 = 2;
pub const STEP_RENAME: u8 = 3;
pub const STEP_SYNC_DIR: u8 = 4;

impl KeyedFile {
    /// Opens the record at `path` (it need not exist yet) and reads it.
    /// A record that is damaged or newer than this build is an error and is
    /// left alone.
    pub fn open(path: &FsPath) -> io::Result<(Self, KeyedRecord)> {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let f = Self {
            path: path.to_owned(),
            tmp: PathBuf::from(tmp),
            inject: None,
        };
        let rec = match fs::read(path) {
            Ok(b) => KeyedRecord::decode(&b).map_err(|e| {
                let name = path.file_name().map_or_else(
                    || "keyed record".into(),
                    |n| n.to_string_lossy().into_owned(),
                );
                let msg = if e == KeyedError::UnknownVersion {
                    format!("{name} is from a newer version. Upgrade mkhost.")
                } else {
                    format!(
                        "{name} is damaged ({e}). Stop mkhost, delete {}, start again: epochs are rebuilt from the log.",
                        path.display()
                    )
                };
                io::Error::new(io::ErrorKind::InvalidData, msg)
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => KeyedRecord::default(),
            Err(e) => return Err(e),
        };
        Ok((f, rec))
    }

    /// Test hook: the next write stops at `step`. With `crash` it leaves the
    /// disk exactly as a power cut there would (a torn temp file for
    /// `STEP_WRITE`, no cleanup); without, it fails as an I/O error would and
    /// cleans up.
    pub fn fail_at(&mut self, step: u8, crash: bool) {
        self.inject = Some((step, crash));
    }

    fn hit(&mut self, step: u8) -> Option<bool> {
        match self.inject {
            Some((s, crash)) if s == step => {
                self.inject = None;
                Some(crash)
            }
            _ => None,
        }
    }

    /// Replaces the record durably: temp file, `fsync`, rename, directory
    /// `fsync`. The old record stays whole on any failure before the rename.
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), WriteFailed> {
        let before = |error| WriteFailed {
            error,
            replaced: false,
        };
        let injected = || io::Error::other("injected failure");
        if let Some(crash) = self.hit(STEP_CREATE) {
            if !crash {
                let _ = fs::remove_file(&self.tmp);
            }
            return Err(before(injected()));
        }
        let mut f = File::create(&self.tmp).map_err(before)?;
        let mut crashed = false;
        let r = if let Some(crash) = self.hit(STEP_WRITE) {
            if crash {
                crashed = true;
                f.write_all(&bytes[..bytes.len() / 2]).and(Err(injected()))
            } else {
                Err(injected())
            }
        } else if let Err(e) = f.write_all(bytes) {
            Err(e)
        } else if self.hit(STEP_SYNC_FILE).is_some() {
            Err(injected())
        } else {
            f.sync_all()
        };
        drop(f);
        if let Err(e) = r {
            // A crash leaves the temp file as it is; a real failure removes it.
            if !crashed {
                let _ = fs::remove_file(&self.tmp);
            }
            return Err(before(e));
        }
        if let Some(crash) = self.hit(STEP_RENAME) {
            if !crash {
                let _ = fs::remove_file(&self.tmp);
            }
            return Err(before(injected()));
        }
        if let Err(e) = fs::rename(&self.tmp, &self.path) {
            let _ = fs::remove_file(&self.tmp);
            return Err(before(e));
        }
        let after = |error| WriteFailed {
            error,
            replaced: true,
        };
        if self.hit(STEP_SYNC_DIR).is_some() {
            return Err(after(injected()));
        }
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => FsPath::new("."),
        };
        File::open(dir).and_then(|d| d.sync_all()).map_err(after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_garbage() {
        let mut r = KeyedRecord::default();
        r.raise_time(900);
        r.set_epoch(3, 7);
        r.raise_send(3, 7, 256);
        r.set_epoch(3, 8);
        assert_eq!(KeyedRecord::decode(&r.encode().unwrap()), Ok(r.clone()));
        let b = r.encode().unwrap();
        for n in 0..b.len() {
            assert!(KeyedRecord::decode(&b[..n]).is_err());
        }
        for i in 0..b.len() {
            let mut c = b.clone();
            c[i] ^= 0x40;
            assert!(KeyedRecord::decode(&c).is_err());
        }
    }

    #[test]
    fn earlier_epochs_keep_the_newest_sixteen() {
        let mut r = KeyedRecord::default();
        for e in 0..40u16 {
            r.set_epoch(0, e);
        }
        let c = r.chan(0).unwrap();
        assert_eq!(c.epoch, Some(39));
        assert_eq!(c.earlier, (23..39).collect::<Vec<_>>());
    }
}

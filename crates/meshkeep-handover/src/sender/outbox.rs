//! Offline, single-writer outbox with an independently retained witness.
//! Provision a different stream for every station incarnation sharing a
//! content key. Never reissue a stream on replacement or after losing state.
use super::*;
use crate::{
    membership::signed::{Checkpoint, Import},
    store::{
        Governed,
        witnessed::{Archive, Cuts, Witnessed},
    },
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use std::{io, path::Path};

#[derive(Serialize, Deserialize)]
struct State {
    sender: Sender,
    seals: u64,
    requests: u32,
}

impl Governed for State {
    fn policy(&self) -> &Membership {
        &self.sender.membership
    }
}

/// The operator supplies a checked grant for this member. The secret is
/// borrowed only for sealing and never serialized into either store.
pub struct Grant<'a> {
    pub checkpoint: Checkpoint,
    pub secret: &'a [u8; 32],
}

#[derive(Default)]
pub struct SealCuts {
    pub allocate: Cuts,
    pub save: Cuts,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Ready,
    AlreadySealed,
    Review,
    Exhausted,
}

pub struct Outbox(Witnessed<State>);

impl Outbox {
    /// The six-digit stream field matches the existing host report fixture.
    pub fn create(
        station: &Path,
        witness: &Path,
        incarnation: [u8; 32],
        stream: u32,
        author: String,
        membership: Membership,
        trusted: Checkpoint,
    ) -> io::Result<Self> {
        if stream > 999_999 || !membership.allows(&author, membership.version()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let state = State {
            sender: Sender::new(author, u64::from(stream), membership),
            seals: 0,
            requests: 0,
        };
        Witnessed::create(station, witness, incarnation, trusted, state).map(Self)
    }

    pub fn open(station: &Path, witness: &Path) -> io::Result<Self> {
        Witnessed::open(station, witness).map(Self)
    }

    /// Salvage only. Inspection grants no authority to send or spend.
    pub fn original(station: &Path, key: &str) -> io::Result<Option<String>> {
        let archive = Archive::<State>::inspect(station)?;
        Ok(archive.0.sender.task(key).map(|task| task.original.clone()))
    }

    pub fn import(&mut self, file: &[u8], cuts: Cuts) -> io::Result<Import> {
        self.0.update(cuts, |s| s.sender.membership.import(file))
    }

    pub fn save(
        &mut self,
        key: &str,
        text: &str,
        site: Site,
        now: u64,
        cuts: Cuts,
    ) -> io::Result<Result<String, Refusal>> {
        self.0.update(cuts, |s| {
            if let Some(task) = s.sender.task(key) {
                return if task.original == text && task.site == site {
                    Ok(task.report.clone())
                } else {
                    Err(Refusal::Conflict)
                };
            }
            if now
                .checked_add(WINDOW)
                .and_then(|v| u32::try_from(v).ok())
                .is_none()
            {
                return Err(Refusal::Invalid);
            }
            s.sender.insert(key, text, &[], site, now)
        })
    }

    /// Commit the nonce before calling the library. An error saving the
    /// ciphertext burns the allocation even if no ciphertext reached disk.
    pub fn seal(
        &mut self,
        key: &str,
        site: &Site,
        now: Option<u64>,
        grant: Grant<'_>,
        cuts: SealCuts,
    ) -> io::Result<Status> {
        let allocation = self.0.update(cuts.allocate, |s| {
            s.sender.tick(key, now);
            if s.policy().checkpoint() != Some(grant.checkpoint)
                || !matches!(
                    s.sender.view(key, site, now),
                    Some(View::Saved | View::Unconfirmed)
                )
                || u32::try_from(grant.checkpoint.version).is_err()
            {
                return Err(Status::Review);
            }
            let task = &s.sender.tasks[key];
            let Some(seq) = task.pending_sequence else {
                return Err(Status::AlreadySealed);
            };
            let serial = s.seals.checked_add(1).ok_or(Status::Exhausted)?;
            s.seals = serial;
            Ok((
                s.sender.stream as u32,
                serial,
                seq,
                task.created,
                task.original.clone(),
            ))
        })?;
        let (stream, serial, seq, created, original) = match allocation {
            Ok(values) => values,
            Err(status) => return Ok(status),
        };
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&stream.to_be_bytes());
        nonce[4..].copy_from_slice(&serial.to_be_bytes());
        let mut clear = format!("stream{stream:06}").into_bytes();
        clear.extend(seq.to_le_bytes());
        clear.extend(created.to_le_bytes());
        clear.extend((grant.checkpoint.version as u32).to_le_bytes());
        clear.push(original.len() as u8);
        clear.extend(original.as_bytes());
        clear.resize(65, 0);
        let aad = [
            b"meshkeep/host/report/1\0".as_slice(),
            &grant.checkpoint.digest,
        ]
        .concat();
        let cipher = ChaCha20Poly1305::new(grant.secret.into());
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &clear,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("report sealing failed"))?;
        self.0.update(cuts.save, |s| {
            if s.seals != serial
                || s.sender.stream != u64::from(stream)
                || s.policy().checkpoint() != Some(grant.checkpoint)
                || s.sender.view(key, site, now) != Some(View::Saved)
            {
                return Status::Review;
            }
            let task = s.sender.tasks.get_mut(key).unwrap();
            if task.pending_sequence != Some(seq)
                || task.created != created
                || task.original != original
            {
                return Status::Review;
            }
            task.sealed = [nonce.as_slice(), &ciphertext].concat();
            task.pending_sequence = None;
            Status::Ready
        })
    }

    /// Allocate a 12-byte token in the same replacement as the spent attempt.
    /// The binding stores its exact lowercase hex representation.
    pub fn reserve(
        &mut self,
        key: &str,
        site: &Site,
        now: Option<u64>,
        via: Via,
        wait: u64,
        cuts: Cuts,
    ) -> io::Result<Option<Offer>> {
        self.0.update(cuts, |s| {
            let Some(next) = s.requests.checked_add(1) else {
                return Err(io::Error::other("request identifiers exhausted"));
            };
            let stream = s.sender.stream;
            let offer = s.sender.reserve_using(key, site, now, via, wait, |task| {
                // The fixture carries the expiry little-endian, then two
                // big-endian 32-bit fields. Both bounds are checked on input.
                let expiry = (task.deadline as u32).swap_bytes();
                format!("{expiry:08x}{stream:08x}{next:08x}")
            });
            if offer.is_some() {
                s.requests = next;
            }
            Ok(offer)
        })?
    }

    pub fn cancel(&mut self, key: &str, cuts: Cuts) -> io::Result<()> {
        self.0.update(cuts, |s| s.sender.cancel(key))
    }

    pub fn refuse(
        &mut self,
        key: &str,
        verified: &Binding,
        reason: Refusal,
        cuts: Cuts,
    ) -> io::Result<()> {
        self.0
            .update(cuts, |s| s.sender.refuse(key, verified, reason))
    }

    pub fn tick(&mut self, key: &str, now: Option<u64>, cuts: Cuts) -> io::Result<()> {
        self.0.update(cuts, |s| s.sender.tick(key, now))
    }

    /// Correlate a delayed packet after reopening. Returning just the
    /// binding avoids reissuing a send. No receipt is accepted here.
    pub fn lookup(&self, request: &str) -> io::Result<Option<(String, Binding)>> {
        let state = self.0.read()?;
        let mut matches = state
            .sender
            .tasks
            .iter()
            .flat_map(|(key, task)| {
                task.attempts
                    .iter()
                    .map(move |attempt| (key, &attempt.request.binding))
            })
            .filter(|(_, binding)| binding.request == request);
        let Some((key, binding)) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some()
            || !state.policy().allows(&state.sender.author, binding.period)
            || binding.policy != state.policy().policy_digest()
        {
            return Ok(None);
        }
        Ok(Some((key.clone(), binding.clone())))
    }

    pub fn observe(
        &mut self,
        key: &str,
        site: &Site,
        now: Option<u64>,
        verified: bool,
        receipt: Receipt,
        cuts: Cuts,
    ) -> io::Result<Assessment> {
        self.0.update(cuts, |s| {
            s.sender.observe(key, site, now, verified, receipt)
        })
    }

    pub fn view(&self, key: &str, site: &Site, now: Option<u64>) -> io::Result<Option<View>> {
        Ok(self.0.read()?.sender.view(key, site, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::signed::Policy;
    use ed25519_dalek::SigningKey;
    use std::{env, fs, process};

    #[test]
    fn the_last_seal_and_request_match_python_and_never_wrap() {
        let base = env::temp_dir().join(format!("handover-outbox-limit-{}", process::id()));
        fs::create_dir(&base).unwrap();
        let station = base.join("station");
        let witness = base.join("witness");
        fs::create_dir(&station).unwrap();
        fs::create_dir(&witness).unwrap();
        let public = |n| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        let membership = Membership::enrol(
            [7; 32],
            Policy {
                version: 8,
                admin: public(1),
                successor: public(2),
                members: [[10; 32], [11; 32]].into(),
            },
        )
        .unwrap();
        let checkpoint = membership.checkpoint().unwrap();
        let site = Site {
            name: "East".into(),
            generation: 4,
        };
        let mut ledger = Outbox::create(
            &station,
            &witness,
            [9; 32],
            999999,
            reference(&[10; 32]),
            membership,
            checkpoint,
        )
        .unwrap();
        ledger
            .0
            .update(Cuts::default(), |s| {
                s.seals = u64::MAX - 1;
                s.requests = u32::MAX - 1;
            })
            .unwrap();
        for key in ["a", "b"] {
            ledger
                .save(key, "Gate", site.clone(), 43210, Cuts::default())
                .unwrap()
                .unwrap();
        }
        let grant = || Grant {
            checkpoint,
            secret: &[48; 32],
        };
        assert_eq!(
            ledger
                .seal("a", &site, Some(43210), grant(), SealCuts::default())
                .unwrap(),
            Status::Ready
        );
        let offer = ledger
            .reserve(
                "a",
                &site,
                Some(43210),
                Via::ScopedFlood,
                90,
                Cuts::default(),
            )
            .unwrap()
            .unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/outbox.json")).unwrap();
        let bytes: String = offer.bytes.iter().map(|n| format!("{n:02x}")).collect();
        assert_eq!(fixture["sealed"], bytes);
        assert_eq!(fixture["request"], offer.binding.request);
        drop(ledger);
        let mut ledger = Outbox::open(&station, &witness).unwrap();
        assert_eq!(
            ledger
                .seal("b", &site, Some(43300), grant(), SealCuts::default())
                .unwrap(),
            Status::Exhausted
        );
        assert!(
            ledger
                .reserve("a", &site, Some(43300), Via::Directed, 90, Cuts::default())
                .is_err()
        );
        let state = ledger.0.read().unwrap();
        assert_eq!((state.seals, state.requests), (u64::MAX, u32::MAX));
        assert_eq!(state.sender.task("a").unwrap().spent(), 1);
        assert_eq!(state.sender.task("b").unwrap().original(), "Gate");
        drop(ledger);
        fs::remove_dir_all(base).unwrap();
    }
}

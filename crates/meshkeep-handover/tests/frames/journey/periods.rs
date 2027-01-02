//! One continuing author, one removed and later rejoining reader, one
//! new reader. Confidential offline delivery to the named person is assumed.
//! The host fixture uses distinct public test keys and fixed example nonces.
use super::*;
use meshkeep_handover::membership::signed::{Checkpoint, Import, Policy};

fn member(n: u8) -> String {
    reference(&[n; 32])
}

fn initial() -> Membership {
    let key = |n| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
    Membership::enrol(
        [7; 32],
        Policy {
            version: 8,
            admin: key(1),
            successor: key(2),
            members: [[10; 32], [11; 32]].into(),
        },
    )
    .unwrap()
}

fn file(name: &str) -> Vec<u8> {
    let examples: Value = serde_json::from_str(include_str!("../../rotation.json")).unwrap();
    let s = examples[name].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// A trusted operator has the current policy and one new secret. Only the
// digest goes into associated data. No earlier secret accompanies a grant.
struct Distribution {
    pin: Checkpoint,
    secret: [u8; 32],
}

impl Distribution {
    fn grant(&self, authority: &Membership, member: &str) -> Option<Content> {
        if !authority.extends(self.pin)
            || authority.checkpoint()? != self.pin
            || !authority.allows(member, self.pin.version)
        {
            return None;
        }
        Some(Content {
            key: self.secret,
            period: self.pin.version.try_into().ok()?,
            aad: [b"meshkeep/host/report/1\0".as_slice(), &self.pin.digest].concat(),
        })
    }
}

#[test]
fn rejoining_keeps_old_copies_but_skips_the_removed_period() {
    let expected: Vec<String> = serde_json::from_str(include_str!("../../periods.json")).unwrap();
    let mut authority = initial();
    let mut author = Sender::new(member(11), 7, initial());
    let mut depot = Depot::new(east(), initial(), 3);
    let mut copies = Vec::new();
    let mut keys: Vec<[Option<Content>; 3]> = Vec::new();
    for (i, change) in [None, Some("takeover"), Some("renewal")]
        .into_iter()
        .enumerate()
    {
        if let Some(name) = change {
            for state in [
                &mut authority,
                &mut author.membership,
                depot.membership_mut(),
            ] {
                assert_eq!(state.import(&file(name)), Import::Advanced);
            }
        }
        let pin = authority.checkpoint().unwrap();
        let version = u8::try_from(pin.version).unwrap();
        let delivery = Distribution {
            pin,
            secret: [version + 40; 32],
        };
        let by_author = delivery.grant(&authority, &member(11)).unwrap();
        let grants = [10, 11, 12].map(|id| delivery.grant(&authority, &member(id)));
        assert_eq!(
            grants.each_ref().map(Option::is_some),
            [i != 1, true, i != 0]
        );
        let sealed = by_author
            .seal(7, i as u64 + 1, TEXT, [version + 60; 12])
            .unwrap();
        assert_eq!(sealed.len(), OBJECT);
        assert_eq!(hex(&sealed), expected[i]);
        let key = format!("cmd-{i}");
        let at = START + i as u64 * 10;
        let id = author.submit(&key, TEXT, &sealed, east(), at).unwrap();
        let offer = author.reserve(&key, &east(), Some(at + 1)).unwrap();
        let reply = depot.admit(&member(11), &offer, Some(at + 2)).unwrap();
        assert_eq!(
            author.observe(&key, &east(), Some(at + 3), true, reply).0,
            Decision::Satisfied
        );
        assert_eq!(depot.count(), i + 1);
        let mut reader = Reader::for_checkpoint(pin);
        let inventory = depot.snapshot(&member(11), pin).unwrap();
        assert_eq!(inventory.records.len(), 1);
        if let Some(previous) = keys.last() {
            assert!(!reader.read(&east(), pin.version, &inventory, |b| {
                previous[1].as_ref()?.open(b)
            }));
            assert_eq!(reader.cursor(), 0);
            assert!(reader.history().is_empty());
        }
        assert!(reader.read(&east(), pin.version, &inventory, |b| {
            grants[1].as_ref()?.open(b)
        }));
        assert_eq!(reader.history()[&id], TEXT);
        copies.push(inventory.records[0].bytes.clone());
        keys.push(grants);
    }
    // Include everyone who retained a copy. Even with the right public
    // context for the target report, an earlier or later key must fail.
    for (issued, grants) in keys.iter().enumerate() {
        for grant in grants.iter().flatten() {
            for (target, bytes) in copies.iter().enumerate() {
                let context = keys[target][1].as_ref().unwrap();
                let attempt = Content {
                    key: grant.key,
                    period: context.period,
                    aad: context.aad.clone(),
                };
                assert_eq!(attempt.open(bytes).is_some(), issued == target);
            }
        }
    }
    let can_read = |user: usize| {
        copies
            .iter()
            .map(|bytes| {
                keys.iter().any(|period| {
                    period[user]
                        .as_ref()
                        .is_some_and(|k| k.open(bytes).is_some())
                })
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(can_read(0), [true, false, true]);
    assert_eq!(can_read(1), [true, true, true]);
    assert_eq!(can_read(2), [false, true, true]);
    assert_eq!(author.task("cmd-0").unwrap().original(), TEXT);
}

#[test]
fn wrong_branch_stale_distribution_and_conflict_withhold_access() {
    let mut authority = initial();
    let mut other = initial();
    let old = Distribution {
        pin: authority.checkpoint().unwrap(),
        secret: [48; 32],
    };
    assert_eq!(authority.import(&file("takeover")), Import::Advanced);
    assert_eq!(other.import(&file("sibling")), Import::Advanced);
    assert!(old.grant(&authority, &member(11)).is_none());
    let current = Distribution {
        pin: authority.checkpoint().unwrap(),
        secret: [49; 32],
    };
    assert!(current.grant(&other, &member(10)).is_none());
    let access = current.grant(&authority, &member(11)).unwrap();
    let copy = access.seal(7, 2, TEXT, [69; 12]).unwrap();
    // Isolate context binding by supplying the same test secret on both
    // branches. Exercise only decryption under the alternate context.
    let sibling = Distribution {
        pin: other.checkpoint().unwrap(),
        secret: current.secret,
    };
    assert!(
        sibling
            .grant(&other, &member(10))
            .unwrap()
            .open(&copy)
            .is_none()
    );
    assert_eq!(authority.import(&file("sibling")), Import::Frozen);
    assert!(current.grant(&authority, &member(11)).is_none());
    assert!(access.open(&copy).is_some());
}

#[path = "periods/outbox.rs"]
mod outbox;

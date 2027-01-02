//! Offline authority files at separate durable stations. Synthetic keys only.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use meshkeep_handover::{
    membership::signed::{Checkpoint, Import, Policy},
    reference,
};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn policy(version: u64, admin: u8, successor: u8, members: &[u8]) -> Policy {
    Policy {
        version,
        admin: key(admin).verifying_key().to_bytes(),
        successor: key(successor).verifying_key().to_bytes(),
        members: members.iter().map(|n| [*n; 32]).collect(),
    }
}

fn fresh() -> Membership {
    Membership::enrol([7; 32], policy(8, 1, 2, &[10, 11])).unwrap()
}

fn sign(mut proposal: Vec<u8>, signer: u8) -> Vec<u8> {
    let key = key(signer);
    let signature = key.sign(&proposal);
    proposal.extend(key.verifying_key().as_bytes());
    proposal.extend(signature.to_bytes());
    proposal
}

fn fixture(name: &str) -> Vec<u8> {
    let examples: Value = serde_json::from_str(include_str!("../rotation.json")).unwrap();
    let s = examples[name].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn member(n: u8) -> String {
    reference(&[n; 32])
}

#[test]
fn python_chain_matches_and_a_signed_station_refuses_injected_names() {
    let mut m = fresh();
    let root = m.checkpoint().unwrap();
    assert_eq!(root.digest.as_slice(), fixture("root"));
    let nine = policy(9, 2, 3, &[11, 12]);
    assert_eq!(sign(nine.proposal(root.digest), 2), fixture("takeover"));
    assert!(!m.apply(
        &reference(&nine.admin),
        Period {
            version: 9,
            admin: reference(&nine.admin),
            successor: reference(&nine.successor),
            members: [member(10)].into(),
        }
    ));
    assert_eq!(m.import(&fixture("renewal")), Import::Rejected);
    assert_eq!(m.import(&fixture("takeover")), Import::Advanced);
    // A different authorised issuer co-signing the same decision is harmless.
    assert_eq!(
        m.import(&sign(nine.proposal(root.digest), 1)),
        Import::Duplicate
    );
    let tip = m.checkpoint().unwrap().digest;
    assert_eq!(
        m.import(&sign(policy(10, 2, 3, &[10]).proposal(tip), 1)),
        Import::Rejected
    );
    assert_eq!(m.import(&fixture("renewal")), Import::Advanced);
    assert_eq!(m.import(&fixture("takeover")), Import::Duplicate);
    assert!(m.extends(root));
    assert_eq!(m.checkpoint().unwrap().digest.as_slice(), fixture("tip"));
    let mut fork = fresh();
    assert_eq!(fork.import(&fixture("sibling")), Import::Advanced);
    assert_eq!(fork.import(&fixture("renewal")), Import::Rejected);
    assert!(!m.extends(fork.checkpoint().unwrap()));
    assert_eq!(fork.import(&fixture("takeover")), Import::Frozen);
    assert!(fork.conflict_files().is_some());
}

#[test]
fn reject_wrong_conversation_authority_shape_or_signature_without_freezing() {
    let mut m = fresh();
    let before = m.clone();
    let root = m.checkpoint().unwrap().digest;
    let mut other = Membership::enrol([8; 32], policy(8, 1, 2, &[10, 11])).unwrap();
    let file = fixture("takeover");
    assert_eq!(other.import(&file), Import::Rejected);
    for i in 0..file.len() {
        assert_eq!(m.import(&file[..i]), Import::Rejected);
    }
    for i in [0, 32, 64, 128, file.len() - 96, file.len() - 1] {
        let mut bad = file.clone();
        bad[i] ^= 1;
        assert_eq!(m.import(&bad), Import::Rejected);
    }
    for (signer, change) in [
        (4, policy(9, 1, 2, &[10])),
        (2, policy(9, 1, 2, &[10])),
        (1, policy(9, 3, 2, &[10])),
        (1, policy(9, 1, 1, &[10])),
        (1, policy(10, 1, 2, &[10])),
        (1, policy(9, 1, 2, &(0..65).collect::<Vec<_>>())),
    ] {
        assert_eq!(
            m.import(&sign(change.proposal(root), signer)),
            Import::Rejected
        );
    }
    let mut bad = policy(9, 1, 2, &[]);
    bad.successor = [0; 32];
    assert_eq!(m.import(&sign(bad.proposal(root), 1)), Import::Rejected);
    for tail in [vec![1], vec![11; 32], vec![10; 32]] {
        let mut proposal = policy(9, 1, 2, &[11]).proposal(root);
        proposal.extend(tail);
        assert_eq!(m.import(&sign(proposal, 1)), Import::Rejected);
    }
    assert_eq!(m, before);
}

fn stations() -> (Run, Checkpoint) {
    let run = Run::new(2);
    let root = fresh().checkpoint().unwrap();
    run.provision("writer", Sender::new(member(10), 7, fresh()));
    run.provision("east", Depot::new(east(), fresh(), 2));
    (run, root)
}

fn writer(run: &Run) -> Store<Sender> {
    Store::open(&run.root.join("writer")).unwrap()
}

fn site(run: &Run) -> Store<Depot> {
    Store::open(&run.root.join("east")).unwrap()
}

#[test]
fn separated_stations_preserve_old_work_through_removal_rejoin_and_late_fork() {
    let (run, root) = stations();
    let offer = writer(&run)
        .update_pinned(root, Cut::None, |s| {
            s.submit(KEY, TEXT, &[101], east(), 0).unwrap();
            s.reserve(KEY, &east(), Some(1)).unwrap()
        })
        .unwrap();
    site(&run)
        .update_pinned(root, Cut::None, |d| {
            d.admit(&member(10), &offer, Some(2)).unwrap();
            assert_eq!(
                d.membership_mut().import(&fixture("takeover")),
                Import::Advanced
            );
        })
        .unwrap();
    // This station was offline during the handover. The depot knows more.
    let retry = writer(&run)
        .update_pinned(root, Cut::None, |s| {
            s.reserve(KEY, &east(), Some(3)).unwrap()
        })
        .unwrap();
    site(&run)
        .update_pinned(root, Cut::None, |d| {
            assert_eq!(d.admit(&member(10), &retry, Some(4)), Err(Refusal::Invalid));
            let nine = d.membership().checkpoint().unwrap();
            assert!(d.snapshot(&member(10), nine).is_err());
            assert!(d.snapshot(&member(12), root).is_err());
            assert!(d.snapshot(&member(12), nine).unwrap().records.is_empty());
            assert_eq!(
                d.membership_mut().import(&fixture("renewal")),
                Import::Advanced
            );
        })
        .unwrap();
    let pin = writer(&run)
        .update_pinned(root, Cut::None, |s| {
            assert_eq!(s.membership.import(&fixture("takeover")), Import::Advanced);
            assert!(s.submit("removed", TEXT, &[102], east(), 5).is_err());
            assert_eq!(s.membership.import(&fixture("renewal")), Import::Advanced);
            s.membership.checkpoint().unwrap()
        })
        .unwrap();
    let new_offer = writer(&run)
        .update_pinned(pin, Cut::None, |s| {
            assert!(s.reserve(KEY, &east(), Some(6)).is_none());
            assert_eq!(s.view(KEY, &east(), Some(6)), Some(View::Review));
            assert_eq!(s.task(KEY).unwrap().spent(), 2);
            assert_eq!(s.task(KEY).unwrap().original(), TEXT);
            s.submit("new", "New message", &[102], east(), 7).unwrap();
            s.reserve("new", &east(), Some(8)).unwrap()
        })
        .unwrap();
    site(&run)
        .update_pinned(pin, Cut::None, |d| {
            d.admit(&member(10), &new_offer, Some(9)).unwrap();
            assert_eq!(d.count(), 2);
            let snapshot = d.snapshot(&member(10), pin).unwrap();
            assert_eq!(snapshot.records.len(), 1);
            assert_eq!(snapshot.records[0].bytes, [102]);
            assert_eq!(
                d.membership_mut().import(&fixture("sibling")),
                Import::Frozen
            );
        })
        .unwrap();
    writer(&run)
        .update_pinned(pin, Cut::None, |s| {
            assert_eq!(s.membership.import(&fixture("sibling")), Import::Frozen);
        })
        .unwrap();
    let mut s = writer(&run).read().unwrap();
    assert!(s.reserve("new", &east(), Some(10)).is_none());
    assert_eq!(s.task(KEY).unwrap().original(), TEXT);
    assert_eq!(
        s.membership.conflict_files().unwrap(),
        (
            fixture("takeover").as_slice(),
            fixture("sibling").as_slice()
        )
    );
    let depot = site(&run).read().unwrap();
    assert!(depot.snapshot(&member(10), pin).is_err());
    assert_eq!(depot.count(), 2);
    assert!(
        site(&run)
            .update_pinned(pin, Cut::None, |_| panic!("frozen"))
            .is_err()
    );
}

#[test]
fn interrupted_handover_and_external_minimum_on_restore() {
    for cut in [Cut::PartialWrite, Cut::BeforeRename, Cut::AfterCommit] {
        let (run, root) = stations();
        let committed = run.root.join("writer/committed");
        let backup = fs::read(&committed).unwrap();
        assert!(
            writer(&run)
                .update_pinned(root, cut, |s| s.membership.import(&fixture("takeover")))
                .is_err()
        );
        let retry = writer(&run)
            .update_pinned(root, Cut::None, |s| {
                s.membership.import(&fixture("takeover"))
            })
            .unwrap();
        assert_eq!(
            retry,
            if cut == Cut::AfterCommit {
                Import::Duplicate
            } else {
                Import::Advanced
            }
        );
        let pin = writer(&run)
            .read()
            .unwrap()
            .membership
            .checkpoint()
            .unwrap();
        fs::write(&committed, backup).unwrap();
        // A whole, internally consistent old backup passes its old pin.
        assert!(writer(&run).read().unwrap().membership.extends(root));
        let error = writer(&run)
            .update_pinned(pin, Cut::None, |_| panic!("stale"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn same_version_and_common_member_do_not_join_divergent_branches() {
    let mut left = fresh();
    let mut right = fresh();
    let root = left.checkpoint().unwrap();
    let change = sign(policy(9, 2, 3, &[10, 11]).proposal(root.digest), 2);
    assert_eq!(left.import(&change), Import::Advanced);
    assert_eq!(right.import(&fixture("sibling")), Import::Advanced);
    let a = left.checkpoint().unwrap();
    let b = right.checkpoint().unwrap();
    assert_eq!(a.version, b.version);
    assert_ne!(a.digest, b.digest);
    let mut author = Sender::new(member(10), 7, left.clone());
    author.submit(KEY, TEXT, &[101], east(), 0).unwrap();
    let offer = author.reserve(KEY, &east(), Some(1)).unwrap();
    let mut other = Depot::new(east(), right.clone(), 1);
    assert_eq!(
        other.admit(&member(10), &offer, Some(2)),
        Err(Refusal::Invalid)
    );
    assert_eq!(other.count(), 0);
    let mut local = Depot::new(east(), left, 1);
    let reply = local.admit(&member(10), &offer, Some(2)).unwrap();
    let mut foreign = reply.clone();
    foreign.binding.policy = Some(b.digest);
    assert_eq!(
        author.observe(KEY, &east(), Some(3), true, foreign).0,
        Decision::Unmatched
    );
    assert_eq!(author.task(KEY).unwrap().evidence_count(), 0);
    assert_eq!(
        author.observe(KEY, &east(), Some(3), true, reply).0,
        Decision::Satisfied
    );
    assert!(local.snapshot(&member(10), b).is_err());
    assert!(local.snapshot(&member(10), a.version).is_err());
    let inventory = local.snapshot(&member(10), a).unwrap();
    let mut reader = Reader::for_checkpoint(b);
    assert!(!reader.begin(&east(), a, 1));
    assert!(!reader.begin(&east(), b.version, 1));
    assert!(reader.begin(&east(), b, 1));
    assert!(!reader.read(&east(), b.version, &inventory, open));
    assert!(reader.history().is_empty());
    assert!(!Reader::default().read(&east(), a.version, &inventory, open));
    assert!(Reader::for_checkpoint(a).read(&east(), a.version, &inventory, open));
    author.membership = right;
    assert_eq!(author.view(KEY, &east(), Some(4)), Some(View::Review));
    assert_eq!(author.task(KEY).unwrap().original(), TEXT);
}

#[test]
fn recovery_rechecks_the_saved_decision_and_its_signature() {
    let mut m = fresh();
    assert_eq!(m.import(&fixture("takeover")), Import::Advanced);
    let pin = m.checkpoint().unwrap();
    for edit_signature in [false, true] {
        let mut state = serde_json::to_value(&m).unwrap();
        if edit_signature {
            let file = state["proofs"]["accepted"][0].as_array_mut().unwrap();
            let last = file.last_mut().unwrap();
            *last = json!(last.as_u64().unwrap() ^ 1);
        } else {
            state["history"][1]["members"] = json!([member(10)]);
        }
        let inconsistent: Membership = serde_json::from_value(state).unwrap();
        assert_eq!(inconsistent.checkpoint(), Some(pin));
        assert!(!inconsistent.extends(pin));
    }
}

#[path = "rotation/recovery.rs"]
mod recovery;

//! Native tests of the logic under the bindings. The bindings themselves are
//! tested under Node in `tests/node.rs`.

use meshkeep_core::error::Error;
use meshkeep_core::invite::Invite as CoreInvite;
use meshkeep_core::keys::ChannelSecret;
use meshkeep_core::types::DepotId;

use crate::invite::Invite;

/// The `invite` vector's text, read from the committed vectors.
pub(crate) fn vector_text() -> &'static str {
    let json = include_str!("../../../vectors/v1.json");
    let at = json.find("\"id\": \"invite\"").expect("invite vector");
    let rest = &json[at..];
    let key = "\"text\": \"";
    let start = rest.find(key).expect("text") + key.len();
    let end = rest[start..].find('"').expect("end of text");
    &rest[start..start + end]
}

#[test]
fn the_invite_vector_opens() {
    let inv = Invite::from_text(vector_text()).unwrap();
    let c = inv.core();
    assert_eq!(c.version, 3);
    assert_eq!(c.event_name.as_str(), "Reading Half");
    assert_eq!(c.region.as_str(), "#reading-half-k3f9");
    assert_eq!(c.valid_from, 1_800_000_000);
    assert_eq!(c.valid_until, 1_800_172_800);
    assert_eq!(
        c.depots.as_slice(),
        &[DepotId([1, 2, 3, 4]), DepotId([5, 6, 7, 8])]
    );
    assert_eq!(c.to_text(), vector_text());
}

#[test]
fn with_depot_and_record_match_the_core() {
    let inv = Invite::from_text(vector_text()).unwrap();
    let core = CoreInvite::from_text(vector_text()).unwrap();
    let next = inv.with_depot_id(&[9, 8, 7, 6]).unwrap();
    assert_eq!(
        next.core().to_text(),
        core.with_depot(DepotId([9, 8, 7, 6])).unwrap().to_text()
    );
    let path = [2u8, 0xA1, 0xB2];
    let ours = inv.record(&[9, 8, 7, 6], &[&path]).unwrap();
    // The vector's channel secret.
    let secret = ChannelSecret([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    let theirs =
        meshkeep_core::depot::depot_record(&secret, DepotId([9, 8, 7, 6]), &[&path]).unwrap();
    assert_eq!(ours, theirs);
    assert_eq!(inv.record(&[1, 2, 3], &[]).unwrap_err(), Error::BadLength);
}

#[test]
fn the_draw_skips_pinned_ids() {
    let inv = Invite::from_text(vector_text()).unwrap();
    // Fixed sequence: both pinned IDs, then a new one.
    let seq = [[1u8, 2, 3, 4], [5, 6, 7, 8], [0xC0, 0xFF, 0xEE, 0x01]];
    let mut i = 0;
    let d = inv
        .draw_with(&mut |out| {
            *out = seq[i];
            i += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(d, DepotId([0xC0, 0xFF, 0xEE, 0x01]));
    assert_eq!(i, 3);
}

#[test]
fn a_draw_that_only_repeats_pinned_ids_fails() {
    let inv = Invite::from_text(vector_text()).unwrap();
    let r = inv.draw_with(&mut |out| {
        *out = [1, 2, 3, 4];
        Ok(())
    });
    assert_eq!(r.unwrap_err(), Error::Invalid("randomness repeats"));
}

#[test]
fn a_failed_source_fails_the_draw() {
    let inv = Invite::from_text(vector_text()).unwrap();
    let r = inv.draw_with(&mut |_| Err(Error::Invalid("no randomness source")));
    assert_eq!(r.unwrap_err(), Error::Invalid("no randomness source"));
}

#[test]
fn errors_read_as_one_line() {
    assert_eq!(crate::message(&Error::TooLong), "too long");
    assert_eq!(
        crate::message(&Error::Invalid("depot already listed")),
        "depot already listed"
    );
}

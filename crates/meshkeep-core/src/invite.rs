//! Invites: the bytes and text form that put a station inside an event
//! channel (wire format section 9), plus region names.
//!
//! An invite carries the channel secret, so anyone holding it is a member.

use alloc::string::String;
use alloc::vec::Vec;

use rand_core::RngCore;
use subtle::ConstantTimeEq;

use crate::error::Error;
use crate::keys::ChannelSecret;
use crate::types::DepotId;

const FORMAT: u8 = 1;
const PREFIX: &str = "MESHKEEP:";
const MAX_DEPOTS: usize = 8;
const MAX_REGION: usize = 30;
const MAX_NAME: usize = 32;
/// format + version + secret + valid from + valid until + depot count
/// + depot IDs + region length + region + name length + name
/// + optional ESP-NOW channel.
const MAX_BYTES: usize =
    1 + 2 + 16 + 4 + 4 + 1 + 4 * MAX_DEPOTS + 1 + MAX_REGION + 1 + MAX_NAME + 1;
const ESPNOW_CHANNEL_MIN: u8 = 1;
const ESPNOW_CHANNEL_MAX: u8 = 13;
/// A region is `#` plus the slug plus `-` plus the suffix, at most 30 in all.
const REGION_SUFFIX_LEN: usize = 4;
const REGION_SLUG_MAX: usize = MAX_REGION - 1 - 1 - REGION_SUFFIX_LEN;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const REGION_CHARS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// An invite to an event channel.
#[derive(Clone, Debug)]
pub struct Invite {
    pub version: u16,
    pub secret: ChannelSecret,
    pub valid_from: u32,
    pub valid_until: u32,
    pub depots: heapless::Vec<DepotId, MAX_DEPOTS>,
    pub region: heapless::String<MAX_REGION>,
    pub event_name: heapless::String<MAX_NAME>,
    /// The depots' ESP-NOW channel, 1 to 13. `None` means absent, which
    /// readers take as channel 1. Only `Some(c)` with `c != 1` is encoded.
    pub espnow_channel: Option<u8>,
}

/// A new invite version for the same channel, sent without the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteUpdate {
    pub version: u16,
    pub valid_until: u32,
    pub depots: heapless::Vec<DepotId, MAX_DEPOTS>,
}

impl Invite {
    /// Encodes the invite. Fails if the region name breaks the rules.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        validate_region(&self.region)?;
        validate_espnow_channel(self.espnow_channel)?;
        Ok(self.encode())
    }

    /// Decodes an invite. The format byte must be 1.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { b, pos: 0 };
        if r.u8()? != FORMAT {
            return Err(Error::UnknownVersion);
        }
        let version = u16::from_le_bytes(r.arr()?);
        let secret = ChannelSecret(r.arr()?);
        let valid_from = u32::from_le_bytes(r.arr()?);
        let valid_until = u32::from_le_bytes(r.arr()?);

        let depot_count = r.u8()? as usize;
        if depot_count > MAX_DEPOTS {
            return Err(Error::Invalid("depot count"));
        }
        let mut depots = heapless::Vec::new();
        for _ in 0..depot_count {
            depots.push(DepotId(r.arr()?)).map_err(|_| Error::TooLong)?;
        }

        let region_len = r.u8()? as usize;
        if region_len > MAX_REGION {
            return Err(Error::TooLong);
        }
        let region_str = core::str::from_utf8(r.take(region_len)?)
            .map_err(|_| Error::Invalid("region is not UTF-8"))?;
        validate_region(region_str)?;
        let mut region = heapless::String::new();
        let _ = region.push_str(region_str);

        let name_len = r.u8()? as usize;
        if name_len > MAX_NAME {
            return Err(Error::TooLong);
        }
        let name_str = core::str::from_utf8(r.take(name_len)?)
            .map_err(|_| Error::Invalid("event name is not UTF-8"))?;
        let mut event_name = heapless::String::new();
        let _ = event_name.push_str(name_str);

        // The optional ESP-NOW channel is the last byte, if any.
        let espnow_channel = match b.len() - r.pos {
            0 => None,
            1 => {
                let c = r.u8()?;
                if !(ESPNOW_CHANNEL_MIN..=ESPNOW_CHANNEL_MAX).contains(&c) {
                    return Err(Error::Invalid("ESP-NOW channel"));
                }
                // Channel 1 is the default, so it is not kept.
                (c != 1).then_some(c)
            }
            _ => return Err(Error::BadLength),
        };
        Ok(Self {
            version,
            secret,
            valid_from,
            valid_until,
            depots,
            region,
            event_name,
            espnow_channel,
        })
    }

    /// The text form: `MESHKEEP:` and the bytes in upper-case base32, no padding.
    pub fn to_text(&self) -> String {
        let bytes = self.encode();
        let mut out = String::with_capacity(PREFIX.len() + bytes.len() * 8 / 5 + 1);
        out.push_str(PREFIX);
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &byte in &bytes {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(BASE32[((acc >> bits) & 31) as usize] as char);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(BASE32[((acc << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    /// Parses the text form. Trims surrounding whitespace and accepts either case.
    pub fn from_text(s: &str) -> Result<Self, Error> {
        let t = s.trim();
        let body = match t.as_bytes().get(..PREFIX.len()) {
            Some(head) if head.eq_ignore_ascii_case(PREFIX.as_bytes()) => &t[PREFIX.len()..],
            _ => return Err(Error::Invalid("missing MESHKEEP: prefix")),
        };
        let mut buf = [0u8; MAX_BYTES];
        let n = base32_decode(body, &mut buf)?;
        Self::from_bytes(&buf[..n])
    }

    /// A reissue of this invite with one more depot appended. The version
    /// goes up by one; everything else, including the ESP-NOW channel, is kept.
    /// Fails with `TooLong` when the invite already holds 8 depots, and with
    /// `Invalid` when `d` is already listed.
    pub fn with_depot(&self, d: DepotId) -> Result<Invite, Error> {
        if self.depots.contains(&d) {
            return Err(Error::Invalid("depot already listed"));
        }
        let mut next = self.clone();
        next.depots.push(d).map_err(|_| Error::TooLong)?;
        next.version = self
            .version
            .checked_add(1)
            .ok_or(Error::Invalid("invite version"))?;
        Ok(next)
    }

    /// True if `unix` is inside the validity window, both ends included.
    pub fn is_valid_at(&self, unix: u32) -> bool {
        self.valid_from <= unix && unix <= self.valid_until
    }

    /// True if `self` is a newer version of `other` for the same channel secret.
    pub fn replaces(&self, other: &Invite) -> bool {
        self.version > other.version && bool::from(self.secret.0[..].ct_eq(&other.secret.0[..]))
    }

    /// Applies an update if its version is higher. Returns whether it was applied.
    /// The secret, region and event name do not change.
    pub fn apply_update(&mut self, u: &InviteUpdate) -> bool {
        if u.version <= self.version {
            return false;
        }
        self.version = u.version;
        self.valid_until = u.valid_until;
        self.depots = u.depots.clone();
        true
    }

    /// Encodes without validation, so `to_text` can stay infallible.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_BYTES);
        out.push(FORMAT);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.secret.0);
        out.extend_from_slice(&self.valid_from.to_le_bytes());
        out.extend_from_slice(&self.valid_until.to_le_bytes());
        out.push(self.depots.len() as u8);
        for depot in &self.depots {
            out.extend_from_slice(&depot.0);
        }
        out.push(self.region.len() as u8);
        out.extend_from_slice(self.region.as_bytes());
        out.push(self.event_name.len() as u8);
        out.extend_from_slice(self.event_name.as_bytes());
        if let Some(c) = self.espnow_channel.filter(|&c| c != 1) {
            out.push(c);
        }
        out
    }
}

/// Checks a region name: empty (floods unscoped), or `#` followed by 1 to 29
/// characters from `a-z`, `0-9` and `-`.
pub fn validate_region(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Ok(());
    }
    let body = name
        .strip_prefix('#')
        .ok_or(Error::Invalid("region must start with #"))?;
    if body.is_empty() {
        return Err(Error::Invalid("region has no name"));
    }
    if body.len() > MAX_REGION - 1 {
        return Err(Error::TooLong);
    }
    if !body
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(Error::Invalid("region characters"));
    }
    Ok(())
}

/// Checks the optional ESP-NOW channel: absent, or 1 to 13.
pub fn validate_espnow_channel(channel: Option<u8>) -> Result<(), Error> {
    match channel {
        Some(c) if !(ESPNOW_CHANNEL_MIN..=ESPNOW_CHANNEL_MAX).contains(&c) => {
            Err(Error::Invalid("ESP-NOW channel"))
        }
        _ => Ok(()),
    }
}

/// Makes a region name from an event name: lower case, `a-z0-9` kept, other
/// runs become one `-`, cut to fit, then `-` and a 4-character random suffix.
/// Example: `#reading-half-k3f9`.
pub fn generate_region(event_name: &str, rng: &mut impl RngCore) -> heapless::String<MAX_REGION> {
    let mut slug: heapless::String<MAX_REGION> = heapless::String::new();
    let mut pending_dash = false;
    for c in event_name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            if pending_dash && !slug.is_empty() && slug.push('-').is_err() {
                break;
            }
            pending_dash = false;
            if slug.push(c).is_err() {
                break;
            }
        } else {
            pending_dash = true;
        }
    }
    slug.truncate(REGION_SLUG_MAX.min(slug.len()));
    let trimmed = slug.trim_end_matches('-').len();
    slug.truncate(trimmed);

    let mut out: heapless::String<MAX_REGION> = heapless::String::new();
    // Capacity is 30 by construction: 1 + 24 + 1 + 4 at most.
    let _ = out.push('#');
    if !slug.is_empty() {
        let _ = out.push_str(&slug);
        let _ = out.push('-');
    }
    for _ in 0..REGION_SUFFIX_LEN {
        let i = rng.next_u32() as usize % REGION_CHARS.len();
        let _ = out.push(REGION_CHARS[i] as char);
    }
    out
}

fn base32_decode(s: &str, out: &mut [u8]) -> Result<usize, Error> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut n = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(Error::Invalid("base32 character")),
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let slot = out.get_mut(n).ok_or(Error::TooLong)?;
            *slot = (acc >> bits) as u8;
            n += 1;
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 5 || acc != 0 {
        return Err(Error::Invalid("base32 padding"));
    }
    Ok(n)
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{FakeWallClock, WallClock};

    /// Fixed-seed generator for tests. The seed is fixed and must not change.
    struct TestRng(u32);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            // xorshift32
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.0 = x;
            x
        }

        fn next_u64(&mut self) -> u64 {
            (u64::from(self.next_u32()) << 32) | u64::from(self.next_u32())
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(4) {
                let w = self.next_u32().to_le_bytes();
                chunk.copy_from_slice(&w[..chunk.len()]);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    fn sample() -> Invite {
        let mut depots = heapless::Vec::new();
        let _ = depots.push(DepotId([1, 2, 3, 4]));
        let _ = depots.push(DepotId([5, 6, 7, 8]));
        let mut region = heapless::String::new();
        let _ = region.push_str("#reading-k3f"); // 12 characters
        let mut event_name = heapless::String::new();
        let _ = event_name.push_str("Reading Half Marathon 20"); // 24 bytes
        Invite {
            version: 3,
            secret: ChannelSecret([0x42; 16]),
            valid_from: 1_800_000_000,
            valid_until: 1_800_086_400,
            depots,
            region,
            event_name,
            espnow_channel: None,
        }
    }

    // Offsets in the encoding of `sample()`: depot count at 27, region
    // length at 36, name length at 49.
    const DEPOT_COUNT_AT: usize = 27;
    const REGION_LEN_AT: usize = 36;
    const NAME_LEN_AT: usize = 49;

    #[test]
    fn spec_example_is_74_bytes_and_128_characters() {
        let inv = sample();
        let bytes = inv.to_bytes().unwrap();
        assert_eq!(bytes.len(), 74);
        let text = inv.to_text();
        assert_eq!(text.len(), 128);
        assert!(text.starts_with("MESHKEEP:"));
        assert!(
            text[9..]
                .bytes()
                .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
        );
    }

    #[test]
    fn bytes_round_trip() {
        let inv = sample();
        let bytes = inv.to_bytes().unwrap();
        let back = Invite::from_bytes(&bytes).unwrap();
        assert_eq!(back.to_bytes().unwrap(), bytes);
        assert_eq!(back.version, 3);
        assert_eq!(back.valid_until, 1_800_086_400);
        assert_eq!(back.depots.as_slice(), inv.depots.as_slice());
        assert_eq!(back.region.as_str(), "#reading-k3f");
        assert_eq!(back.event_name.as_str(), "Reading Half Marathon 20");
    }

    #[test]
    fn text_round_trip_accepts_case_and_whitespace() {
        let inv = sample();
        let text = inv.to_text();
        let padded = alloc::format!(
            "  {}\n",
            text.to_lowercase().replacen("meshkeep:", "MeshKeep:", 1)
        );
        let back = Invite::from_text(&padded).unwrap();
        assert_eq!(back.to_bytes().unwrap(), inv.to_bytes().unwrap());
        assert_eq!(back.to_text(), text);
    }

    #[test]
    fn empty_region_is_allowed() {
        let mut inv = sample();
        inv.region.clear();
        let bytes = inv.to_bytes().unwrap();
        assert_eq!(bytes[REGION_LEN_AT], 0);
        assert_eq!(Invite::from_bytes(&bytes).unwrap().region.as_str(), "");
    }

    #[test]
    fn format_two_is_rejected() {
        let mut bytes = sample().to_bytes().unwrap();
        bytes[0] = 2;
        assert_eq!(
            Invite::from_bytes(&bytes).err(),
            Some(Error::UnknownVersion)
        );
    }

    #[test]
    fn event_name_over_32_bytes_is_rejected() {
        let mut bytes = sample().to_bytes().unwrap();
        bytes[NAME_LEN_AT] = 33;
        assert_eq!(Invite::from_bytes(&bytes).err(), Some(Error::TooLong));
    }

    #[test]
    fn more_than_eight_depots_is_rejected() {
        let mut bytes = sample().to_bytes().unwrap();
        bytes[DEPOT_COUNT_AT] = 9;
        assert!(matches!(Invite::from_bytes(&bytes), Err(Error::Invalid(_))));
    }

    #[test]
    fn bad_region_is_rejected_on_encode_and_decode() {
        let mut inv = sample();
        inv.region.clear();
        let _ = inv.region.push_str("#Reading");
        assert!(matches!(inv.to_bytes(), Err(Error::Invalid(_))));

        let mut bytes = sample().to_bytes().unwrap();
        bytes[REGION_LEN_AT + 1] = b'X';
        assert!(matches!(Invite::from_bytes(&bytes), Err(Error::Invalid(_))));
    }

    #[test]
    fn trailing_bytes_and_truncation_are_rejected() {
        let mut bytes = sample().to_bytes().unwrap();
        let short = bytes[..bytes.len() - 1].to_vec();
        assert_eq!(Invite::from_bytes(&short).err(), Some(Error::Truncated));
        bytes.extend_from_slice(&[6, 6]);
        assert_eq!(Invite::from_bytes(&bytes).err(), Some(Error::BadLength));
    }

    #[test]
    fn espnow_channel_round_trips() {
        let mut inv = sample();
        inv.espnow_channel = Some(6);
        let bytes = inv.to_bytes().unwrap();
        assert_eq!(bytes.len(), 75);
        assert_eq!(bytes[74], 6);
        let back = Invite::from_bytes(&bytes).unwrap();
        assert_eq!(back.espnow_channel, Some(6));
        assert_eq!(back.to_bytes().unwrap(), bytes);
        assert_eq!(
            Invite::from_text(&inv.to_text()).unwrap().espnow_channel,
            Some(6)
        );
    }

    #[test]
    fn absent_espnow_byte_decodes_to_none_and_channel_one_is_not_written() {
        let inv = sample();
        let bytes = inv.to_bytes().unwrap();
        assert_eq!(bytes.len(), 74);
        assert_eq!(Invite::from_bytes(&bytes).unwrap().espnow_channel, None);

        let mut one = sample();
        one.espnow_channel = Some(1);
        assert_eq!(one.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn espnow_channel_out_of_range_is_refused() {
        let mut inv = sample();
        inv.espnow_channel = Some(0);
        assert!(matches!(inv.to_bytes(), Err(Error::Invalid(_))));
        inv.espnow_channel = Some(14);
        assert!(matches!(inv.to_bytes(), Err(Error::Invalid(_))));

        let mut bytes = sample().to_bytes().unwrap();
        bytes.push(0);
        assert!(matches!(Invite::from_bytes(&bytes), Err(Error::Invalid(_))));
        *bytes.last_mut().unwrap() = 14;
        assert!(matches!(Invite::from_bytes(&bytes), Err(Error::Invalid(_))));
        *bytes.last_mut().unwrap() = 13;
        assert_eq!(Invite::from_bytes(&bytes).unwrap().espnow_channel, Some(13));
    }

    #[test]
    fn two_trailing_bytes_are_refused() {
        let mut bytes = sample().to_bytes().unwrap();
        bytes.extend_from_slice(&[6, 6]);
        assert_eq!(Invite::from_bytes(&bytes).err(), Some(Error::BadLength));
    }

    #[test]
    fn with_depot_appends_and_keeps_the_rest() {
        let mut inv = sample();
        inv.espnow_channel = Some(6);
        let next = inv.with_depot(DepotId([7, 7, 7, 7])).unwrap();
        assert_eq!(next.version, inv.version + 1);
        assert_eq!(next.depots.len(), 3);
        assert_eq!(next.depots[2], DepotId([7, 7, 7, 7]));
        assert_eq!(next.secret.0, inv.secret.0);
        assert_eq!(next.valid_from, inv.valid_from);
        assert_eq!(next.valid_until, inv.valid_until);
        assert_eq!(next.region.as_str(), inv.region.as_str());
        assert_eq!(next.event_name.as_str(), inv.event_name.as_str());
        assert_eq!(next.espnow_channel, Some(6));
        assert_eq!(inv.depots.len(), 2);
    }

    #[test]
    fn with_depot_refuses_a_depot_already_listed() {
        let inv = sample();
        assert_eq!(
            inv.with_depot(inv.depots[1]).err(),
            Some(Error::Invalid("depot already listed"))
        );
    }

    #[test]
    fn trailing_channel_one_decodes_to_none() {
        let mut bytes = sample().to_bytes().unwrap();
        bytes.push(1);
        assert_eq!(Invite::from_bytes(&bytes).unwrap().espnow_channel, None);
    }

    #[test]
    fn with_depot_refuses_a_ninth_depot() {
        let mut inv = sample();
        while inv.depots.len() < 8 {
            inv.depots
                .push(DepotId([inv.depots.len() as u8; 4]))
                .unwrap();
        }
        assert_eq!(
            inv.with_depot(DepotId([9, 9, 9, 9])).err(),
            Some(Error::TooLong)
        );
    }

    #[test]
    fn text_with_bad_characters_or_padding_is_rejected() {
        assert!(matches!(
            Invite::from_text("NOPREFIX"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            Invite::from_text("MESHKEEP:A"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            Invite::from_text("MESHKEEP:AB1"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn validity_window_uses_injected_clock() {
        let inv = sample();
        let clock = FakeWallClock::new(inv.valid_from - 1);
        assert!(!inv.is_valid_at(clock.unix_seconds()));
        clock.set(inv.valid_from);
        assert!(inv.is_valid_at(clock.unix_seconds()));
        clock.set(inv.valid_until);
        assert!(inv.is_valid_at(clock.unix_seconds()));
        clock.set(inv.valid_until + 1);
        assert!(!inv.is_valid_at(clock.unix_seconds()));
    }

    #[test]
    fn replaces_needs_same_secret_and_higher_version() {
        let old = sample();
        let mut new = sample();
        new.version = 4;
        assert!(new.replaces(&old));
        assert!(!old.replaces(&new));
        assert!(!old.replaces(&old));
        new.secret = ChannelSecret([0x43; 16]);
        assert!(!new.replaces(&old));
    }

    #[test]
    fn apply_update_only_accepts_higher_version() {
        let mut inv = sample();
        let mut depots = heapless::Vec::new();
        let _ = depots.push(DepotId([9, 9, 9, 9]));
        let update = InviteUpdate {
            version: 3,
            valid_until: 1,
            depots,
        };
        assert!(!inv.apply_update(&update));
        assert_eq!(inv.valid_until, 1_800_086_400);

        let lower = InviteUpdate {
            version: 2,
            ..update.clone()
        };
        assert!(!inv.apply_update(&lower));

        let higher = InviteUpdate {
            version: 4,
            valid_until: 1_900_000_000,
            ..update
        };
        inv.espnow_channel = Some(6);
        assert!(inv.apply_update(&higher));
        assert_eq!(inv.espnow_channel, Some(6));
        assert_eq!(inv.version, 4);
        assert_eq!(inv.valid_until, 1_900_000_000);
        assert_eq!(inv.depots.as_slice(), &[DepotId([9, 9, 9, 9])]);
        assert_eq!(inv.secret.0, [0x42; 16]);
        assert_eq!(inv.region.as_str(), "#reading-k3f");
    }

    #[test]
    fn validate_region_rules() {
        assert_eq!(validate_region(""), Ok(()));
        assert_eq!(validate_region("#a"), Ok(()));
        assert_eq!(validate_region("#reading-half-k3f9"), Ok(()));
        assert_eq!(
            validate_region(&alloc::format!("#{}", "a".repeat(29))),
            Ok(())
        );
        assert_eq!(
            validate_region(&alloc::format!("#{}", "a".repeat(30))),
            Err(Error::TooLong)
        );
        assert!(validate_region("reading").is_err());
        assert!(validate_region("#").is_err());
        assert!(validate_region("#Reading").is_err());
        assert!(validate_region("#a_b").is_err());
        assert!(validate_region("##a").is_err());
    }

    #[test]
    fn generated_region_is_valid_and_slugged() {
        let mut rng = TestRng(0x2545_f491);
        let region = generate_region("Reading Half Marathon 2027", &mut rng);
        assert_eq!(validate_region(&region), Ok(()));
        assert_eq!(region.len(), 30);
        // The slug is cut to 24 characters, so the 2027 is lost.
        assert!(region.starts_with("#reading-half-marathon-20"));
        let suffix = &region[region.len() - 4..];
        assert!(
            suffix
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }

    #[test]
    fn generated_region_normalises_the_event_name() {
        let mut rng = TestRng(0x1357_9bdf);
        let region = generate_region("  --Club!! Night  ", &mut rng);
        assert!(region.starts_with("#club-night-"));
        assert_eq!(validate_region(&region), Ok(()));

        let bare = generate_region("!!!", &mut rng);
        assert_eq!(bare.len(), 5);
        assert_eq!(validate_region(&bare), Ok(()));
    }
}

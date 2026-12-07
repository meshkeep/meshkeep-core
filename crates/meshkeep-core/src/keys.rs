//! Key derivation from a channel secret (wire format section 1).
//!
//! Members derive every key from the 16-byte channel secret. A depot holds
//! only `DepotChannelKeys`, which cannot be used to read the secret, `enc` or
//! `mac`. No `Debug` output prints key bytes.

use core::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::types::DepotId;

const SALT: &[u8] = b"meshkeep";
const LABEL_ENC: &[u8] = b"meshkeep v1 enc";
const LABEL_MAC: &[u8] = b"meshkeep v1 mac";
const LABEL_DEPOT: &[u8] = b"meshkeep depot";
const LABEL_LINK_ENC: &[u8] = b"meshkeep link enc";
const LABEL_LINK_MAC: &[u8] = b"meshkeep link mac";

/// Longest link label plus the 4-byte depot ID.
const LINK_INFO_MAX: usize = 21;

/// A 16-byte channel secret.
#[derive(Clone)]
pub struct ChannelSecret(pub [u8; 16]);

impl fmt::Debug for ChannelSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelSecret(<redacted>)")
    }
}

/// The channel hash: the first byte of SHA-256(K).
pub fn channel_hash(secret: &ChannelSecret) -> u8 {
    Sha256::digest(secret.0)[0]
}

/// Per-depot link keys, K_lenc(D) and K_lmac(D).
#[derive(Clone)]
pub struct LinkKeys {
    pub enc: [u8; 16],
    pub mac: [u8; 32],
}

impl fmt::Debug for LinkKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkKeys")
            .field("enc", &"<redacted>")
            .field("mac", &"<redacted>")
            .finish()
    }
}

/// Everything a member derives from the channel secret.
#[derive(Clone)]
pub struct MemberKeys {
    pub secret: [u8; 16],
    pub channel_hash: u8,
    pub enc: [u8; 16],
    pub mac: [u8; 32],
    pub depot: [u8; 32],
    prk: [u8; 32],
}

impl MemberKeys {
    pub fn derive(secret: &ChannelSecret) -> Self {
        let prk = extract(SALT, &secret.0);
        Self {
            secret: secret.0,
            channel_hash: channel_hash(secret),
            enc: expand(&prk, LABEL_ENC),
            mac: expand(&prk, LABEL_MAC),
            depot: expand(&prk, LABEL_DEPOT),
            prk,
        }
    }

    /// The link keys for one depot.
    pub fn link(&self, depot: DepotId) -> LinkKeys {
        LinkKeys {
            enc: expand_link(&self.prk, LABEL_LINK_ENC, depot),
            mac: expand_link(&self.prk, LABEL_LINK_MAC, depot),
        }
    }
}

impl fmt::Debug for MemberKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberKeys")
            .field("channel_hash", &self.channel_hash)
            .finish_non_exhaustive()
    }
}

/// What a depot holds per channel (wire format section 8), never the secret.
#[derive(Clone)]
pub struct DepotChannelKeys {
    pub channel_hash: u8,
    pub depot_id: DepotId,
    pub depot: [u8; 32],
    pub link: LinkKeys,
}

impl DepotChannelKeys {
    pub fn for_depot(keys: &MemberKeys, depot: DepotId) -> Self {
        Self {
            channel_hash: keys.channel_hash,
            depot_id: depot,
            depot: keys.depot,
            link: keys.link(depot),
        }
    }
}

impl fmt::Debug for DepotChannelKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DepotChannelKeys")
            .field("channel_hash", &self.channel_hash)
            .field("depot_id", &self.depot_id)
            .finish_non_exhaustive()
    }
}

/// HKDF-Extract with SHA-256 (RFC 5869).
fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// HKDF-Expand with SHA-256 (RFC 5869). `N` is at most 255 * 32 bytes.
fn expand<const N: usize>(prk: &[u8; 32], info: &[u8]) -> [u8; N] {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK is valid");
    let mut out = [0u8; N];
    hk.expand(info, &mut out)
        .expect("output length is within the HKDF limit");
    out
}

/// HKDF-Expand with info = label || depot ID.
fn expand_link<const N: usize>(prk: &[u8; 32], label: &[u8], depot: DepotId) -> [u8; N] {
    let mut info = [0u8; LINK_INFO_MAX];
    let len = label.len();
    info[..len].copy_from_slice(label);
    info[len..len + 4].copy_from_slice(&depot.0);
    expand(prk, &info[..len + 4])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn test_secret() -> ChannelSecret {
        let mut k = [0u8; 16];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        ChannelSecret(k)
    }

    const TEST_DEPOT: DepotId = DepotId([0x01, 0x02, 0x03, 0x04]);

    /// Debug output in a fixed buffer, so the tests run without alloc.
    fn debug_of<T: fmt::Debug>(v: &T) -> heapless::String<192> {
        use core::fmt::Write;
        let mut s = heapless::String::new();
        write!(s, "{:?}", v).unwrap();
        s
    }

    #[test]
    fn hkdf_wrapper_matches_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = hex::<13>("000102030405060708090a0b0c");
        let info: [u8; 10] = hex::<10>("f0f1f2f3f4f5f6f7f8f9");
        let prk = extract(&salt, &ikm);
        assert_eq!(
            prk,
            hex::<32>("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let okm: [u8; 42] = expand(&prk, &info);
        assert_eq!(
            okm,
            hex::<42>(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    // Expected values from tools/crosscheck/keys.py (Python hmac and hashlib only).
    #[test]
    fn keys_match_python_crosscheck() {
        let secret = test_secret();
        let keys = MemberKeys::derive(&secret);
        let link = keys.link(TEST_DEPOT);

        assert_eq!(channel_hash(&secret), 0xbe);
        assert_eq!(keys.channel_hash, 0xbe);
        assert_eq!(keys.secret, hex::<16>("000102030405060708090a0b0c0d0e0f"));
        assert_eq!(
            keys.prk,
            hex::<32>("2027b6fe79ed4ea89763baf07895d0d2acc7360ba9670b1753b2be5ce814e51c")
        );
        assert_eq!(keys.enc, hex::<16>("824e1b66619f8ba9f87f94d16952f5fe"));
        assert_eq!(
            keys.mac,
            hex::<32>("dc4d60973eaa192e74fb2a71f56d825b539822fee456ca015de32675d012fe48")
        );
        assert_eq!(
            keys.depot,
            hex::<32>("8ff38b6c5dc91944724513b94eb7d2004262b774df5da0e14922a6e028e634d7")
        );
        assert_eq!(link.enc, hex::<16>("ab612719285ea301d4f76f7d7fa68143"));
        assert_eq!(
            link.mac,
            hex::<32>("486eb79d31c0b99fc053a2165935354c37ffc97548fd73512530a52cae3f4276")
        );
    }

    #[test]
    fn depot_keys_carry_only_depot_material() {
        let keys = MemberKeys::derive(&test_secret());
        let depot = DepotChannelKeys::for_depot(&keys, TEST_DEPOT);

        // Exhaustive destructuring: adding a field that could hold the
        // secret, enc or mac breaks this test until it is reviewed.
        let DepotChannelKeys {
            channel_hash,
            depot_id,
            depot: k_depot,
            link,
        } = depot;
        let LinkKeys { enc, mac } = link;

        assert_eq!(channel_hash, keys.channel_hash);
        assert_eq!(depot_id, TEST_DEPOT);
        assert_eq!(k_depot, keys.depot);
        assert_eq!(enc, keys.link(TEST_DEPOT).enc);
        assert_eq!(mac, keys.link(TEST_DEPOT).mac);
        assert_ne!(k_depot[..16], keys.enc[..]);
        assert_ne!(k_depot, keys.mac);
    }

    #[test]
    fn debug_output_prints_no_key_bytes() {
        let secret = test_secret();
        let keys = MemberKeys::derive(&secret);
        let link = keys.link(TEST_DEPOT);
        let depot = DepotChannelKeys::for_depot(&keys, TEST_DEPOT);

        assert_eq!(debug_of(&secret), "ChannelSecret(<redacted>)");
        assert_eq!(debug_of(&keys), "MemberKeys { channel_hash: 190, .. }");
        assert_eq!(
            debug_of(&link),
            "LinkKeys { enc: \"<redacted>\", mac: \"<redacted>\" }"
        );
        assert_eq!(
            debug_of(&depot),
            "DepotChannelKeys { channel_hash: 190, depot_id: DepotId([1, 2, 3, 4]), .. }"
        );
    }
}

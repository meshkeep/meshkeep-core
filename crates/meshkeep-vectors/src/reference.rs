//! A second implementation of the wire format's primitives, written straight
//! from the spec text and sharing no code with `meshkeep-core`. The generator
//! checks every core output against it.

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;
type Aes128Ctr = ctr::Ctr128BE<Aes128>;

pub struct Keys {
    pub prk: [u8; 32],
    pub channel_hash: u8,
    pub enc: [u8; 16],
    pub mac: [u8; 32],
    pub depot: [u8; 32],
}

pub struct LinkKeys {
    pub enc: [u8; 16],
    pub mac: [u8; 32],
}

pub fn keys(secret: &[u8; 16]) -> Keys {
    let (prk, hk) = Hkdf::<Sha256>::extract(Some(b"meshkeep"), secret);
    let mut enc = [0u8; 16];
    hk.expand(b"meshkeep v1 enc", &mut enc).unwrap();
    let mut mac = [0u8; 32];
    hk.expand(b"meshkeep v1 mac", &mut mac).unwrap();
    let mut depot = [0u8; 32];
    hk.expand(b"meshkeep depot", &mut depot).unwrap();
    Keys {
        prk: prk.into(),
        channel_hash: Sha256::digest(secret)[0],
        enc,
        mac,
        depot,
    }
}

pub fn link_keys(secret: &[u8; 16], depot_id: [u8; 4]) -> LinkKeys {
    let (_, hk) = Hkdf::<Sha256>::extract(Some(b"meshkeep"), secret);
    let mut info = b"meshkeep link enc".to_vec();
    info.extend_from_slice(&depot_id);
    let mut enc = [0u8; 16];
    hk.expand(&info, &mut enc).unwrap();
    let mut info = b"meshkeep link mac".to_vec();
    info.extend_from_slice(&depot_id);
    let mut mac = [0u8; 32];
    hk.expand(&info, &mut mac).unwrap();
    LinkKeys { enc, mac }
}

pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn ctr(key: &[u8; 16], block: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    Aes128Ctr::new(key.into(), block.into()).apply_keystream(&mut out);
    out
}

/// `HMAC-SHA256(K_mac, record[0..len-8] with byte 1 set to 0)[0..8]`.
pub fn record_tag(k_mac: &[u8; 32], record_without_tag: &[u8]) -> [u8; 8] {
    let mut copy = record_without_tag.to_vec();
    copy[1] = 0;
    hmac(k_mac, &[&copy])[..8].try_into().unwrap()
}

/// The whole `GRP_DATA` payload for a record, built from the spec's formulas.
pub fn envelope(k: &Keys, secret: &[u8; 16], data_type: u16, record: &[u8]) -> Vec<u8> {
    let mut p0 = data_type.to_le_bytes().to_vec();
    p0.push(record.len() as u8);
    p0.extend_from_slice(record);
    while !p0.len().is_multiple_of(16) {
        p0.push(0);
    }
    let cipher = Aes128::new(GenericArray::from_slice(secret));
    let mut c = Vec::new();
    for block in p0.chunks(16) {
        let mut b = GenericArray::clone_from_slice(block);
        cipher.encrypt_block(&mut b);
        c.extend_from_slice(&b);
    }
    let t: [u8; 16] = hmac(&k.depot, &[&[k.channel_hash], &c])[..16]
        .try_into()
        .unwrap();
    let mut mac_key = secret.to_vec();
    mac_key.extend_from_slice(&[0u8; 16]);
    let mac = &hmac(&mac_key, &[&c, &t])[..2];

    let mut payload = vec![k.channel_hash];
    payload.extend_from_slice(mac);
    payload.extend_from_slice(&c);
    payload.extend_from_slice(&t);
    payload
}

/// `SHA-256(payload type || payload)[0..8]`.
pub fn packet_hash(payload_type: u8, payload: &[u8]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update([payload_type]);
    h.update(payload);
    h.finalize()[..8].try_into().unwrap()
}

/// A link packet from the spec's layout. `body` is plaintext; `index` is the
/// reply number of a replay.
#[allow(clippy::too_many_arguments)]
pub fn link_packet(
    lk: &LinkKeys,
    kind: u8,
    depot: [u8; 4],
    epoch: u16,
    n: [u8; 4],
    index: u8,
    body: &[u8],
    with_mac: bool,
) -> Vec<u8> {
    let mut out = vec![0x6b, 0x10 | kind];
    out.extend_from_slice(&depot);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&n);
    let mut block = [0u8; 16];
    block[..4].copy_from_slice(&depot);
    block[4..6].copy_from_slice(&epoch.to_le_bytes());
    block[6..10].copy_from_slice(&n);
    block[10] = 0x10 | kind;
    block[11] = index;
    out.extend_from_slice(&ctr(&lk.enc, &block, body));
    if with_mac {
        let mac = hmac(&lk.mac, &[&out])[..8].to_vec();
        out.extend_from_slice(&mac);
    }
    out
}

/// PBKDF2-HMAC-SHA256, 32 bytes out (one block), from RFC 8018 section 5.2.
pub fn pbkdf2_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut u = hmac(password, &[salt, &1u32.to_be_bytes()]);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac(password, &[&u]);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t
}

/// ChaCha20-Poly1305 seal: ciphertext followed by the 16-byte tag.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    chacha20poly1305::ChaCha20Poly1305::new(key.into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap()
}

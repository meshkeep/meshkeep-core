//! Stock group dispatch at meshcore-dev/MeshCore a2921870. See Mesh.cpp
//! 225–248, BaseChatMesh.cpp 405–460 and MyMesh.cpp 544–624. The companion
//! understands the group envelope. Application checks belong to the host.
use aes::{
    Aes128,
    cipher::{BlockDecrypt, KeyInit},
};
use hmac::{Hmac, Mac};
use meshkeep_companion::{MAX_FRAME_SIZE, codes::resp};
use meshkeep_core::{ChannelSecret, RawPacket, Route, channel_hash};
use sha2::Sha256;

pub(super) const TEXT: u8 = 5;
const MAX_MATCHES: usize = 4;

fn decrypt<'a>(
    candidates: impl Iterator<Item = &'a [u8; 16]>,
    tag: &[u8],
    ciphertext: &[u8],
) -> Option<(&'a [u8; 16], Vec<u8>)> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    for secret in candidates.take(MAX_MATCHES) {
        // MeshCore zero-extends the channel secret to 32 bytes for HMAC.
        let mut key = [0; 32];
        key[..16].copy_from_slice(secret);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).ok()?;
        mac.update(ciphertext);
        if mac.verify_truncated_left(tag).is_err() {
            continue;
        }
        let cipher = Aes128::new(secret.into());
        let mut clear = ciphertext.to_vec();
        for block in clear.chunks_exact_mut(16) {
            cipher.decrypt_block(block.into());
        }
        return Some((secret, clear));
    }
    None
}

pub(super) fn frame(
    pkt: &RawPacket,
    slots: &[(String, [u8; 16])],
    app_version: u8,
    snr: i8,
) -> Option<Vec<u8>> {
    let (&selector, rest) = pkt.payload.split_first()?;
    let (tag, ciphertext) = rest.split_first_chunk::<2>()?;
    let candidates = slots.iter().filter_map(|(name, secret)| {
        (!name.is_empty() && channel_hash(&ChannelSecret(*secret)) == selector).then_some(secret)
    });
    let (secret, clear) = decrypt(candidates, tag, ciphertext)?;
    // The firmware's findChannelIdx returns the first matching secret.
    let slot = slots.iter().position(|(_, k)| k == secret)? as u8;
    let path = match pkt.route {
        Route::Direct => 0xff,
        Route::Flood | Route::ScopedFlood { .. } => pkt.path.path_len_byte(),
    };
    if pkt.payload_type == TEXT {
        let (header, body) = clear.split_first_chunk::<5>()?;
        if header[4] >> 2 != 0 {
            return None;
        }
        let mut frame = if app_version >= 3 {
            vec![resp::CHANNEL_MSG_RECV_V3, snr as u8, 0, 0]
        } else {
            vec![resp::CHANNEL_MSG_RECV]
        };
        frame.extend([slot, path, 0]);
        frame.extend_from_slice(&header[..4]);
        let text = body.split(|&b| b == 0).next()?;
        frame.extend_from_slice(&text[..text.len().min(MAX_FRAME_SIZE - frame.len())]);
        return Some(frame);
    }
    let (header, body) = clear.split_first_chunk::<3>()?;
    let data = body.get(..usize::from(header[2]))?;
    if data.len() > MAX_FRAME_SIZE - 9 {
        return None;
    }
    let mut frame = vec![resp::CHANNEL_DATA_RECV, snr as u8, 0, 0, slot, path];
    frame.extend_from_slice(header);
    frame.extend_from_slice(data);
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshkeep_core::{MemberKeys, channel};

    #[test]
    fn try_four_candidates_in_slot_order_after_selector_lookup() {
        // Supply the output of the one-byte index directly. All secrets are
        // independent synthetic inputs. No selector search is needed.
        let candidates = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];
        for (i, key) in candidates.iter().enumerate() {
            let keys = MemberKeys::derive(&ChannelSecret(*key));
            let bytes = channel::seal(&keys, b"test").unwrap();
            let result = decrypt(candidates.iter(), &bytes[1..3], &bytes[3..]);
            assert_eq!(result.map(|(k, _)| k), (i < MAX_MATCHES).then_some(key));
        }
    }
}

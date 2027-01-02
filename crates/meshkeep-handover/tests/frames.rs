//! Offline sizing experiment. Public fixture keys and nonces. These are
//! never provisioned or sent. No product code accepts this test profile.
use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit},
};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, Payload},
};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use meshkeep_core::{
    PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route,
    identity::{packet_hash, transport_code},
};
use meshkeep_sim::{
    Endpoint, LinkCfg, NodeId, RadioParams, RegionCfg, RepeaterConfig, Sim, SimConfig,
    StockRepeater,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const RAW: usize = 169;
const OBJECT: usize = 93;
const SCOPE: &[u8; 8] = b"period08";
const SITE: &[u8; 8] = b"east0004";
const CHANNEL: [u8; 16] = [11; 16];
const REGION: [u8; 16] = [12; 16];
const ADMISSION: [u8; 32] = [13; 32];
const MEMBER: [u8; 32] = [14; 32];
const SITE_SEED: [u8; 32] = [15; 32];
const ENVELOPE: u16 = 0xff6c; // experimental only, distinct from the event trial
const TEXT: &str = "0123456789abcdef0123456789abcdé";

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in bytes {
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

fn mac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    h.update(data);
    h.finalize().into_bytes().into()
}

fn object(text: &str) -> Option<Vec<u8>> {
    // The original vector uses exactly one message under this nonce.
    sealed_report(7, 1, text, [16; 12])
}

fn sealed_report(stream: u32, seq: u64, text: &str, nonce: [u8; 12]) -> Option<Vec<u8>> {
    Content::injected().seal(stream, seq, text, nonce)
}

struct Content {
    key: [u8; 32],
    period: u32,
    aad: Vec<u8>,
}

impl Content {
    fn injected() -> Self {
        Self {
            key: MEMBER,
            period: 8,
            aad: [b"handover-object/v1".as_slice(), SCOPE].concat(),
        }
    }

    fn seal(&self, stream: u32, seq: u64, text: &str, nonce: [u8; 12]) -> Option<Vec<u8>> {
        if stream > 999999 || text.is_empty() || text.len() > meshkeep_handover::MAX_TEXT {
            return None;
        }
        let mut clear = format!("stream{stream:06}").into_bytes();
        clear.extend_from_slice(&seq.to_le_bytes());
        clear.extend_from_slice(&28800u64.to_le_bytes());
        clear.extend_from_slice(&self.period.to_le_bytes());
        clear.push(text.len() as u8);
        clear.extend_from_slice(text.as_bytes());
        clear.resize(65, 0);
        let mut sealed = nonce.to_vec();
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        sealed.extend(
            cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &clear,
                        aad: &self.aad,
                    },
                )
                .unwrap(),
        );
        Some(sealed)
    }

    fn open(&self, bytes: &[u8]) -> Option<(String, String)> {
        if bytes.len() != OBJECT {
            return None;
        }
        let clear = ChaCha20Poly1305::new((&self.key).into())
            .decrypt(
                (&bytes[..12]).into(),
                Payload {
                    msg: &bytes[12..],
                    aad: &self.aad,
                },
            )
            .ok()?;
        if &clear[..6] != b"stream"
            || clear[28..32] != self.period.to_le_bytes()
            || !(1..=32).contains(&clear[32])
            || !clear[6..12].iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let stream = std::str::from_utf8(&clear[6..12])
            .ok()?
            .parse::<u64>()
            .ok()?;
        let seq = u64::from_le_bytes(clear[12..20].try_into().ok()?);
        let end = 33 + usize::from(clear[32]);
        if clear[end..].iter().any(|&b| b != 0) {
            return None;
        }
        let text = String::from_utf8(clear[33..end].to_vec()).ok()?;
        Some((format!("{stream}-{seq}"), text))
    }
}

fn header(kind: u8, request: u8) -> Vec<u8> {
    let mut out = vec![1, kind];
    out.extend_from_slice(SITE);
    out.extend_from_slice(SCOPE);
    out.extend_from_slice(&[request; 12]);
    out.extend_from_slice(&1u16.to_le_bytes());
    assert_eq!(out.len(), 32);
    out
}

fn admitted(mut data: Vec<u8>) -> Vec<u8> {
    let tag = mac(&ADMISSION, &data);
    data.extend_from_slice(&tag[..16]);
    data
}

// Standard MeshCore channel envelope, with admission INSIDE the declared
// body. East knows the outer transport key but has no member content key.
fn group(body: &[u8]) -> Vec<u8> {
    let mut data = ENVELOPE.to_le_bytes().to_vec();
    data.push(body.len().try_into().unwrap());
    data.extend_from_slice(body);
    group_envelope(data)
}

fn group_envelope(data: Vec<u8>) -> Vec<u8> {
    group_envelope_with(&CHANNEL, data)
}

fn group_envelope_with(key: &[u8; 16], mut data: Vec<u8>) -> Vec<u8> {
    data.resize(data.len().next_multiple_of(16), 0);
    let cipher = Aes128::new(key.into());
    for block in data.chunks_exact_mut(16) {
        cipher.encrypt_block(block.into());
    }
    let tag = mac(key, &data);
    let mut payload = vec![Sha256::digest(key)[0], tag[0], tag[1]];
    payload.extend(data);
    payload
}

fn path(width: u8, hops: u8) -> Path {
    let bytes: Vec<_> = (1..=width * hops).collect();
    Path::from_wire(((width - 1) << 6) | hops, &bytes).unwrap()
}

fn path_field(route: &Path) -> Vec<u8> {
    let mut out = vec![route.path_len_byte()];
    out.extend_from_slice(route.bytes());
    out
}

fn packet(flood: bool, path: Path, payload: &[u8]) -> RawPacket {
    let (route, payload_type) = if flood {
        let region = transport_code(&REGION, PT_GRP_DATA, payload);
        (Route::ScopedFlood { codes: [region, 0] }, PT_GRP_DATA)
    } else {
        (Route::Direct, PT_RAW_CUSTOM)
    };
    RawPacket {
        route,
        payload_type,
        path,
        payload: payload.try_into().unwrap(),
    }
}

fn frame(flood: bool, path: &Path, payload: &[u8]) -> Option<Value> {
    let empty = Path::empty(path.hash_size());
    let (source, destination) = if flood {
        (&empty, path)
    } else {
        (path, &empty)
    };
    let tx = packet(flood, source.clone(), payload).encode().ok()?;
    let mut rx = packet(flood, destination.clone(), payload).encode().ok()?;
    if tx.len().max(rx.len()) > RAW {
        return None;
    }
    // Newly originated zero-hop packets use 0x00. A forwarding repeater
    // removes the last hop but preserves the width bits (Packet.h).
    if !flood && path.hops() > 0 {
        rx[1] = empty.path_len_byte();
    }
    for wire in [&tx, &rx] {
        let decoded = RawPacket::decode(wire).unwrap();
        assert_eq!(&decoded.payload[..], payload);
    }
    let sent = [&[65, 0][..], tx.as_slice()].concat();
    let logged = [&[0x88, 0, 0][..], rx.as_slice()].concat();
    assert!(sent.len() <= 172 && logged.len() <= 172);
    Some(json!({"send":hex(&sent),"log":hex(&logged)}))
}

fn signed(mut fields: Vec<u8>, domain: &[u8], subject: &[u8]) -> Vec<u8> {
    let transcript = [domain, fields.as_slice(), subject].concat();
    let key = SigningKey::from_bytes(&SITE_SEED);
    let sig = key.sign(&transcript);
    key.verifying_key()
        .verify_strict(&transcript, &sig)
        .unwrap();
    fields.extend_from_slice(&sig.to_bytes());
    fields
}

fn answer(request: u8, object: &[u8], return_hint: &Path, accepted: bool) -> Vec<u8> {
    let digest = Sha256::digest(object);
    let mut fields = header(3, request);
    fields.extend_from_slice(&4u64.to_le_bytes());
    fields.extend_from_slice(&digest[..16]);
    fields.extend_from_slice(&(if accepted { 86400u32 } else { 0 }).to_le_bytes());
    fields.extend_from_slice(&(if accepted { 1u16 } else { 2 }).to_le_bytes());
    assert_eq!(fields.len(), 62);
    fields.extend(path_field(return_hint));
    signed(fields, b"handover-receipt/v1", &digest)
}

fn exchange(path: &Path, object: &[u8]) -> Value {
    let back = path.reversed();
    let reverse = path_field(&back);
    let cold = group(&admitted([header(1, 1), object.to_vec()].concat()));
    let directed = admitted([header(2, 2), reverse.clone(), object.to_vec()].concat());
    let accept = answer(1, object, path, true);
    let refuse = answer(2, object, path, false);
    let digest = Sha256::digest(object);
    let status = admitted([header(4, 3), reverse.clone(), digest[..16].to_vec()].concat());
    let mut list = header(5, 4);
    list.extend(&reverse);
    list.extend_from_slice(&4u64.to_le_bytes());
    list.extend_from_slice(&0u32.to_le_bytes());
    let mut page = header(6, 4);
    page.extend_from_slice(&4u64.to_le_bytes());
    page.extend_from_slice(&1u32.to_le_bytes());
    page.extend_from_slice(&1u32.to_le_bytes());
    page.push(1);
    page.extend_from_slice(&digest[..16]);
    let page = signed(page, b"handover-page/v1", &[]);
    let fetch = admitted([header(7, 5), reverse, digest[..16].to_vec()].concat());
    let data = admitted([header(8, 5), object.to_vec()].concat());
    let mut exchange = json!({});
    for (name, payload, route) in [
        ("cold", cold, path),
        ("direct", directed, path),
        ("accept", accept, &back),
        ("full", refuse, &back),
        ("status", status, path),
        ("list", admitted(list), path),
        ("page", page, &back),
        ("fetch", fetch, path),
        ("data", data, &back),
    ] {
        exchange[name] = frame(name == "cold", route, &payload).unwrap();
    }
    exchange
}

#[test]
fn test_vectors_for_an_independent_decoder() {
    let sealed = object(TEXT).unwrap();
    assert_eq!(sealed.len(), OBJECT);
    assert!(object(&format!("{TEXT}x")).is_none());
    let mut cases = vec![];
    for width in 1..=3 {
        for hops in 0..=2 {
            cases.push(
                json!({"width":width,"hops":hops,"frames":exchange(&path(width,hops),&sealed)}),
            );
        }
    }
    let encoded = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/frames.json");
    if std::env::var_os("WRITE_HANDOVER_FRAMES").is_some() {
        std::fs::write(&file, &encoded).unwrap();
    }
    assert_eq!(std::fs::read_to_string(file).unwrap(), encoded);
}

#[test]
fn scoped_padding_cliff_and_direct_boundary() {
    let longest = path(3, 2);
    for (len, expected) in [(93, 159), (94, 175), (96, 175)] {
        let payload = group(&admitted([header(1, 1), vec![0; len]].concat()));
        let raw = packet(true, longest.clone(), &payload).encode().unwrap();
        assert_eq!(raw.len(), expected);
        assert_eq!(frame(true, &longest, &payload).is_some(), len == 93);
    }
    assert!(frame(false, &longest, &[0; 161]).is_some());
    assert!(frame(false, &longest, &[0; 162]).is_none());
}

#[test]
fn attempt_changes_repeater_identity_but_path_does_not() {
    let sealed = object(TEXT).unwrap();
    let first = group(&admitted([header(1, 1), sealed.clone()].concat()));
    let second = group(&admitted([header(1, 2), sealed].concat()));
    let id = packet_hash(PT_GRP_DATA, &first);
    assert_ne!(id, packet_hash(PT_GRP_DATA, &second));
    for hops in 0..=2 {
        let raw = packet(true, path(3, hops), &first);
        let heard = RawPacket::decode(&raw.encode().unwrap()).unwrap();
        assert_eq!(id, packet_hash(heard.payload_type, &heard.payload));
    }
}

// Route each frame through model repeaters instead of trusting the manually
// predicted receive log. All device timing and RF properties remain simulated.
struct Line {
    sim: Sim,
    left: NodeId,
    right: NodeId,
    last: NodeId,
}

impl Line {
    fn new(path: &Path, allow_flood: bool) -> Self {
        Self::configured(path, allow_flood, 380, LinkCfg::perfect(), Endpoint::new())
    }

    fn configured(
        path: &Path,
        allow_flood: bool,
        seed: u64,
        link: LinkCfg,
        depot: impl meshkeep_sim::SimNode,
    ) -> Self {
        let mut sim = Sim::new(SimConfig::new(seed));
        let left = sim.add_node("member", Endpoint::new());
        let right = sim.add_node("depot", depot);
        let mut last = left;
        for hop in path.bytes().chunks(path.hash_size() as usize) {
            let mut hash = [0; 3];
            hash[..hop.len()].copy_from_slice(hop);
            let mut cfg = RepeaterConfig::new(hash, RadioParams::UK_NARROW);
            cfg.regions.push(RegionCfg {
                key: REGION,
                allow_flood,
            });
            let id = sim.add_node("repeater", StockRepeater::new(cfg));
            sim.link_both(last, id, link);
            last = id;
        }
        sim.link_both(last, right, link);
        Self {
            sim,
            left,
            right,
            last,
        }
    }

    fn send(&mut self, reply: bool, raw: &[u8]) -> Vec<Vec<u8>> {
        let (src, dst) = if reply {
            (self.right, self.left)
        } else {
            (self.left, self.right)
        };
        let n = self.sim.node::<Endpoint>(dst).heard.len();
        self.sim
            .with_node::<Endpoint, _>(src, |node, _, _| ((), node.send(raw.to_vec())));
        self.sim.run_for(30_000).unwrap();
        self.sim.node::<Endpoint>(dst).heard[n..]
            .iter()
            .map(|p| p.raw.clone())
            .collect()
    }
}

fn unhex(encoded: &Value) -> Vec<u8> {
    let s = encoded.as_str().unwrap();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn observed_model_paths_match_all_predicted_frames() {
    for width in 1..=3 {
        for hops in 0..=2 {
            let p = path(width, hops);
            let frames = exchange(&p, &object(TEXT).unwrap());
            let mut line = Line::new(&p, true);
            for name in [
                "cold", "accept", "direct", "full", "status", "list", "page", "fetch", "data",
            ] {
                let tx = unhex(&frames[name]["send"]);
                let logged = unhex(&frames[name]["log"]);
                let reply = matches!(name, "accept" | "full" | "page" | "data");
                assert_eq!(
                    line.send(reply, &tx[2..]),
                    [&logged[3..]],
                    "{width} {hops} {name}"
                );
            }
        }
    }
}

#[test]
fn reverse_loss_stale_path_duplicate_and_region_refusal() {
    let p = path(3, 2);
    let obj = object(TEXT).unwrap();
    let frames = exchange(&p, &obj);
    let cold = unhex(&frames["cold"]["send"]);
    let response = unhex(&frames["accept"]["send"]);
    let mut line = Line::new(&p, true);
    assert_eq!(line.send(false, &cold[2..]).len(), 1);
    assert!(line.send(false, &cold[2..]).is_empty());
    let new = group(&admitted([header(1, 2), obj].concat()));
    let retry = packet(true, Path::empty(3), &new).encode().unwrap();
    assert_eq!(line.send(false, &retry).len(), 1);
    line.sim.link(line.right, line.last, LinkCfg::lossy(1.0));
    assert!(line.send(true, &response[2..]).is_empty());

    let mut stale = unhex(&frames["direct"]["send"]);
    stale[4] = 99; // address a missing first hop
    assert!(Line::new(&p, true).send(false, &stale[2..]).is_empty());
    assert!(Line::new(&p, false).send(false, &cold[2..]).is_empty());
}

#[tokio::test]
async fn connected_companion_can_carry_each_raw_packet_without_a_channel_slot() {
    use meshkeep_companion::{Companion, Event};
    use meshkeep_sim::SimCompanion;
    let radio = SimCompanion::new([0x35; 32], "test", 1, 0);
    let mut host = Companion::new(radio.clone());
    for width in 1..=3 {
        for hops in 0..=2 {
            let frames = exchange(&path(width, hops), &object(TEXT).unwrap());
            for pair in frames.as_object().unwrap().values() {
                let tx = unhex(&pair["send"]);
                let rx = unhex(&pair["log"]);
                host.send_raw(&tx[2..]).await.unwrap();
                let requests = radio.take_sent();
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].priority, tx[1]);
                assert_eq!(requests[0].raw, &tx[2..]);
                assert!(radio.push_rx(0, 0, &rx[3..]));
                let Event::RxLog { raw, .. } = host.next_event().await.unwrap() else {
                    panic!("no receive log")
                };
                assert_eq!(raw, &rx[3..]);
            }
        }
    }
    let frames = exchange(&path(3, 2), &object(TEXT).unwrap());
    let rx = unhex(&frames["cold"]["log"]);
    radio.set_connected(false);
    assert!(!radio.push_rx(0, 0, &rx[3..]));
    radio.set_connected(true);
    assert!(host.sync_next_message().await.unwrap().is_none());
    assert_eq!(radio.rx_dropped(), 1);
    assert!(radio.slot(0).unwrap().0.is_empty());
}

#[path = "frames/journey.rs"]
mod journey;

#[path = "frames/coexistence.rs"]
mod coexistence;

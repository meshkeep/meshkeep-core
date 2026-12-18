//! Generates the Meshkeep wire format test vectors from the reference code.
//!
//! Every input is fixed in this file: no clock, no RNG. The generator opens
//! every vector it builds with the matching `open` or `decode` function and
//! cross-checks the primitives against `reference`, a second implementation
//! written from the spec text. A failure is an error, never a quiet change.

pub mod reference;
pub mod val;

use meshkeep_core::api::{Command, Event, FORMAT_1, FORMAT_2};
use meshkeep_core::depot::DepotState;
use meshkeep_core::fec::coded::{LongAssembler, encode_long};
use meshkeep_core::fec::push::{BatchDecoder, BatchEncoder, push_symbol};
use meshkeep_core::link::{
    self, Announce, LinkHeader, LinkKind, List, Op, Request, Status, StatusCode,
};
use meshkeep_core::member::{ReceiveSource, RxMeta};
use meshkeep_core::message::{MessageId, attempt, attempt_prefixes};
use meshkeep_core::outbox::{OutboxState, Refusal};
use meshkeep_core::record::{self, Content, InviteUpdate, Opened, RecordHeader};
use meshkeep_core::{
    ChannelSecret, DepotId, Invite, MemberKeys, PT_GRP_DATA, PT_RAW_CUSTOM, Path, Prefix,
    RawPacket, Route, StoreEpoch, canonicalize, channel, content_hash, generate_region,
    packet_hash, region_key, transport_code,
};
use rand_core::{Error as RngError, RngCore};
use val::{Rows, Val, Vector};

type R<T> = Result<T, String>;

fn ensure(cond: bool, what: &str) -> R<()> {
    if cond {
        Ok(())
    } else {
        Err(format!("check failed: {what}"))
    }
}

fn ctx<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

/// What `generate` returns.
pub struct Output {
    /// The contents of `vectors/v1.json`.
    pub json: String,
    /// The contents of `vectors/v1.md`.
    pub md: String,
    /// The vector sections alone, for embedding in the spec.
    pub sections: String,
    /// Ids of the vectors that were opened with the matching `open` function.
    pub opened: Vec<String>,
}

const SECRET: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const DEPOT: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
const OTHER_DEPOT: [u8; 4] = [0x05, 0x06, 0x07, 0x08];
const SENDER: [u8; 4] = [0xa1, 0xa2, 0xa3, 0xa4];
const SENDER_EPOCH: u16 = 0x1234;
const STORE_EPOCH: u16 = 0xa55a;
/// A fixed "now": 2027-01-15 08:00:00 UTC.
const T0: u32 = 1_800_000_000;
/// Two hops of 2-byte hashes.
const PATH2: [u8; 4] = [0x0a, 0x0b, 0x0c, 0x0d];
const PATH2_LEN: u8 = 0x42;
const REGION_EVENT: &str = "Reading Half";
const LONG_TEXT: &str = "Net control to all stations: the bridge at mile 12 is closed, so divert via the old road. Marshals at 14 and 15 hold position until relieved. Medical moves to the village hall.";

/// Hands out a fixed byte sequence, so `seal` draws a known salt and nonce.
struct FixedBytes {
    data: Vec<u8>,
    at: usize,
}

impl RngCore for FixedBytes {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest {
            *d = self.data[self.at % self.data.len()];
            self.at += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for FixedBytes {}

/// Passphrase "caf" + e-acute + " au lait", NFC (precomposed) and NFD (e + U+0301), as UTF-8.
const PASS_NFC: &[u8] = b"caf\xc3\xa9 au lait";
const PASS_NFD: &[u8] = b"cafe\xcc\x81 au lait";
const SEAL_PLAINTEXT: &str = "{\"format\":1,\"event\":\"Reading Half\"}";
const SEAL_ITERS: u32 = 100_000;

/// Returns fixed values in turn, so `generate_region` is reproducible.
struct FixedRng {
    values: Vec<u32>,
    at: usize,
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let v = self.values[self.at % self.values.len()];
        self.at += 1;
        v
    }
    fn next_u64(&mut self) -> u64 {
        u64::from(self.next_u32())
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// A built channel message: its record, packet and names.
#[derive(Clone)]
struct Msg {
    text: String,
    header: RecordHeader,
    record: Vec<u8>,
    payload: Vec<u8>,
    canonical: Vec<u8>,
    hash: [u8; 8],
}

impl Msg {
    fn prefix(&self) -> [u8; 4] {
        self.hash[..4].try_into().unwrap()
    }
}

struct Gen {
    keys: MemberKeys,
    refk: reference::Keys,
    link: meshkeep_core::LinkKeys,
    reflink: reference::LinkKeys,
    opened: Vec<String>,
}

fn header(kind: u8, attempt: u8, sequence: u32, timestamp: u32) -> RecordHeader {
    RecordHeader {
        version: 1,
        kind,
        attempt,
        sender_prefix: SENDER,
        sender_epoch: SENDER_EPOCH,
        sequence,
        timestamp,
    }
}

fn path2() -> Path {
    Path::from_wire(PATH2_LEN, &PATH2).unwrap()
}

fn text_content(text: &str) -> R<Content> {
    let mut s = heapless::String::new();
    s.push_str(text).map_err(|_| "text too long".to_string())?;
    Ok(Content::Text(s))
}

fn header_rows(h: &RecordHeader) -> Rows {
    let mut r = Rows::new();
    r.num("version", h.version.into())
        .num("kind", h.kind.into())
        .num("attempt", h.attempt.into())
        .hex("sender_prefix", &h.sender_prefix)
        .num("sender_epoch", h.sender_epoch.into())
        .num("sequence", h.sequence.into())
        .num("timestamp", h.timestamp.into());
    r
}

impl Gen {
    fn new() -> Self {
        let keys = MemberKeys::derive(&ChannelSecret(SECRET));
        let link = keys.link(DepotId(DEPOT));
        Self {
            refk: reference::keys(&SECRET),
            reflink: reference::link_keys(&SECRET, DEPOT),
            keys,
            link,
            opened: Vec::new(),
        }
    }

    fn opened(&mut self, id: &str) {
        self.opened.push(id.to_string());
    }

    /// Builds a text message and checks its record and packet against the
    /// reference implementation.
    fn text_msg(&self, sequence: u32, timestamp: u32, attempt_no: u8, text: &str) -> R<Msg> {
        let hdr = header(1, attempt_no, sequence, timestamp);
        let rec = record::build(&self.keys, &hdr, &text_content(text)?).map_err(ctx("build"))?;
        let record = rec.to_vec();

        // Reference: counter block, body, tag.
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&SENDER);
        block[4..6].copy_from_slice(&SENDER_EPOCH.to_le_bytes());
        block[6..10].copy_from_slice(&sequence.to_le_bytes());
        block[10] = 0x11;
        ensure(block == record::counter_block(&hdr, 0), "counter block")?;
        let body = reference::ctr(&self.refk.enc, &block, text.as_bytes());
        ensure(body == record[16..record.len() - 8], "record body")?;
        let tag = reference::record_tag(&self.refk.mac, &record[..record.len() - 8]);
        ensure(tag == record[record.len() - 8..], "record tag")?;

        let payload = channel::seal(&self.keys, &record)
            .map_err(ctx("seal"))?
            .to_vec();
        ensure(
            payload == reference::envelope(&self.refk, &SECRET, channel::DATA_TYPE, &record),
            "envelope",
        )?;
        let mut canonical = payload.clone();
        canonicalize(&mut canonical);
        let hash = content_hash(&payload).0;
        ensure(
            hash == reference::packet_hash(6, &canonical),
            "content hash",
        )?;
        ensure(
            content_hash(&canonical).0 == hash,
            "content hash of canonical",
        )?;
        Ok(Msg {
            text: text.to_string(),
            header: hdr,
            record,
            payload,
            canonical,
            hash,
        })
    }

    /// Opens a message end to end: packet to record to text.
    fn open_msg(&self, m: &Msg) -> R<()> {
        ensure(
            channel::admit(self.keys.channel_hash, &self.keys.depot, &m.payload),
            "admit",
        )?;
        let rec = channel::open(&self.keys, &m.payload).map_err(ctx("channel open"))?;
        ensure(rec.as_slice() == m.record, "channel open record")?;
        match record::open(&self.keys, &rec).map_err(ctx("record open"))? {
            Opened::Known { hdr, content, tag } => {
                ensure(hdr == m.header, "opened header")?;
                ensure(tag == m.record[m.record.len() - 8..], "opened tag")?;
                match content {
                    Content::Text(t) => ensure(t.as_str() == m.text, "opened text"),
                    _ => Err("opened content is not text".to_string()),
                }
            }
            Opened::Unreadable { .. } => Err("record unreadable".to_string()),
        }
    }

    fn raw_link(&self, path: &Path, payload: &[u8]) -> R<Vec<u8>> {
        let packet = RawPacket {
            route: Route::Direct,
            payload_type: PT_RAW_CUSTOM,
            path: path.clone(),
            payload: heapless::Vec::from_slice(payload).map_err(|_| "payload too long")?,
        };
        let raw = packet.encode().map_err(ctx("raw encode"))?;
        ensure(
            RawPacket::decode(&raw).map_err(ctx("raw decode"))? == packet,
            "raw decode",
        )?;
        Ok(raw.to_vec())
    }

    fn hdr(&self, kind: LinkKind, n: [u8; 4]) -> LinkHeader {
        LinkHeader {
            kind,
            depot: DepotId(DEPOT),
            epoch: StoreEpoch(STORE_EPOCH),
            n,
        }
    }

    /// Common link inputs and the checks every sealed link packet passes.
    fn link_check(
        &self,
        kind: LinkKind,
        n: [u8; 4],
        index: u8,
        body: &[u8],
        sealed: &[u8],
    ) -> R<()> {
        let with_mac = kind.has_mac();
        let want = reference::link_packet(
            &self.reflink,
            kind as u8,
            DEPOT,
            STORE_EPOCH,
            n,
            index,
            body,
            with_mac,
        );
        ensure(sealed == want, "link packet against reference")?;
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&DEPOT);
        block[4..6].copy_from_slice(&STORE_EPOCH.to_le_bytes());
        block[6..10].copy_from_slice(&n);
        block[10] = 0x10 | kind as u8;
        block[11] = index;
        ensure(
            link::counter_block(&self.hdr(kind, n), index) == block,
            "link counter block",
        )?;
        let (h, b) = link::open(&self.link, sealed, index, with_mac).map_err(ctx("link open"))?;
        ensure(h == self.hdr(kind, n), "link header")?;
        ensure(b.as_slice() == body, "link body")
    }

    fn link_inputs(&self) -> Rows {
        Rows::new()
    }

    fn link_outputs(
        &self,
        kind: LinkKind,
        n: [u8; 4],
        index: u8,
        body: &[u8],
        sealed: &[u8],
        path: &Path,
    ) -> R<Rows> {
        let mut o = Rows::new();
        o.hex("body", body)
            .hex(
                "counter_block",
                &link::counter_block(&self.hdr(kind, n), index),
            )
            .hex("packet", sealed)
            .hex("raw_packet", &self.raw_link(path, sealed)?);
        Ok(o)
    }
}

// ---------------------------------------------------------------- vectors

impl Gen {
    fn v_keys(&mut self) -> R<Vector> {
        let r = &self.refk;
        let l = &self.reflink;
        ensure(r.channel_hash == self.keys.channel_hash, "channel hash")?;
        ensure(r.enc == self.keys.enc, "k_enc")?;
        ensure(r.mac == self.keys.mac, "k_mac")?;
        ensure(r.depot == self.keys.depot, "k_depot")?;
        ensure(l.enc == self.link.enc, "k_lenc")?;
        ensure(l.mac == self.link.mac, "k_lmac")?;
        let other = self.keys.link(DepotId(OTHER_DEPOT));
        let other_ref = reference::link_keys(&SECRET, OTHER_DEPOT);
        ensure(
            other.enc == other_ref.enc && other.mac == other_ref.mac,
            "other depot keys",
        )?;
        ensure(other.enc != self.link.enc, "link keys differ per depot")?;

        let mut inputs = Rows::new();
        inputs
            .hex("channel_secret", &SECRET)
            .hex("depot_id", &DEPOT);
        let mut o = Rows::new();
        o.hex("channel_hash", &[r.channel_hash])
            .hex("prk", &r.prk)
            .hex("k_enc", &r.enc)
            .hex("k_mac", &r.mac)
            .hex("k_depot", &r.depot)
            .hex("k_lenc", &l.enc)
            .hex("k_lmac", &l.mac)
            .hex("outer_mac_key", &[SECRET.as_slice(), &[0u8; 16]].concat());
        Ok(Vector {
            id: "keys".into(),
            title: "Keys".into(),
            note: "HKDF-SHA256 outputs for a 16-byte channel secret and a depot ID. `prk` is `HKDF-Extract(salt = \"meshkeep\", IKM = secret)`. `outer_mac_key` is the secret followed by 16 zero bytes, the key of MeshCore's 2-byte outer MAC.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_text(&mut self, m: &Msg) -> R<Vector> {
        self.open_msg(m)?;
        self.opened("text");
        let rec = &m.record;
        let c_t = &m.payload[3..];
        let (c, t) = c_t.split_at(c_t.len() - 16);
        let mut p0 = channel::DATA_TYPE.to_le_bytes().to_vec();
        p0.push(rec.len() as u8);
        p0.extend_from_slice(rec);
        while !p0.len().is_multiple_of(16) {
            p0.push(0);
        }
        ensure(c.len() == p0.len(), "ciphertext length")?;
        let mac = &m.payload[1..3];
        let mut mac_key = SECRET.to_vec();
        mac_key.extend_from_slice(&[0u8; 16]);
        ensure(reference::hmac(&mac_key, &[c, t])[..2] == *mac, "outer mac")?;
        ensure(
            channel::restore_mac(&self.keys, &m.canonical)
                .map_err(ctx("restore"))?
                .as_slice()
                == m.payload,
            "restore mac",
        )?;
        let flood = RawPacket {
            route: Route::Flood,
            payload_type: PT_GRP_DATA,
            path: Path::empty(2),
            payload: heapless::Vec::from_slice(&m.payload).map_err(|_| "too long")?,
        };
        let raw = flood.encode().map_err(ctx("encode"))?;
        ensure(raw[..2] == [0x19, 0x40], "flood header")?;

        let mut inputs = Rows::new();
        inputs
            .obj("record_header", header_rows(&m.header))
            .str("text", &m.text);
        let mut o = Rows::new();
        o.hex("counter_block", &record::counter_block(&m.header, 0))
            .hex("body_ciphertext", &rec[16..rec.len() - 8])
            .hex("tag", &rec[rec.len() - 8..])
            .hex("record", rec)
            .hex("p0", &p0)
            .hex("c", c)
            .hex("trailer", t)
            .hex("outer_mac", mac)
            .hex("payload", &m.payload)
            .hex("canonical_form", &m.canonical)
            .hex("content_hash", &m.hash)
            .hex("prefix", &m.prefix())
            .hex(
                "meshcore_packet_hash",
                &packet_hash(PT_GRP_DATA, &m.payload).0,
            )
            .hex("raw_flood_packet", &raw);
        let mut companion = Rows::new();
        companion
            .str("data_type", "0xff6b")
            .num("data_len", rec.len() as u64)
            .hex("data", rec);
        o.obj("stock_companion_channel_data", companion);
        Ok(Vector {
            id: "text".into(),
            title: "Text record and its packet".into(),
            note: "A kind 1 record with its counter block and tag, wrapped as a `GRP_DATA` payload with the admission trailer. `p0` is `data_type || data_len || record` zero-padded to blocks; `c` is its AES-128-ECB encryption under the secret; `trailer` is the admission trailer; `outer_mac` covers `c || trailer`. The canonical form zeroes the MAC field, and the content hash and prefix are taken from it. A stock companion receiving this packet passes `data` to its app as channel data of `data_type` and exactly `data_len` bytes. `raw_flood_packet` is the unscoped flood as sent (header 0x19, path_len 0x40).".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_other_mac(&mut self, m: &Msg) -> R<Vector> {
        let mut other = m.payload.clone();
        other[1] = 0xde;
        other[2] = 0xad;
        ensure(other != m.payload, "other mac differs")?;
        let mut canonical = other.clone();
        canonicalize(&mut canonical);
        ensure(canonical == m.canonical, "same canonical form")?;
        let hash = content_hash(&other).0;
        ensure(hash == m.hash, "same content hash")?;
        let mc = packet_hash(PT_GRP_DATA, &other).0;
        let mc0 = packet_hash(PT_GRP_DATA, &m.payload).0;
        ensure(mc != mc0, "other MeshCore packet hash")?;
        let rec = channel::open(&self.keys, &other).map_err(ctx("open other mac"))?;
        ensure(rec.as_slice() == m.record, "same record")?;
        ensure(
            channel::restore_mac(&self.keys, &other)
                .map_err(ctx("restore"))?
                .as_slice()
                == m.payload,
            "restore mac",
        )?;
        self.opened("text-other-mac");

        let mut inputs = Rows::new();
        inputs
            .hex("payload", &m.payload)
            .hex("replacement_mac", &other[1..3]);
        let mut o = Rows::new();
        o.hex("payload", &other)
            .hex("meshcore_packet_hash", &mc)
            .hex("original_meshcore_packet_hash", &mc0)
            .hex("canonical_form", &canonical)
            .hex("content_hash", &hash)
            .hex("record", &rec)
            .hex("restored_payload", &m.payload);
        Ok(Vector {
            id: "text-other-mac".into(),
            title: "Same payload, other MAC bytes".into(),
            note: "The packet of the previous vector with bytes 1 and 2 replaced. MeshCore's packet hash changes, so repeaters treat it as a new packet. The canonical form, content hash and record do not change, and `restored_payload` is the original packet rebuilt from `K || 0^16`.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_attempt(&mut self, m: &Msg) -> R<Vector> {
        let (payload, hash) = attempt(&self.keys, &m.record, 1).map_err(ctx("attempt"))?;
        let mut rec1 = m.record.clone();
        rec1[1] = 1;
        let mut hdr1 = m.header;
        hdr1.attempt = 1;
        let m1 = Msg {
            header: hdr1,
            record: rec1.clone(),
            payload: payload.to_vec(),
            canonical: {
                let mut c = payload.to_vec();
                canonicalize(&mut c);
                c
            },
            hash: hash.0,
            text: m.text.clone(),
        };
        self.open_msg(&m1)?;
        ensure(
            payload.as_slice()
                == reference::envelope(&self.refk, &SECRET, channel::DATA_TYPE, &rec1),
            "attempt envelope",
        )?;
        ensure(rec1[16..] == m.record[16..], "attempt keeps body and tag")?;
        ensure(rec1[2..] == m.record[2..], "attempt changes byte 1 only")?;
        ensure(hash.0 != m.hash, "attempt has a new content hash")?;
        let prefixes = attempt_prefixes(&self.keys, &m.record).map_err(ctx("prefixes"))?;
        ensure(
            prefixes[0].0 == m.prefix() && prefixes[1].0 == m1.prefix(),
            "attempt prefixes",
        )?;
        self.opened("text-attempt-1");

        let mut inputs = Rows::new();
        inputs.hex("record", &m.record).num("attempt", 1);
        let mut o = Rows::new();
        o.hex("record", &rec1)
            .hex("tag", &rec1[rec1.len() - 8..])
            .hex("payload", &m1.payload)
            .hex("canonical_form", &m1.canonical)
            .hex("content_hash", &hash.0)
            .hex("prefix", &m1.prefix())
            .hex(
                "meshcore_packet_hash",
                &packet_hash(PT_GRP_DATA, &m1.payload).0,
            )
            .hex_list(
                "attempt_prefixes_0_to_15",
                &prefixes.iter().map(|p| p.0.to_vec()).collect::<Vec<_>>(),
            );
        Ok(Vector {
            id: "text-attempt-1".into(),
            title: "Attempt 1 of the same message".into(),
            note: "Only byte 1 of the record changes: the tag and body are the same, the outer packet differs from the first cipher block on, and the content hash is new. `attempt_prefixes_0_to_15` are the prefixes a member holding the record ignores in announcements.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_long(&mut self) -> R<(Vector, Vec<Msg>)> {
        ensure(
            LONG_TEXT.is_ascii() && (102..=179).contains(&LONG_TEXT.len()),
            "long text size",
        )?;
        let hdr = header(2, 0, 8, T0 + 60);
        let records = encode_long(&self.keys, &hdr, LONG_TEXT).map_err(ctx("encode_long"))?;
        let mut object = vec![1u8];
        object.extend_from_slice(LONG_TEXT.as_bytes());
        let f = object.len();
        let k = f.div_ceil(90);
        ensure(
            k == 2 && records.len() == k + 1,
            "two source symbols and one repair",
        )?;

        let mut dmsg = b"meshkeep v1 obj".to_vec();
        dmsg.extend_from_slice(&SENDER);
        dmsg.extend_from_slice(&SENDER_EPOCH.to_le_bytes());
        dmsg.extend_from_slice(&8u32.to_le_bytes());
        dmsg.extend_from_slice(&(f as u16).to_le_bytes());
        dmsg.extend_from_slice(&object);
        let digest: [u8; 8] = reference::hmac(&self.refk.mac, &[&dmsg])[..8]
            .try_into()
            .unwrap();

        let mut pieces = Vec::new();
        let mut msgs = Vec::new();
        let mut rows = Vec::new();
        for (esi, rec) in records.iter().enumerate() {
            let rec = rec.to_vec();
            let payload = channel::seal(&self.keys, &rec)
                .map_err(ctx("seal"))?
                .to_vec();
            ensure(
                payload == reference::envelope(&self.refk, &SECRET, channel::DATA_TYPE, &rec),
                "piece envelope",
            )?;
            let mut canonical = payload.clone();
            canonicalize(&mut canonical);
            let hash = content_hash(&payload).0;
            let opened = channel::open(&self.keys, &payload).map_err(ctx("channel open"))?;
            ensure(opened.as_slice() == rec, "piece channel open")?;
            let (pf, pesi, pdigest, symbol) =
                match record::open(&self.keys, &rec).map_err(ctx("record open"))? {
                    Opened::Known {
                        content:
                            Content::Coded {
                                f,
                                esi,
                                digest,
                                symbol,
                            },
                        hdr: h,
                        tag,
                    } => {
                        ensure(h == hdr, "piece header")?;
                        ensure(tag == rec[rec.len() - 8..], "piece tag")?;
                        (f, esi, digest, symbol)
                    }
                    _ => return Err("piece is not a coded symbol".into()),
                };
            ensure(
                pf as usize == f && pesi as usize == esi && pdigest == digest,
                "piece fields",
            )?;
            let block = record::counter_block(&hdr, esi as u8);
            ensure(
                block[11] == esi as u8 && block[10] == 0x12,
                "sub is the ESI",
            )?;
            ensure(
                reference::ctr(&self.refk.enc, &block, &rec[16 + 11..rec.len() - 8]) == symbol,
                "piece body",
            )?;
            let mut p = Rows::new();
            p.num("esi", esi as u64)
                .hex("counter_block", &block)
                .hex("symbol", &symbol)
                .hex("tag", &rec[rec.len() - 8..])
                .hex("record", &rec)
                .hex("payload", &payload)
                .hex("canonical_form", &canonical)
                .hex("content_hash", &hash);
            pieces.push(Val::Obj(p));
            msgs.push(Msg {
                text: LONG_TEXT.to_string(),
                header: hdr,
                record: rec.clone(),
                payload,
                canonical,
                hash,
            });
            rows.push(rec);
        }

        // Which pieces are enough to decode.
        let id = MessageId::from_header(&hdr, digest);
        let mut decodes = Rows::new();
        for set in [vec![0usize, 1], vec![0, 2], vec![1, 2], vec![0, 1, 2]] {
            let mut asm = LongAssembler::new(id, k as u8, f as u16);
            let mut got = None;
            for &i in &set {
                if let Ok(Some(text)) = asm.add(&self.keys, &rows[i]) {
                    got = Some(text);
                }
            }
            if let Some(text) = &got {
                ensure(text == LONG_TEXT, "decoded long text")?;
            }
            let name = format!(
                "pieces_{}",
                set.iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join("_")
            );
            decodes.bool(&name, got.is_some());
        }
        let all_ok = matches!(decodes.0.last(), Some((_, Val::Bool(true))));
        ensure(all_ok, "all pieces decode")?;
        self.opened("long-message");

        let mut inputs = Rows::new();
        inputs
            .obj("record_header", header_rows(&hdr))
            .str("text", LONG_TEXT);
        let mut o = Rows::new();
        o.num("text_length", LONG_TEXT.len() as u64)
            .hex("object", &object)
            .num("f", f as u64)
            .num("k", k as u64)
            .hex("digest", &digest)
            .list("pieces", pieces)
            .obj("decodes_from_pieces", decodes);
        Ok((
            Vector {
                id: "long-message".into(),
                title: "Two-symbol long message".into(),
                note: format!(
                    "A {}-byte text is one RaptorQ object (`content type 1 || text`, F = {}, T = 90) of K = 2 source symbols plus one repair symbol: three pieces, ESI 0 to 2, all with the same digest. Each piece is a kind 2 record whose counter block carries its ESI in byte 11 and whose body is the 90-byte symbol. `decodes_from_pieces` says, for each set of pieces, whether the reference assembler decoded the text from it.",
                    LONG_TEXT.len(),
                    f
                ),
                inputs,
                outputs: o,
            },
            msgs,
        ))
    }

    fn v_raw_routes(&mut self, m: &Msg) -> R<Vector> {
        let mk = |route: Route, path: Path| -> R<Vec<u8>> {
            let p = RawPacket {
                route,
                payload_type: PT_GRP_DATA,
                path,
                payload: heapless::Vec::from_slice(&m.payload).map_err(|_| "too long")?,
            };
            let raw = p.encode().map_err(ctx("encode"))?;
            ensure(
                RawPacket::decode(&raw).map_err(ctx("decode"))?.payload == p.payload,
                "decode",
            )?;
            Ok(raw.to_vec())
        };
        let flood = mk(Route::Flood, Path::empty(2))?;
        let path = mk(Route::Direct, path2())?;
        let zero = mk(Route::Direct, Path::empty(2))?;
        ensure(flood[..2] == [0x19, 0x40], "flood")?;
        ensure(
            path[..2] == [0x1a, PATH2_LEN] && path[2..6] == PATH2,
            "direct path",
        )?;
        ensure(zero[..2] == [0x1a, 0x00], "zero-hop")?;
        self.opened("raw-routes");
        let mut inputs = Rows::new();
        inputs.hex("payload", &m.payload).hex("path", &PATH2);
        let mut o = Rows::new();
        o.hex("flood", &flood)
            .hex("along_path_2_hops", &path)
            .hex("zero_hop", &zero);
        Ok(Vector {
            id: "raw-routes".into(),
            title: "Raw packet routes".into(),
            note: "The packet of the text vector as the app sends it. Flood: `19 40 || payload`. Along a path of two 2-byte hashes: `1a 42 || path || payload`. Zero-hop: `1a 00 || payload`. The scoped flood (header 0x18) is in the region vector.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_announce(&mut self, msgs: &[&Msg], zero_hop: bool) -> R<Vector> {
        let prefixes: Vec<Prefix> = msgs.iter().map(|m| Prefix(m.prefix())).collect();
        let fingerprint = prefixes
            .iter()
            .fold(0u32, |a, p| a ^ u32::from_le_bytes(p.0));
        let via = if zero_hop { Path::empty(1) } else { path2() };
        let a = Announce {
            depot_time: 7_322,
            oldest_age: 2,
            held: msgs.len() as u16,
            newest_index: msgs.len() as u32,
            fingerprint,
            via: via.clone(),
            prefixes: heapless::Vec::from_slice(&prefixes).map_err(|_| "prefixes")?,
        };
        let counter: u32 = if zero_hop { 264 } else { 263 };
        let n = counter.to_le_bytes();
        let body = a.encode_body();
        ensure(
            Announce::decode_body(&body).map_err(ctx("decode"))? == a,
            "announce decode",
        )?;
        let sealed = link::seal(
            &self.link,
            &self.hdr(LinkKind::Announce, n),
            0,
            &body,
            true,
            via.bytes().len(),
        )
        .map_err(ctx("seal"))?;
        self.link_check(LinkKind::Announce, n, 0, &body, &sealed)?;
        let id = if zero_hop {
            "link-announce-zero-hop"
        } else {
            "link-announce"
        };
        self.opened(id);

        let mut inputs = self.link_inputs();
        inputs
            .num("send_counter", counter.into())
            .num("depot_time", a.depot_time.into())
            .num("oldest_held_age", a.oldest_age.into())
            .num("held", a.held.into())
            .num("newest_index", a.newest_index.into())
            .hex("via_path_len", &[via.path_len_byte()])
            .hex("via_path", via.bytes())
            .hex_list(
                "prefixes",
                &prefixes.iter().map(|p| p.0.to_vec()).collect::<Vec<_>>(),
            );
        let mut o = Rows::new();
        o.hex("fingerprint", &fingerprint.to_le_bytes());
        let sent_path = if zero_hop { Path::empty(1) } else { via };
        for (k, v) in self
            .link_outputs(LinkKind::Announce, n, 0, &body, &sealed, &sent_path)?
            .0
        {
            o.put(&k, v);
        }
        let (title, note) = if zero_hop {
            (
                "Announce, zero-hop",
                "The same announcement sent zero-hop: the via path is empty (`path_len` 0x00) and the raw packet is `3e 00 || packet`. Send counter 264.",
            )
        } else {
            (
                "Announce (link kind 1)",
                "An announcement of three held packets, the prefixes of the text vectors, sent along a path of two 2-byte hashes. `fingerprint` is the XOR of the prefixes read as little-endian 32-bit words. Send counter 263 (N). The raw packet is `3e 42 || path || packet`.",
            )
        };
        Ok(Vector {
            id: id.into(),
            title: title.into(),
            note: note.into(),
            inputs,
            outputs: o,
        })
    }

    fn v_request(&mut self, op_name: &str, tag: [u8; 4], op: Op) -> R<Vector> {
        let r = Request {
            tag,
            depot_time: 7_200,
            reply_path: path2(),
            op,
        };
        let sealed = r
            .seal(&self.link, DepotId(DEPOT), StoreEpoch(STORE_EPOCH))
            .map_err(ctx("seal"))?;
        let body = r.encode_body().map_err(ctx("encode"))?;
        self.link_check(LinkKind::Request, tag, 0, &body, &sealed)?;
        let (h, back) = Request::open(&self.link, &sealed).map_err(ctx("open"))?;
        ensure(
            back == r && h == self.hdr(LinkKind::Request, tag),
            "request open",
        )?;
        let id = format!("link-request-{op_name}");
        self.opened(&id);

        let mut inputs = self.link_inputs();
        inputs
            .hex("request_tag", &tag)
            .num("depot_time", 7_200)
            .hex("reply_path_len", &[PATH2_LEN])
            .hex("reply_path", &PATH2);
        let note = match &r.op {
            Op::List { since, max } => {
                inputs
                    .num("op", 1)
                    .num("since", (*since).into())
                    .num("max", (*max).into());
                "Op 1, list: arrival indices after 32 (a multiple of 16), at most 32 entries."
            }
            Op::Get { prefixes } => {
                inputs.num("op", 2).hex_list(
                    "prefixes",
                    &prefixes.iter().map(|p| p.0.to_vec()).collect::<Vec<_>>(),
                );
                "Op 2, get: the packets behind two prefixes."
            }
            Op::Check { hashes } => {
                inputs.num("op", 3).hex_list(
                    "content_hashes",
                    &hashes.iter().map(|p| p.0.to_vec()).collect::<Vec<_>>(),
                );
                "Op 3, check: whether three content hashes are held: the text message, its attempt 1 and the third message."
            }
            Op::Need {
                batch_id,
                count,
                missing,
            } => {
                inputs
                    .num("op", 4)
                    .num("batch_id", (*batch_id).into())
                    .num("count", (*count).into())
                    .hex("missing_source_bitmap", &missing.to_le_bytes());
                "Op 4, need: two more symbols of batch 9, whose source symbol 1 is missing (bit 1 of the bitmap)."
            }
            Op::Push { since, lacking } => {
                inputs
                    .num("op", 5)
                    .num("since", (*since).into())
                    .num("count_lacking", (*lacking).into());
                "Op 5, push: ask for a batch of what the member lacks after index 0."
            }
        };
        let o = self.link_outputs(LinkKind::Request, tag, 0, &body, &sealed, &path2())?;
        Ok(Vector {
            id,
            title: format!("Request, {op_name} (link kind 2)"),
            note: format!(
                "{note} N is the request tag. The raw packet travels along the reply path: `3e 42 || path || packet`."
            ),
            inputs,
            outputs: o,
        })
    }

    fn v_status(&mut self, code: StatusCode, tag: [u8; 4], n: u8, bitmap: u16) -> R<Vector> {
        let s = Status {
            depot_time: 7_300,
            code,
            n,
            bitmap,
        };
        let body = s.encode_body();
        ensure(
            Status::decode_body(&body).map_err(ctx("decode"))? == s,
            "status decode",
        )?;
        let sealed = link::seal(
            &self.link,
            &self.hdr(LinkKind::Status, tag),
            0,
            &body,
            true,
            4,
        )
        .map_err(ctx("seal"))?;
        self.link_check(LinkKind::Status, tag, 0, &body, &sealed)?;
        let id = if matches!(code, StatusCode::Done) {
            "link-status"
        } else {
            "link-status-stale"
        };
        self.opened(id);
        let mut inputs = self.link_inputs();
        inputs
            .hex("request_tag", &tag)
            .num("depot_time", 7_300)
            .num("code", code as u64)
            .num("n", n.into())
            .hex("bitmap", &bitmap.to_le_bytes());
        let o = self.link_outputs(
            LinkKind::Status,
            tag,
            0,
            &body,
            &sealed,
            &path2().reversed(),
        )?;
        let (title, note) = if matches!(code, StatusCode::Done) {
            (
                "Status, done (link kind 3)",
                "The answer to a check of three hashes: the first and third are held (bitmap `05`). N is the request tag. Sent back along the reverse of the reply path: `3e 42 || reversed path || packet`.",
            )
        } else {
            (
                "Status, stale (link kind 3)",
                "Code 1: the request was stale or named another epoch. `depot_time` is the depot's current running time for the member to take and resend with.",
            )
        };
        Ok(Vector {
            id: id.into(),
            title: title.into(),
            note: note.into(),
            inputs,
            outputs: o,
        })
    }

    fn v_list(&mut self, msgs: &[&Msg]) -> R<Vector> {
        let tag = [0x7a, 0x00, 0x00, 0x01];
        let prefixes: Vec<Prefix> = msgs.iter().map(|m| Prefix(m.prefix())).collect();
        let l = List {
            more: true,
            through: 35,
            prefixes: heapless::Vec::from_slice(&prefixes).map_err(|_| "prefixes")?,
        };
        let body = l.encode_body();
        ensure(
            List::decode_body(&body).map_err(ctx("decode"))? == l,
            "list decode",
        )?;
        let sealed = link::seal(
            &self.link,
            &self.hdr(LinkKind::List, tag),
            0,
            &body,
            true,
            4,
        )
        .map_err(ctx("seal"))?;
        self.link_check(LinkKind::List, tag, 0, &body, &sealed)?;
        self.opened("link-list");
        let mut inputs = self.link_inputs();
        inputs
            .hex("request_tag", &tag)
            .bool("more", true)
            .num("through", 35)
            .hex_list(
                "prefixes",
                &prefixes.iter().map(|p| p.0.to_vec()).collect::<Vec<_>>(),
            );
        let o = self.link_outputs(LinkKind::List, tag, 0, &body, &sealed, &path2().reversed())?;
        Ok(Vector {
            id: "link-list".into(),
            title: "List (link kind 4)".into(),
            note: "The answer to the list request: three prefixes in arrival order, indices 33 to 35, with more to follow (flags bit 0). N is the request tag.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_replay(&mut self, msgs: &[&Msg]) -> R<Vector> {
        let tag = [0x7a, 0x00, 0x00, 0x02];
        let wanted: Vec<Prefix> = msgs.iter().map(|m| Prefix(m.prefix())).collect();
        let mut replays = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            let sealed = link::seal_replay(
                &self.link,
                DepotId(DEPOT),
                StoreEpoch(STORE_EPOCH),
                tag,
                i as u8,
                &m.canonical,
            )
            .map_err(ctx("seal_replay"))?;
            self.link_check(LinkKind::Replay, tag, i as u8, &m.canonical, &sealed)?;
            let back =
                link::open_replay(&self.link, &sealed, &wanted).map_err(ctx("open_replay"))?;
            ensure(back.as_slice() == m.canonical, "replay payload")?;
            // The member's side: trailer, record, outer MAC put back.
            let restored = channel::restore_mac(&self.keys, &back).map_err(ctx("restore"))?;
            ensure(restored.as_slice() == m.payload, "restored packet")?;
            self.open_msg(&Msg {
                payload: restored.to_vec(),
                ..(*m).clone()
            })?;
            let mut r = Rows::new();
            r.num("reply_number", i as u64)
                .hex(
                    "counter_block",
                    &link::counter_block(&self.hdr(LinkKind::Replay, tag), i as u8),
                )
                .hex("packet", &sealed)
                .hex("raw_packet", &self.raw_link(&path2().reversed(), &sealed)?);
            replays.push(Val::Obj(r));
        }
        self.opened("link-replay");
        let mut inputs = self.link_inputs();
        inputs.hex("request_tag", &tag).hex_list(
            "stored_payloads",
            &msgs.iter().map(|m| m.canonical.clone()).collect::<Vec<_>>(),
        );
        let mut o = Rows::new();
        o.list("replays", replays);
        Ok(Vector {
            id: "link-replay".into(),
            title: "Replay (link kind 5)".into(),
            note: "The answer to a get for two prefixes: each stored packet in canonical form, with no link MAC, as reply 0 and reply 1. N is the request tag and the reply number goes into the counter block (byte 11) and is not on air. `open_replay` tries each number and keeps the body whose content hash starts with a wanted prefix.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_push(&mut self, msgs: &[&Msg]) -> R<Vector> {
        let counter: u32 = 0x0001_0009;
        let n = counter.to_le_bytes();
        let batch_id = counter as u16;
        let payloads: Vec<&[u8]> = msgs.iter().map(|m| m.canonical.as_slice()).collect();
        let (mut enc, batch) = BatchEncoder::new(batch_id, &payloads).map_err(ctx("batch"))?;
        ensure(batch.k == 3 && batch.batch_id == 9, "batch k and id")?;
        let t = batch.t;
        let body = batch.encode_body().map_err(ctx("encode batch"))?;
        let sealed = link::seal_batch(
            &self.link,
            DepotId(DEPOT),
            StoreEpoch(STORE_EPOCH),
            counter,
            &batch,
            4,
        )
        .map_err(ctx("seal_batch"))?;
        self.link_check(LinkKind::Batch, n, 0, &body, &sealed)?;
        let (bh, back) = link::open_batch(&self.link, &sealed).map_err(ctx("open_batch"))?;
        ensure(
            back == batch && bh == self.hdr(LinkKind::Batch, n),
            "batch open",
        )?;

        // Symbols: source 0..2 then repair 3..5, each as a push symbol.
        let mut symbols: Vec<Vec<u8>> = (0..3).map(|e| enc.source_symbol(e)).collect();
        let repairs = enc.repair_symbols(3);
        ensure(repairs.iter().map(|(e, _)| *e).eq(3..6), "repair ESIs")?;
        symbols.extend(repairs.into_iter().map(|(_, s)| s));
        let mut sym_rows = Vec::new();
        let mut packets = Vec::new();
        for (esi, sym) in symbols.iter().enumerate() {
            let ps = push_symbol(&batch, esi as u16, sym.clone()).ok_or("push symbol")?;
            let packet =
                link::seal_push_symbol(&self.link, DepotId(DEPOT), StoreEpoch(STORE_EPOCH), &ps, 4)
                    .map_err(ctx("seal_push_symbol"))?;
            let mut sn = [0u8; 4];
            sn[..2].copy_from_slice(&batch_id.to_le_bytes());
            sn[2..].copy_from_slice(&(esi as u16).to_le_bytes());
            let mut pbody = vec![batch.k, batch.t];
            pbody.extend_from_slice(sym);
            self.link_check(LinkKind::PushSymbol, sn, 0, &pbody, &packet)?;
            let (_, got) =
                link::open_push_symbol(&self.link, &packet).map_err(ctx("open_push_symbol"))?;
            ensure(got == ps, "push symbol open")?;
            let mut r = Rows::new();
            r.num("esi", esi as u64)
                .hex("n", &sn)
                .hex("symbol", sym)
                .hex("packet", &packet)
                .hex("raw_packet", &self.raw_link(&path2().reversed(), &packet)?);
            sym_rows.push(Val::Obj(r));
            packets.push((esi as u16, packet));
        }

        // Source symbol i is `length || payload || zero padding`.
        for (i, p) in payloads.iter().enumerate() {
            let mut want = vec![p.len() as u8];
            want.extend_from_slice(p);
            want.resize(t as usize, 0);
            ensure(symbols[i] == want, "source symbol layout")?;
        }

        // One stored packet missing: the listener holds packets 0 and 2, with
        // the MAC bytes of the copies it heard.
        let held = |i: usize| -> Vec<u8> { msgs[i].payload.clone() };
        let held_map = |prefix: &Prefix| -> Option<Vec<u8>> {
            [0usize, 2]
                .iter()
                .find(|&&i| msgs[i].prefix() == prefix.0)
                .map(|&i| held(i))
        };
        let mut missing_scenarios = Vec::new();
        for (label, order) in [
            ("source_symbol_1", vec![1u16]),
            ("repair_symbols", vec![3, 4, 5]),
        ] {
            let mut dec = BatchDecoder::with_batch(&batch, held_map);
            ensure(dec.missing_bitmap() == 0b010, "missing bitmap")?;
            let mut used = Vec::new();
            let mut got = None;
            for esi in order {
                dec.add_symbol(esi, &symbols[esi as usize]);
                used.push(esi);
                if let Some(out) = dec.decode() {
                    got = Some(out);
                    break;
                }
            }
            let out = got.ok_or_else(|| format!("scenario {label} did not decode"))?;
            ensure(out.len() == 3, "decoded count")?;
            for (i, p) in out.iter().enumerate() {
                ensure(p.as_slice() == msgs[i].canonical, "decoded payload")?;
            }
            let mut r = Rows::new();
            r.str("scenario", label)
                .num_list("listener_holds_packets", &[0, 2])
                .num_list(
                    "esis_added_in_order",
                    &used.iter().map(|e| u64::from(*e)).collect::<Vec<_>>(),
                )
                .hex("recovered_packet_1", &out[1]);
            missing_scenarios.push(Val::Obj(r));
        }

        // Batch packet missing: K and T come from the first symbol.
        let mut nobatch = Vec::new();
        for (label, order) in [
            ("source_symbols", vec![0u16, 1, 2]),
            ("repair_in_the_mix", vec![0, 3, 4, 5]),
        ] {
            let mut dec = BatchDecoder::from_symbol(batch_id, batch.k, batch.t);
            let mut used = Vec::new();
            let mut got = None;
            for esi in order {
                dec.add_symbol(esi, &symbols[esi as usize]);
                used.push(esi);
                if let Some(out) = dec.decode() {
                    got = Some(out);
                    break;
                }
            }
            let out = got.ok_or_else(|| format!("scenario {label} did not decode"))?;
            ensure(out.len() == 3, "decoded count")?;
            for (i, p) in out.iter().enumerate() {
                ensure(p.as_slice() == msgs[i].canonical, "decoded payload")?;
            }
            let mut r = Rows::new();
            r.str("scenario", label)
                .num_list(
                    "esis_added_in_order",
                    &used.iter().map(|e| u64::from(*e)).collect::<Vec<_>>(),
                )
                .hex_list("recovered_packets", &out);
            nobatch.push(Val::Obj(r));
        }
        self.opened("push-batch");

        let mut inputs = self.link_inputs();
        inputs
            .num("send_counter", counter.into())
            .num("k", 3)
            .hex_list(
                "stored_payloads",
                &payloads.iter().map(|p| p.to_vec()).collect::<Vec<_>>(),
            );
        let mut o = Rows::new();
        o.num("batch_id", batch_id.into())
            .num("t", t.into())
            .hex_list(
                "prefixes",
                &batch
                    .prefixes
                    .iter()
                    .map(|p| p.0.to_vec())
                    .collect::<Vec<_>>(),
            )
            .hex("batch_body", &body)
            .hex(
                "batch_counter_block",
                &link::counter_block(&self.hdr(LinkKind::Batch, n), 0),
            )
            .hex("batch_packet", &sealed)
            .hex(
                "batch_raw_packet",
                &self.raw_link(&path2().reversed(), &sealed)?,
            )
            .list("push_symbols", sym_rows)
            .list("decode_with_one_packet_missing", missing_scenarios)
            .list("decode_without_the_batch_packet", nobatch);
        Ok(Vector {
            id: "push-batch".into(),
            title: "Area push batch, K = 3".into(),
            note: "Three stored packets in canonical form make one RFC 6330 object (Z = N = Al = 1) of source symbols `length || payload || zero padding to T`, with T = 1 + the longest payload. The batch packet (link kind 6) has send counter 0x00010009, so batch ID 9. `push_symbols` are ESI 0 to 2 (source) and 3 to 5 (repair) as link kind 7 packets; N is `batch ID || ESI`. With one stored packet missing, the listener builds the other source symbols from its own copies, whatever MAC bytes those carry, and adds symbols in the order given until the batch decodes. With the batch packet missing, K and T come from the first symbol and the listener needs about K symbols in all.".into(),
            inputs,
            outputs: o,
        })
    }

    fn region_name() -> String {
        let mut rng = FixedRng {
            values: vec![10, 29, 5, 35],
            at: 0,
        };
        generate_region(REGION_EVENT, &mut rng).to_string()
    }

    fn v_invite(&mut self) -> R<Vector> {
        let region = Self::region_name();
        ensure(region == "#reading-half-k3f9", "generated region")?;
        let mut invite = Invite {
            version: 3,
            secret: ChannelSecret(SECRET),
            valid_from: T0,
            valid_until: T0 + 172_800,
            depots: heapless::Vec::from_slice(&[DepotId(DEPOT), DepotId(OTHER_DEPOT)])
                .map_err(|_| "depots")?,
            region: heapless::String::new(),
            event_name: heapless::String::new(),
            espnow_channel: None,
        };
        invite.region.push_str(&region).map_err(|_| "region")?;
        invite
            .event_name
            .push_str(REGION_EVENT)
            .map_err(|_| "name")?;
        let bytes = invite.to_bytes().map_err(ctx("to_bytes"))?;
        let text = invite.to_text();
        ensure(
            text.is_ascii() && text.starts_with("MESHKEEP:"),
            "invite text",
        )?;

        let mut want = vec![1u8];
        want.extend_from_slice(&3u16.to_le_bytes());
        want.extend_from_slice(&SECRET);
        want.extend_from_slice(&T0.to_le_bytes());
        want.extend_from_slice(&(T0 + 172_800).to_le_bytes());
        want.push(2);
        want.extend_from_slice(&DEPOT);
        want.extend_from_slice(&OTHER_DEPOT);
        want.push(region.len() as u8);
        want.extend_from_slice(region.as_bytes());
        want.push(REGION_EVENT.len() as u8);
        want.extend_from_slice(REGION_EVENT.as_bytes());
        ensure(bytes == want, "invite bytes against the layout")?;

        let back = Invite::from_text(&text).map_err(ctx("from_text"))?;
        ensure(
            back.to_bytes().map_err(ctx("to_bytes"))? == bytes,
            "invite text round trip",
        )?;
        let back = Invite::from_bytes(&bytes).map_err(ctx("from_bytes"))?;
        ensure(back.to_text() == text, "invite bytes round trip")?;
        ensure(
            back.is_valid_at(T0) && !back.is_valid_at(T0 + 172_801),
            "validity window",
        )?;
        self.opened("invite");

        let mut inputs = Rows::new();
        inputs
            .num("format", 1)
            .num("invite_version", 3)
            .hex("channel_secret", &SECRET)
            .num("valid_from", T0.into())
            .num("valid_until", (T0 + 172_800).into())
            .hex_list("depot_ids", &[DEPOT.to_vec(), OTHER_DEPOT.to_vec()])
            .str("region", &region)
            .str("event_name", REGION_EVENT);
        let mut o = Rows::new();
        o.num("length", bytes.len() as u64)
            .hex("bytes", &bytes)
            .str("text", &text);
        Ok(Vector {
            id: "invite".into(),
            title: "Invite".into(),
            note: "An invite for two depots, with the region name of the region vector. `text` is `MESHKEEP:` and the bytes in RFC 4648 base32, upper case, no padding.".into(),
            inputs,
            outputs: o,
        })
    }

    /// The invite of `v_invite` with the ESP-NOW channel 6 as its last byte.
    fn v_invite_espnow(&mut self) -> R<Vector> {
        let region = Self::region_name();
        let mut invite = Invite {
            version: 3,
            secret: ChannelSecret(SECRET),
            valid_from: T0,
            valid_until: T0 + 172_800,
            depots: heapless::Vec::from_slice(&[DepotId(DEPOT), DepotId(OTHER_DEPOT)])
                .map_err(|_| "depots")?,
            region: heapless::String::new(),
            event_name: heapless::String::new(),
            espnow_channel: Some(6),
        };
        invite.region.push_str(&region).map_err(|_| "region")?;
        invite
            .event_name
            .push_str(REGION_EVENT)
            .map_err(|_| "name")?;
        let bytes = invite.to_bytes().map_err(ctx("to_bytes"))?;
        let text = invite.to_text();
        ensure(
            text.is_ascii() && text.starts_with("MESHKEEP:"),
            "invite espnow text",
        )?;

        let mut want = vec![1u8];
        want.extend_from_slice(&3u16.to_le_bytes());
        want.extend_from_slice(&SECRET);
        want.extend_from_slice(&T0.to_le_bytes());
        want.extend_from_slice(&(T0 + 172_800).to_le_bytes());
        want.push(2);
        want.extend_from_slice(&DEPOT);
        want.extend_from_slice(&OTHER_DEPOT);
        want.push(region.len() as u8);
        want.extend_from_slice(region.as_bytes());
        want.push(REGION_EVENT.len() as u8);
        want.extend_from_slice(REGION_EVENT.as_bytes());
        want.push(6);
        ensure(bytes == want, "invite espnow bytes against the layout")?;

        let back = Invite::from_text(&text).map_err(ctx("from_text"))?;
        ensure(
            back.espnow_channel == Some(6) && back.to_bytes().map_err(ctx("to_bytes"))? == bytes,
            "invite espnow text round trip",
        )?;
        let back = Invite::from_bytes(&bytes).map_err(ctx("from_bytes"))?;
        ensure(back.to_text() == text, "invite espnow bytes round trip")?;
        self.opened("invite-espnow-channel");

        let mut inputs = Rows::new();
        inputs
            .num("format", 1)
            .num("invite_version", 3)
            .hex("channel_secret", &SECRET)
            .num("valid_from", T0.into())
            .num("valid_until", (T0 + 172_800).into())
            .hex_list("depot_ids", &[DEPOT.to_vec(), OTHER_DEPOT.to_vec()])
            .str("region", &region)
            .str("event_name", REGION_EVENT)
            .num("espnow_channel", 6);
        let mut o = Rows::new();
        o.num("length", bytes.len() as u64)
            .hex("bytes", &bytes)
            .str("text", &text);
        Ok(Vector {
            id: "invite-espnow-channel".into(),
            title: "Invite with ESP-NOW channel".into(),
            note: "The invite vector with the optional ESP-NOW channel byte (6) as its last byte."
                .into(),
            inputs,
            outputs: o,
        })
    }

    fn v_invite_update(&mut self) -> R<(Vector, Msg)> {
        let hdr = header(3, 0, 9, T0 + 120);
        let upd = InviteUpdate {
            invite_version: 4,
            valid_until: T0 + 259_200,
            depots: heapless::Vec::from_slice(&[DepotId(DEPOT)]).map_err(|_| "depots")?,
        };
        let rec = record::build(&self.keys, &hdr, &Content::InviteUpdate(upd.clone()))
            .map_err(ctx("build"))?
            .to_vec();
        let mut plain = 4u16.to_le_bytes().to_vec();
        plain.extend_from_slice(&(T0 + 259_200).to_le_bytes());
        plain.push(1);
        plain.extend_from_slice(&DEPOT);
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&SENDER);
        block[4..6].copy_from_slice(&SENDER_EPOCH.to_le_bytes());
        block[6..10].copy_from_slice(&9u32.to_le_bytes());
        block[10] = 0x13;
        ensure(block == record::counter_block(&hdr, 0), "counter block")?;
        ensure(
            reference::ctr(&self.refk.enc, &block, &plain) == rec[16..rec.len() - 8],
            "invite update body",
        )?;
        ensure(
            reference::record_tag(&self.refk.mac, &rec[..rec.len() - 8]) == rec[rec.len() - 8..],
            "invite update tag",
        )?;
        let payload = channel::seal(&self.keys, &rec)
            .map_err(ctx("seal"))?
            .to_vec();
        ensure(
            payload == reference::envelope(&self.refk, &SECRET, channel::DATA_TYPE, &rec),
            "invite update envelope",
        )?;
        let mut canonical = payload.clone();
        canonicalize(&mut canonical);
        let hash = content_hash(&payload).0;
        let opened = channel::open(&self.keys, &payload).map_err(ctx("channel open"))?;
        match record::open(&self.keys, &opened).map_err(ctx("record open"))? {
            Opened::Known {
                content: Content::InviteUpdate(got),
                hdr: h,
                ..
            } => {
                ensure(got == upd && h == hdr, "invite update open")?;
            }
            _ => return Err("not an invite update".into()),
        }
        // Applying it to the invite of the invite vector.
        let mut invite = Invite {
            version: 3,
            secret: ChannelSecret(SECRET),
            valid_from: T0,
            valid_until: T0 + 172_800,
            depots: heapless::Vec::from_slice(&[DepotId(DEPOT), DepotId(OTHER_DEPOT)]).unwrap(),
            region: heapless::String::new(),
            event_name: heapless::String::new(),
            espnow_channel: None,
        };
        invite.region.push_str(&Self::region_name()).unwrap();
        invite.event_name.push_str(REGION_EVENT).unwrap();
        let applied = invite.apply_update(&meshkeep_core::InviteUpdate {
            version: 4,
            valid_until: T0 + 259_200,
            depots: upd.depots.clone(),
        });
        ensure(
            applied && invite.version == 4 && invite.depots.len() == 1,
            "apply update",
        )?;
        self.opened("invite-update");

        let mut inputs = Rows::new();
        inputs
            .obj("record_header", header_rows(&hdr))
            .num("invite_version", 4)
            .num("valid_until", (T0 + 259_200).into())
            .hex_list("depot_ids", &[DEPOT.to_vec()]);
        let mut o = Rows::new();
        o.hex("body", &plain)
            .hex("counter_block", &block)
            .hex("tag", &rec[rec.len() - 8..])
            .hex("record", &rec)
            .hex("payload", &payload)
            .hex("canonical_form", &canonical)
            .hex("content_hash", &hash);
        let msg = Msg {
            text: String::new(),
            header: hdr,
            record: rec,
            payload,
            canonical,
            hash,
        };
        Ok((
            Vector {
                id: "invite-update".into(),
                title: "Invite update (kind 3)".into(),
                note: "An invite update raising the invite of the previous vector to version 4 with one depot, as a kind 3 record. `body` is `invite version (2) || valid until (4) || depot count (1) || depot IDs`. The reference check applies it to that invite.".into(),
                inputs,
                outputs: o,
            },
            msg,
        ))
    }

    fn v_region(&mut self, m: &Msg) -> R<Vector> {
        let name = Self::region_name();
        let key = region_key(&name).map_err(ctx("region_key"))?;
        let want: [u8; 16] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(name.as_bytes())[..16].try_into().unwrap()
        };
        ensure(key == want, "region key")?;
        let mac = reference::hmac(&key, &[&[PT_GRP_DATA], &m.payload]);
        let mut code = u16::from_le_bytes([mac[0], mac[1]]);
        if code == 0 {
            code = 1;
        } else if code == 0xffff {
            code = 0xfffe;
        }
        let got = transport_code(&key, PT_GRP_DATA, &m.payload);
        ensure(got == code, "transport code")?;
        let packet = RawPacket {
            route: Route::ScopedFlood { codes: [code, 0] },
            payload_type: PT_GRP_DATA,
            path: Path::empty(2),
            payload: heapless::Vec::from_slice(&m.payload).map_err(|_| "too long")?,
        };
        let raw = packet.encode().map_err(ctx("encode"))?;
        ensure(
            RawPacket::decode(&raw).map_err(ctx("decode"))? == packet,
            "scoped decode",
        )?;
        ensure(raw[0] == 0x18 && raw[5] == 0x40, "scoped header")?;
        self.opened("region");

        let mut inputs = Rows::new();
        inputs
            .str("event_name", REGION_EVENT)
            .str("generated_region_name", &name)
            .hex("payload", &m.payload);
        let mut o = Rows::new();
        o.hex("region_key", &key)
            .num("transport_code_0", got.into())
            .hex("transport_codes", &raw[1..5])
            .hex("raw_scoped_flood_packet", &raw);
        Ok(Vector {
            id: "region".into(),
            title: "Region key and transport code".into(),
            note: "The region name generated from the event name with a fixed suffix. The key is the first 16 bytes of SHA-256 of the name including `#`. Transport code 0 is the first 2 bytes of `HMAC-SHA256(key, 0x06 || payload)` as a little-endian integer, code 1 is 0, and the scoped flood is `18 || codes || 40 || payload`. A stock repeater's key and code for this name are a bench check and are not part of these vectors.".into(),
            inputs,
            outputs: o,
        })
    }
}

impl Gen {
    /// Salt `00..0f`, nonce `10..1b`, as drawn by `seal`.
    fn seal_rng() -> FixedBytes {
        FixedBytes {
            data: (0u8..0x1c).collect(),
            at: 0,
        }
    }

    fn v_seal_plan(&mut self) -> R<Vector> {
        let pass = std::str::from_utf8(PASS_NFC).map_err(ctx("utf8"))?;
        let pass_nfd = std::str::from_utf8(PASS_NFD).map_err(ctx("utf8"))?;
        let file = meshkeep_core::seal::seal(
            SEAL_PLAINTEXT.as_bytes(),
            pass,
            SEAL_ITERS,
            &mut Self::seal_rng(),
        )
        .map_err(ctx("seal"))?;
        // Independent build from the spec text.
        let salt: Vec<u8> = (0u8..16).collect();
        let nonce: [u8; 12] = core::array::from_fn(|i| 16 + i as u8);
        let key = reference::pbkdf2_32(PASS_NFC, &salt, SEAL_ITERS);
        let mut want = b"MKPL\x01".to_vec();
        want.extend_from_slice(&SEAL_ITERS.to_le_bytes());
        let body = reference::aead_seal(&key, &nonce, &want, SEAL_PLAINTEXT.as_bytes());
        want.extend_from_slice(&salt);
        want.extend_from_slice(&nonce);
        want.extend_from_slice(&body);
        ensure(file == want, "plan file matches the reference")?;
        ensure(
            meshkeep_core::seal::open(&file, pass).map_err(ctx("open"))?
                == SEAL_PLAINTEXT.as_bytes(),
            "plan file opens",
        )?;
        ensure(
            meshkeep_core::seal::open(&file, pass_nfd).map_err(ctx("open nfd"))?
                == SEAL_PLAINTEXT.as_bytes(),
            "plan file opens with the NFD passphrase",
        )?;
        self.opened("seal-plan");
        let mut inputs = Rows::new();
        inputs
            .str("plaintext", SEAL_PLAINTEXT)
            .hex("passphrase_nfc", PASS_NFC)
            .hex("passphrase_nfd", PASS_NFD)
            .num("iterations", SEAL_ITERS.into())
            .hex("salt", &salt)
            .hex("nonce", &nonce);
        let mut o = Rows::new();
        o.hex("key", &key)
            .num("length", file.len() as u64)
            .hex("file", &file);
        Ok(Vector {
            id: "seal-plan".into(),
            title: "Sealed plan file".into(),
            note: "An organiser plan file (`MKPL`). The key is PBKDF2-HMAC-SHA256 of the UTF-8 bytes of the NFC passphrase, the salt and the iteration count, 32 bytes. The file is `MKPL`, format 1, iterations (u32 little-endian), salt, nonce, then ChaCha20-Poly1305 ciphertext and tag with the first 9 bytes as associated data. The same file opens with the NFD form of the passphrase (the second input), which normalises to the first. The salt and nonce are the values `seal` draws from its random source, in that order. 100000 iterations keep the vector fast; writers use 600000.".into(),
            inputs,
            outputs: o,
        })
    }

    fn v_seal_key(&mut self) -> R<Vector> {
        let key: [u8; 32] = core::array::from_fn(|i| 0xa0 + i as u8);
        let plaintext = b"channel secret record";
        let mut rng = FixedBytes {
            data: (0x30u8..0x3c).collect(),
            at: 0,
        };
        let sealed = meshkeep_core::seal::seal_with_key(plaintext, &key, &mut rng);
        let nonce: [u8; 12] = core::array::from_fn(|i| 0x30 + i as u8);
        let mut want = b"MKSK\x01".to_vec();
        let body = reference::aead_seal(&key, &nonce, &want, plaintext);
        want.extend_from_slice(&nonce);
        want.extend_from_slice(&body);
        ensure(sealed == want, "stored record matches the reference")?;
        ensure(
            meshkeep_core::seal::open_with_key(&sealed, &key).map_err(ctx("open"))? == plaintext,
            "stored record opens",
        )?;
        self.opened("seal-key");
        let mut inputs = Rows::new();
        inputs
            .hex("data_key", &key)
            .hex("plaintext", plaintext)
            .hex("nonce", &nonce);
        let mut o = Rows::new();
        o.num("length", sealed.len() as u64).hex("record", &sealed);
        Ok(Vector {
            id: "seal-key".into(),
            title: "Sealed stored record".into(),
            note: "A web console stored record (`MKSK`) under a 32-byte data key: `MKSK`, format 1, nonce, then ChaCha20-Poly1305 ciphertext and tag with the first 5 bytes as associated data. The nonce is the value `seal_with_key` draws from its random source.".into(),
            inputs,
            outputs: o,
        })
    }

    fn channel_row(r: &mut Rows, channel: Option<u8>) {
        if let Some(ch) = channel {
            r.hex("channel", &[ch]);
        }
    }

    fn id_bytes(id: &MessageId) -> Vec<u8> {
        let mut v = Vec::with_capacity(18);
        v.extend_from_slice(&id.sender_prefix);
        v.extend_from_slice(&id.sender_epoch.to_le_bytes());
        v.extend_from_slice(&id.sequence.to_le_bytes());
        v.extend_from_slice(&id.digest);
        v
    }

    fn depot_list(depots: &[DepotId]) -> Vec<Vec<u8>> {
        depots.iter().map(|d| d.0.to_vec()).collect()
    }

    fn command_fields(cmd: &Command) -> Rows {
        let mut r = Rows::new();
        match cmd {
            Command::Send {
                channel,
                reference,
                text,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("reference", reference);
                r.str("text", text);
            }
            Command::Discard { channel, id } | Command::TryAgain { channel, id } => {
                Self::channel_row(&mut r, *channel);
                r.hex("id", &Self::id_bytes(id));
            }
            Command::FetchHistory { channel, depot } => {
                Self::channel_row(&mut r, *channel);
                r.hex("depot", &depot.0);
            }
            Command::Transmitted { handle } => {
                r.num("handle", u64::from(*handle));
            }
            Command::ReportState { all, channel } => {
                r.bool("all", *all);
                Self::channel_row(&mut r, *channel);
            }
        }
        r
    }

    fn event_fields(e: &Event) -> Rows {
        let mut r = Rows::new();
        match e {
            Event::Queued {
                channel,
                id,
                reference,
                sender_ts,
                text,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("id", &Self::id_bytes(id));
                r.hex("reference", reference);
                r.num("sender_ts", u64::from(*sender_ts));
                r.str("text", text);
            }
            Event::State { channel, id, state } => {
                Self::channel_row(&mut r, *channel);
                r.hex("id", &Self::id_bytes(id));
                let (code, arg) = match state {
                    OutboxState::Queued => (0u8, 0u8),
                    OutboxState::Sent => (1, 0),
                    OutboxState::Waiting => (2, 0),
                    OutboxState::Checking => (3, 0),
                    OutboxState::Held => (4, 0),
                    OutboxState::Stored(n) => (5, *n),
                    OutboxState::Retired { expired } => (6, u8::from(*expired)),
                    OutboxState::Discarded => (7, 0),
                };
                r.num("state", u64::from(code)).num("arg", u64::from(arg));
            }
            Event::Refused {
                channel,
                reference,
                reason,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("reference", reference);
                r.num(
                    "reason",
                    u64::from(match reason {
                        Refusal::TooLong => 0u8,
                        Refusal::Full => 1,
                        Refusal::StreamSpent => 2,
                    }),
                );
            }
            Event::DepotNotStoring { channel, depot } | Event::DepotStoring { channel, depot } => {
                Self::channel_row(&mut r, *channel);
                r.hex("depot", &depot.0);
            }
            Event::Heard {
                channel,
                received,
                payload,
            } => {
                Self::channel_row(&mut r, *channel);
                r.num("received", u64::from(*received))
                    .hex("payload", payload);
            }
            Event::Message {
                channel,
                id,
                sender_ts,
                source,
                rx,
                text,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("id", &Self::id_bytes(id));
                r.num("sender_ts", u64::from(*sender_ts));
                r.num(
                    "source",
                    u64::from(match source {
                        ReceiveSource::Live => 0u8,
                        ReceiveSource::Depot => 1,
                        ReceiveSource::CompanionQueue => 2,
                    }),
                );
                let (has_rx, snr_x4, rssi) = match rx {
                    Some(m) => (1u64, m.snr_x4 as u8, m.rssi as u8),
                    None => (0, 0, 0),
                };
                r.num("has_rx", has_rx)
                    .hex("snr_x4", &[snr_x4])
                    .hex("rssi", &[rssi])
                    .str("text", text);
            }
            Event::Gap {
                channel,
                sender_prefix,
                epoch,
                sequence,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("sender_prefix", sender_prefix);
                r.num("epoch", u64::from(*epoch))
                    .num("sequence", u64::from(*sequence));
            }
            Event::InviteUpdate {
                channel,
                version,
                valid_until,
                depots,
            } => {
                Self::channel_row(&mut r, *channel);
                r.num("version", u64::from(*version))
                    .num("valid_until", u64::from(*valid_until))
                    .num("n", depots.len() as u64)
                    .hex_list("depots", &Self::depot_list(depots));
            }
            Event::CheckedAt {
                channel,
                depot,
                unix,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("depot", &depot.0)
                    .num("unix", u64::from(unix.unwrap_or(0)));
            }
            Event::StorageFault | Event::StorageRecovered => {}
            Event::DepotState { channel, state } => {
                Self::channel_row(&mut r, *channel);
                r.num(
                    "state",
                    u64::from(match state {
                        DepotState::Running => 0u8,
                        DepotState::Full => 1,
                        DepotState::Stuck => 2,
                    }),
                );
            }
            Event::EarlierOnDepot {
                channel,
                depot,
                earlier,
            } => {
                Self::channel_row(&mut r, *channel);
                r.hex("depot", &depot.0).bool("earlier", *earlier);
            }
            Event::Channel {
                channel,
                invite_version,
                valid_from,
                valid_until,
                depots,
                name,
            } => {
                Self::channel_row(&mut r, *channel);
                r.num("invite_version", u64::from(*invite_version))
                    .num("valid_from", u64::from(*valid_from))
                    .num("valid_until", u64::from(*valid_until))
                    .num("n", depots.len() as u64)
                    .hex_list("depots", &Self::depot_list(depots))
                    .str("name", name);
            }
            Event::ChannelRemoved { channel } => {
                Self::channel_row(&mut r, *channel);
            }
            Event::References {
                channel,
                references,
            } => {
                Self::channel_row(&mut r, *channel);
                let mut list = Vec::new();
                for (reference, id) in references {
                    let mut row = Rows::new();
                    row.hex("reference", reference)
                        .hex("id", &Self::id_bytes(id));
                    list.push(Val::Obj(row));
                }
                r.num("n", references.len() as u64).list("references", list);
            }
            Event::ReportDone { all, channel } => {
                r.bool("all", *all);
                Self::channel_row(&mut r, *channel);
            }
        }
        r
    }

    fn api_vectors(&mut self) -> R<Vec<Vector>> {
        let id = MessageId {
            sender_prefix: SENDER,
            sender_epoch: SENDER_EPOCH,
            sequence: 5,
            digest: [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
        };
        let reference: [u8; 12] = core::array::from_fn(|i| 0x21 + i as u8);
        let depots: Vec<DepotId> = vec![DepotId(DEPOT), DepotId(OTHER_DEPOT)];
        let commands: Vec<(&str, u8, Command<'static>)> = vec![
            (
                "send",
                1,
                Command::Send {
                    channel: Some(0xbe),
                    reference,
                    text: "Checkpoint 4 clear",
                },
            ),
            (
                "discard",
                2,
                Command::Discard {
                    channel: Some(0xbe),
                    id,
                },
            ),
            (
                "try-again",
                3,
                Command::TryAgain {
                    channel: Some(0xbe),
                    id,
                },
            ),
            (
                "fetch-history",
                4,
                Command::FetchHistory {
                    channel: Some(0xbe),
                    depot: DepotId(DEPOT),
                },
            ),
            (
                "transmitted",
                5,
                Command::Transmitted {
                    handle: 0x0102_0304,
                },
            ),
            (
                "report-state",
                6,
                Command::ReportState {
                    all: false,
                    channel: Some(0xbe),
                },
            ),
        ];
        let events: Vec<(&str, u8, Event)> = vec![
            (
                "queued",
                1,
                Event::Queued {
                    channel: Some(0xbe),
                    id,
                    reference,
                    sender_ts: T0,
                    text: "Checkpoint 4 clear".into(),
                },
            ),
            (
                "state",
                2,
                Event::State {
                    channel: Some(0xbe),
                    id,
                    state: OutboxState::Stored(2),
                },
            ),
            (
                "refused",
                3,
                Event::Refused {
                    channel: Some(0xbe),
                    reference,
                    reason: Refusal::TooLong,
                },
            ),
            (
                "depot-not-storing",
                4,
                Event::DepotNotStoring {
                    channel: Some(0xbe),
                    depot: DepotId(DEPOT),
                },
            ),
            (
                "heard",
                5,
                Event::Heard {
                    channel: Some(0xbe),
                    received: T0,
                    payload: vec![0xde, 0xad, 0xbe, 0xef],
                },
            ),
            (
                "message",
                6,
                Event::Message {
                    channel: Some(0xbe),
                    id,
                    sender_ts: T0,
                    source: ReceiveSource::Live,
                    rx: Some(RxMeta {
                        snr_x4: -12,
                        rssi: -80,
                    }),
                    text: "Checkpoint 4 clear".into(),
                },
            ),
            (
                "gap",
                7,
                Event::Gap {
                    channel: Some(0xbe),
                    sender_prefix: SENDER,
                    epoch: SENDER_EPOCH,
                    sequence: 9,
                },
            ),
            (
                "invite-update",
                8,
                Event::InviteUpdate {
                    channel: Some(0xbe),
                    version: 4,
                    valid_until: T0 + 259_200,
                    depots: depots.clone(),
                },
            ),
            (
                "checked-at",
                9,
                Event::CheckedAt {
                    channel: Some(0xbe),
                    depot: DepotId(DEPOT),
                    unix: Some(T0),
                },
            ),
            ("storage-fault", 10, Event::StorageFault),
            ("storage-recovered", 11, Event::StorageRecovered),
            (
                "depot-state",
                12,
                Event::DepotState {
                    channel: Some(0xbe),
                    state: DepotState::Running,
                },
            ),
            (
                "depot-storing",
                13,
                Event::DepotStoring {
                    channel: Some(0xbe),
                    depot: DepotId(DEPOT),
                },
            ),
            (
                "earlier-on-depot",
                14,
                Event::EarlierOnDepot {
                    channel: Some(0xbe),
                    depot: DepotId(DEPOT),
                    earlier: true,
                },
            ),
            (
                "channel",
                15,
                Event::Channel {
                    channel: Some(0xbe),
                    invite_version: 3,
                    valid_from: T0,
                    valid_until: T0 + 172_800,
                    depots: depots.clone(),
                    name: REGION_EVENT.into(),
                },
            ),
            (
                "channel-removed",
                16,
                Event::ChannelRemoved {
                    channel: Some(0xbe),
                },
            ),
            (
                "references",
                17,
                Event::References {
                    channel: Some(0xbe),
                    references: vec![(reference, id)],
                },
            ),
            (
                "report-done",
                18,
                Event::ReportDone {
                    all: true,
                    channel: Some(0xbe),
                },
            ),
        ];
        let format1_events: Vec<(&str, u8, Event)> = vec![
            (
                "queued",
                1,
                Event::Queued {
                    channel: None,
                    id,
                    reference: [0; 12],
                    sender_ts: T0,
                    text: "Checkpoint 4 clear".into(),
                },
            ),
            (
                "state",
                2,
                Event::State {
                    channel: None,
                    id,
                    state: OutboxState::Stored(2),
                },
            ),
            (
                "refused",
                3,
                Event::Refused {
                    channel: None,
                    reference: [0; 12],
                    reason: Refusal::TooLong,
                },
            ),
            (
                "depot-not-storing",
                4,
                Event::DepotNotStoring {
                    channel: None,
                    depot: DepotId(DEPOT),
                },
            ),
            (
                "heard",
                5,
                Event::Heard {
                    channel: None,
                    received: T0,
                    payload: vec![0xde, 0xad, 0xbe, 0xef],
                },
            ),
            (
                "message",
                6,
                Event::Message {
                    channel: None,
                    id,
                    sender_ts: T0,
                    source: ReceiveSource::Live,
                    rx: Some(RxMeta {
                        snr_x4: -12,
                        rssi: -80,
                    }),
                    text: "Checkpoint 4 clear".into(),
                },
            ),
            (
                "gap",
                7,
                Event::Gap {
                    channel: None,
                    sender_prefix: SENDER,
                    epoch: SENDER_EPOCH,
                    sequence: 9,
                },
            ),
            (
                "invite-update",
                8,
                Event::InviteUpdate {
                    channel: None,
                    version: 4,
                    valid_until: T0 + 259_200,
                    depots: depots.clone(),
                },
            ),
            (
                "checked-at",
                9,
                Event::CheckedAt {
                    channel: None,
                    depot: DepotId(DEPOT),
                    unix: Some(T0),
                },
            ),
            ("storage-fault", 10, Event::StorageFault),
            ("storage-recovered", 11, Event::StorageRecovered),
            (
                "depot-state",
                12,
                Event::DepotState {
                    channel: Some(0x44),
                    state: DepotState::Running,
                },
            ),
            (
                "depot-storing",
                13,
                Event::DepotStoring {
                    channel: None,
                    depot: DepotId(DEPOT),
                },
            ),
            (
                "earlier-on-depot",
                14,
                Event::EarlierOnDepot {
                    channel: None,
                    depot: DepotId(DEPOT),
                    earlier: true,
                },
            ),
        ];

        let mut out = Vec::new();
        for (name, kind, cmd) in commands {
            let bytes = cmd.encode(FORMAT_2).map_err(ctx("command encode"))?;
            ensure(bytes[0] == FORMAT_2, "command format")?;
            ensure(
                Command::decode(&bytes).map_err(ctx("command decode"))? == cmd,
                "command round trip",
            )?;
            let vid = format!("api-command-{name}");
            self.opened(&vid);
            let mut inputs = Rows::new();
            inputs
                .str("kind", "command")
                .str("name", name)
                .num("command_kind", u64::from(kind))
                .num("format", u64::from(FORMAT_2));
            inputs.0.extend(Self::command_fields(&cmd).0);
            let mut o = Rows::new();
            o.hex("bytes", &bytes).bool("round_trip", true);
            out.push(Vector {
                id: vid,
                title: format!("Command {name}"),
                note: format!(
                    "Format 2 command `{name}` (kind {kind}): field values and bytes as in companion-protocol.md, \"Commands and events, format 2\"."
                ),
                inputs,
                outputs: o,
            });
        }
        for (name, kind, event) in events {
            let bytes = event.encode();
            let fields = Self::event_fields(&event);
            ensure(bytes[0] == FORMAT_2, "event format")?;
            ensure(
                Event::decode(&bytes).map_err(ctx("event decode"))? == Some(event),
                "event round trip",
            )?;
            let vid = format!("api-event-{name}");
            self.opened(&vid);
            let mut inputs = Rows::new();
            inputs
                .str("kind", "event")
                .str("name", name)
                .num("event_kind", u64::from(kind))
                .num("format", u64::from(FORMAT_2));
            inputs.0.extend(fields.0);
            let mut o = Rows::new();
            o.hex("bytes", &bytes).bool("round_trip", true);
            out.push(Vector {
                id: vid,
                title: format!("Event {name}"),
                note: format!(
                    "Format 2 event `{name}` (kind {kind}): field values and bytes as in companion-protocol.md, \"Commands and events, format 2\"."
                ),
                inputs,
                outputs: o,
            });
        }
        for (name, kind, event) in format1_events {
            let bytes = event
                .encode_at(FORMAT_1)
                .map_err(ctx("format 1 event encode"))?;
            let fields = Self::event_fields(&event);
            ensure(bytes[0] == FORMAT_1, "format 1 event format")?;
            ensure(
                Event::decode(&bytes).map_err(ctx("format 1 event decode"))? == Some(event),
                "format 1 event round trip",
            )?;
            let vid = format!("api-event-v1-{name}");
            self.opened(&vid);
            let mut inputs = Rows::new();
            inputs
                .str("kind", "event")
                .str("name", name)
                .num("event_kind", u64::from(kind))
                .num("format", u64::from(FORMAT_1));
            inputs.0.extend(fields.0);
            let mut o = Rows::new();
            o.hex("bytes", &bytes).bool("round_trip", true);
            out.push(Vector {
                id: vid,
                title: format!("Event {name} (format 1)"),
                note: format!(
                    "Format 1 event `{name}` (kind {kind}): the existing depot layout, as cited in companion-protocol.md, \"Commands and events, format 2\"."
                ),
                inputs,
                outputs: o,
            });
        }
        Ok(out)
    }
}

/// Builds every vector and renders the files.
pub fn generate() -> R<Output> {
    let mut g = Gen::new();
    let m0 = g.text_msg(5, T0, 0, "Checkpoint 4 clear")?;
    let m1 = g.text_msg(6, T0 + 10, 0, "Water at stop 3 low")?;
    let m2 = g.text_msg(
        7,
        T0 + 20,
        0,
        "Runner 212 retired at the lock, needs a lift back to the hall. Marshal 3 stays.",
    )?;
    ensure(m2.text.len() <= 101, "text fits one packet")?;

    let mut vs = vec![
        g.v_keys()?,
        g.v_text(&m0)?,
        g.v_other_mac(&m0)?,
        g.v_attempt(&m0)?,
    ];
    let (long, _) = g.v_long()?;
    vs.push(long);
    vs.push(g.v_raw_routes(&m0)?);
    let held = [&m0, &m1, &m2];
    vs.push(g.v_announce(&held, false)?);
    vs.push(g.v_announce(&held, true)?);
    let att1 = attempt(&g.keys, &m0.record, 1).map_err(ctx("attempt"))?.1;
    vs.push(g.v_request(
        "list",
        [0x7a, 0x00, 0x00, 0x03],
        Op::List { since: 32, max: 32 },
    )?);
    vs.push(g.v_request(
        "get",
        [0x7a, 0x00, 0x00, 0x02],
        Op::Get {
            prefixes:
                heapless::Vec::from_slice(&[Prefix(m0.prefix()), Prefix(m1.prefix())]).unwrap(),
        },
    )?);
    vs.push(
        g.v_request(
            "check",
            [0x7a, 0x00, 0x00, 0x04],
            Op::Check {
                hashes: heapless::Vec::from_slice(&[
                    meshkeep_core::PacketHash(m0.hash),
                    att1,
                    meshkeep_core::PacketHash(m2.hash),
                ])
                .unwrap(),
            },
        )?,
    );
    vs.push(g.v_request(
        "need",
        [0x7a, 0x00, 0x00, 0x05],
        Op::Need {
            batch_id: 9,
            count: 2,
            missing: 0b10,
        },
    )?);
    vs.push(g.v_request(
        "push",
        [0x7a, 0x00, 0x00, 0x06],
        Op::Push {
            since: 0,
            lacking: 3,
        },
    )?);
    vs.push(g.v_status(StatusCode::Done, [0x7a, 0x00, 0x00, 0x04], 3, 0b101)?);
    vs.push(g.v_status(StatusCode::Stale, [0x7a, 0x00, 0x00, 0x07], 0, 0)?);
    vs.push(g.v_list(&held)?);
    vs.push(g.v_replay(&[&m0, &m1])?);
    vs.push(g.v_push(&held)?);
    vs.push(g.v_invite()?);
    let (upd, _) = g.v_invite_update()?;
    vs.push(upd);
    vs.push(g.v_region(&m0)?);
    vs.push(g.v_invite_espnow()?);
    vs.push(g.v_seal_plan()?);
    vs.push(g.v_seal_key()?);
    vs.extend(g.api_vectors()?);

    let mut fixed = Rows::new();
    fixed
        .hex("channel_secret", &SECRET)
        .hex("depot_id", &DEPOT)
        .hex("other_depot_id", &OTHER_DEPOT)
        .hex("sender_prefix", &SENDER)
        .num("sender_epoch", SENDER_EPOCH.into())
        .num("store_epoch", STORE_EPOCH.into())
        .num("base_time", T0.into());
    let json = val::render_json(&fixed, &vs);
    let sections = val::render_sections(&vs);
    let md = format!(
        "# Meshkeep wire format version 1: test vectors\n\nGenerated by `crates/meshkeep-vectors` from the reference code; the same values are in `v1.json`. Do not edit by hand: regenerate with `cargo run -p meshkeep-vectors`.\n\nAll values are hexadecimal bytes unless marked as numbers. Fixed inputs: channel secret `000102030405060708090a0b0c0d0e0f`, depot ID `01020304`, sender prefix `a1a2a3a4`, sender epoch 4660 (`0x1234`), store epoch 42330 (`0xa55a`), base time {T0} (Unix seconds). No clock and no RNG are involved.\n\n{sections}"
    );
    ensure(json.is_ascii() && md.is_ascii(), "output is ASCII")?;
    ensure(
        !json.contains('\u{2013}') && !json.contains('\u{2014}'),
        "no dashes",
    )?;
    Ok(Output {
        json,
        md,
        sections,
        opened: g.opened,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn vectors_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
    }

    #[test]
    fn generation_is_deterministic() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_eq!(a.json, b.json);
        assert_eq!(a.md, b.md);
    }

    #[test]
    fn published_json_has_not_drifted() {
        let out = generate().unwrap();
        let published = std::fs::read_to_string(vectors_dir().join("v1.json")).unwrap();
        assert!(
            published == out.json,
            "vectors/v1.json differs from the generated output; run `cargo run -p meshkeep-vectors` and review the change"
        );
    }

    #[test]
    fn published_markdown_has_not_drifted() {
        let out = generate().unwrap();
        let published = std::fs::read_to_string(vectors_dir().join("v1.md")).unwrap();
        assert!(
            published == out.md,
            "vectors/v1.md differs from the generated output; run `cargo run -p meshkeep-vectors` and review the change"
        );
    }

    /// Every vector id in the output was opened with its `open` function
    /// while it was generated (a failure there makes `generate` an error).
    #[test]
    fn every_vector_opens() {
        let out = generate().unwrap();
        // Top-level vector ids sit at 6 spaces; nested input fields such as
        // `id` are deeper and are not vector ids.
        let ids: Vec<&str> = out
            .json
            .lines()
            .filter_map(|l| l.strip_prefix("      \"id\": \""))
            .map(|l| l.trim_end_matches("\","))
            .collect();
        assert!(ids.len() >= 20, "vector count: {}", ids.len());
        for id in &ids {
            if *id == "keys" || id.starts_with("link-status-stale") {
                continue;
            }
            assert!(
                out.opened.iter().any(|o| o == id),
                "vector {id} was not opened"
            );
        }
    }
}

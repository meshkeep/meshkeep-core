//! Request bodies (wire format section 5, "Request (link kind 2)").
//!
//! A member asks a depot for a page of its arrival list, the packets behind
//! some prefixes, whether it holds some content hashes, more symbols of a push
//! batch, or an area push. The clear header carries the depot, the epoch the
//! member believes current and a fresh random tag; the body carries the
//! largest depot time the member has learned, the reply path, and the op.
//!
//! The reply path is the path this request is sent along, member to depot;
//! the depot reverses it to answer. Its byte length is the path length
//! [`Request::seal`] must budget for.

use heapless::Vec;

use super::MAX_BODY as LINK_BODY_LIMIT;
use crate::error::Error;
use crate::keys::LinkKeys;
use crate::types::{DepotId, PacketHash, Path, Prefix, StoreEpoch};

/// Longest reply path a request may name, in bytes (wire format section 5,
/// "Request (link kind 2)").
pub const MAX_REPLY_PATH: usize = 32;

/// `since` counts whole pages of 16 arrival indices. A sender rounds down, so
/// a repeated page never skips an entry (wire format section 5, "List").
pub const SINCE_ALIGN: u32 = 16;

/// Most prefixes a get asks for.
pub const MAX_GET_PREFIXES: usize = 16;

/// Most content hashes a check asks about.
pub const MAX_CHECK_HASHES: usize = 8;

/// Most entries a list asks for.
pub const MAX_LIST_ENTRIES: u8 = 32;

const OP_LIST: u8 = 1;
const OP_GET: u8 = 2;
const OP_CHECK: u8 = 3;
const OP_NEED: u8 = 4;
const OP_PUSH: u8 = 5;

/// Depot time bytes, before the reply path length byte.
const TIME: usize = 4;

/// Longest request body: depot time, path_len, a 32-byte path, the op and
/// the largest arguments (a get with 16 prefixes or a check with eight
/// hashes), 103 bytes.
pub const MAX_BODY: usize = TIME + 1 + MAX_REPLY_PATH + 1 + 1 + 8 * MAX_CHECK_HASHES;

/// A request travels along its reply path, member to depot, so along 32 bytes
/// it must fit 172 - 32: header (12), body and MAC (8) come to at most 140.
const _: () = assert!(12 + MAX_BODY + 8 <= super::MAX_SEND_PAYLOAD - MAX_REPLY_PATH);

/// What a member asks a depot for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Op {
    /// Arrival prefixes from `since` (exclusive, a multiple of 16), at most
    /// `max` of them.
    List { since: u32, max: u8 },
    /// The packets behind up to 16 prefixes.
    Get {
        prefixes: Vec<Prefix, MAX_GET_PREFIXES>,
    },
    /// Whether up to 8 content hashes are held.
    Check {
        hashes: Vec<PacketHash, MAX_CHECK_HASHES>,
    },
    /// More symbols of a push batch: `count` symbols wanted, and the batch's
    /// 4-byte source bitmap.
    Need {
        batch_id: u16,
        count: u8,
        missing: u32,
    },
    /// Start an area push: stored packets from `since` (exclusive, a multiple
    /// of 16), and how many the member is lacking.
    Push { since: u32, lacking: u8 },
}

impl Op {
    /// The op byte and its arguments, little-endian.
    ///
    /// `List` and `Push` take `since` already rounded down to a multiple of
    /// [`SINCE_ALIGN`]; any other value is [`Error::Invalid`], never silently
    /// rounded. A list `max` over 32 is refused. A get over 16 prefixes and a
    /// check over 8 hashes cannot be built, because their vectors are bounded.
    pub fn encode_body(&self) -> Result<Vec<u8, LINK_BODY_LIMIT>, Error> {
        let mut out = Vec::new();
        match self {
            Self::List { since, max } => {
                check_since(*since)?;
                if *max > MAX_LIST_ENTRIES {
                    return Err(Error::Invalid("list max"));
                }
                out.push(OP_LIST).unwrap();
                out.extend_from_slice(&since.to_le_bytes()).unwrap();
                out.push(*max).unwrap();
            }
            Self::Get { prefixes } => {
                out.push(OP_GET).unwrap();
                out.push(prefixes.len() as u8).unwrap();
                for prefix in prefixes {
                    out.extend_from_slice(&prefix.0).unwrap();
                }
            }
            Self::Check { hashes } => {
                out.push(OP_CHECK).unwrap();
                out.push(hashes.len() as u8).unwrap();
                for hash in hashes {
                    out.extend_from_slice(&hash.0).unwrap();
                }
            }
            Self::Need {
                batch_id,
                count,
                missing,
            } => {
                out.push(OP_NEED).unwrap();
                out.extend_from_slice(&batch_id.to_le_bytes()).unwrap();
                out.push(*count).unwrap();
                out.extend_from_slice(&missing.to_le_bytes()).unwrap();
            }
            Self::Push { since, lacking } => {
                check_since(*since)?;
                out.push(OP_PUSH).unwrap();
                out.extend_from_slice(&since.to_le_bytes()).unwrap();
                out.push(*lacking).unwrap();
            }
        }
        Ok(out)
    }

    /// Reads an op byte and its arguments.
    ///
    /// An unknown op is [`Error::UnknownKind`], which a receiver ignores
    /// (wire format section 7). A count over the limit for its op, a length
    /// that does not match the op and its count, and a `since` that is not a
    /// multiple of 16 are errors.
    pub fn decode_body(body: &[u8]) -> Result<Self, Error> {
        let (&op, args) = body.split_first().ok_or(Error::Truncated)?;
        match op {
            OP_LIST => {
                if args.len() < 5 {
                    return Err(Error::Truncated);
                }
                if args.len() > 5 {
                    return Err(Error::BadLength);
                }
                let since = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);
                let max = args[4];
                check_since(since)?;
                if max > MAX_LIST_ENTRIES {
                    return Err(Error::Invalid("list max"));
                }
                Ok(Self::List { since, max })
            }
            OP_GET => {
                let count = *args.first().ok_or(Error::Truncated)? as usize;
                if count > MAX_GET_PREFIXES {
                    return Err(Error::Invalid("get count"));
                }
                if args.len() != 1 + 4 * count {
                    return Err(Error::BadLength);
                }
                let mut prefixes = Vec::new();
                for chunk in args[1..].as_chunks::<4>().0 {
                    prefixes.push(Prefix(*chunk)).map_err(|_| Error::TooLong)?;
                }
                Ok(Self::Get { prefixes })
            }
            OP_CHECK => {
                let count = *args.first().ok_or(Error::Truncated)? as usize;
                if count > MAX_CHECK_HASHES {
                    return Err(Error::Invalid("check count"));
                }
                if args.len() != 1 + 8 * count {
                    return Err(Error::BadLength);
                }
                let mut hashes = Vec::new();
                for chunk in args[1..].as_chunks::<8>().0 {
                    hashes
                        .push(PacketHash(*chunk))
                        .map_err(|_| Error::TooLong)?;
                }
                Ok(Self::Check { hashes })
            }
            OP_NEED => {
                if args.len() < 7 {
                    return Err(Error::Truncated);
                }
                if args.len() > 7 {
                    return Err(Error::BadLength);
                }
                let batch_id = u16::from_le_bytes([args[0], args[1]]);
                let count = args[2];
                let missing = u32::from_le_bytes([args[3], args[4], args[5], args[6]]);
                Ok(Self::Need {
                    batch_id,
                    count,
                    missing,
                })
            }
            OP_PUSH => {
                if args.len() < 5 {
                    return Err(Error::Truncated);
                }
                if args.len() > 5 {
                    return Err(Error::BadLength);
                }
                let since = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);
                let lacking = args[4];
                check_since(since)?;
                Ok(Self::Push { since, lacking })
            }
            _ => Err(Error::UnknownKind),
        }
    }
}

/// A member's request, ready to seal into a link packet.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    /// The request tag: fresh random bytes, carried as N. Replies name it.
    pub tag: [u8; 4],
    /// The largest depot time, in seconds, the member has learned from the
    /// depot; 0 if none (wire format, Request freshness).
    pub depot_time: u32,
    /// The path this request is sent along, member to depot. The depot
    /// reverses it to answer.
    pub reply_path: Path,
    pub op: Op,
}

impl Request {
    /// `depot_time (4) || reply path_len (1) || reply path (R) || op (1) ||
    /// arguments`, little-endian except the path bytes.
    ///
    /// A reply path over 32 bytes is [`Error::TooLong`].
    pub fn encode_body(&self) -> Result<Vec<u8, LINK_BODY_LIMIT>, Error> {
        if self.reply_path.bytes().len() > MAX_REPLY_PATH {
            return Err(Error::TooLong);
        }
        let op = self.op.encode_body()?;
        let mut out = Vec::new();
        out.extend_from_slice(&self.depot_time.to_le_bytes())
            .unwrap();
        out.push(self.reply_path.path_len_byte()).unwrap();
        out.extend_from_slice(self.reply_path.bytes()).unwrap();
        out.extend_from_slice(&op).unwrap();
        Ok(out)
    }

    /// Reads a request body. The tag is not in the body; it is N, so the
    /// caller passes it in.
    ///
    /// A reply path over 32 bytes, a malformed path and any length that does
    /// not match the op and its count are errors.
    pub fn decode_body(tag: [u8; 4], body: &[u8]) -> Result<Self, Error> {
        if body.len() < TIME + 1 {
            return Err(Error::Truncated);
        }
        let depot_time = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);

        let path_len = body[TIME];
        let hash_size = ((path_len >> 6) + 1) as usize;
        if hash_size == 4 {
            return Err(Error::Invalid("path hash size 4"));
        }
        let path_bytes = (path_len & 0x3f) as usize * hash_size;
        let path_at = TIME + 1;
        if body.len() < path_at + path_bytes + 1 {
            return Err(Error::Truncated);
        }
        let reply_path = Path::from_wire(path_len, &body[path_at..path_at + path_bytes])?;
        if reply_path.bytes().len() > MAX_REPLY_PATH {
            return Err(Error::TooLong);
        }

        let op = Op::decode_body(&body[path_at + path_bytes..])?;
        Ok(Self {
            tag,
            depot_time,
            reply_path,
            op,
        })
    }

    /// Seals the request as a link packet: the header carries `depot`,
    /// `epoch` and the tag as N, the body is encrypted and MACed.
    ///
    /// The request travels along its reply path, member to depot, so the
    /// path's byte length is the send budget. With a reply path of at most 32
    /// bytes every request fits a companion's 172-byte send limit.
    pub fn seal(
        &self,
        keys: &LinkKeys,
        depot: DepotId,
        epoch: StoreEpoch,
    ) -> Result<Vec<u8, 184>, Error> {
        let body = self.encode_body()?;
        let hdr = super::LinkHeader {
            kind: super::LinkKind::Request,
            depot,
            epoch,
            n: self.tag,
        };
        super::seal(keys, &hdr, 0, &body, true, self.reply_path.bytes().len())
    }

    /// Opens a request: checks the MAC, then the header and the body.
    ///
    /// The reply number of the counter block is 0 for every kind but a
    /// replay. A packet of another link kind is [`Error::Invalid`].
    ///
    /// The header's depot ID is not checked against the key: a member holding
    /// the channel secret can derive these keys and name another depot. A
    /// depot opening requests must compare `hdr.depot` with its own ID before
    /// acting.
    pub fn open(keys: &LinkKeys, bytes: &[u8]) -> Result<(super::LinkHeader, Self), Error> {
        let (hdr, body) = super::open(keys, bytes, 0, true)?;
        if hdr.kind != super::LinkKind::Request {
            return Err(Error::Invalid("link kind is not a request"));
        }
        let request = Self::decode_body(hdr.n, &body)?;
        Ok((hdr, request))
    }
}

fn check_since(since: u32) -> Result<(), Error> {
    if !since.is_multiple_of(SINCE_ALIGN) {
        return Err(Error::Invalid("since is not a multiple of 16"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ChannelSecret;
    use crate::link::{Status, StatusCode};

    const TEST_SECRET: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const TEST_DEPOT: DepotId = DepotId([0x01, 0x02, 0x03, 0x04]);
    const TEST_EPOCH: StoreEpoch = StoreEpoch(0x1234);
    const TEST_TAG: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn keys() -> LinkKeys {
        crate::keys::MemberKeys::derive(&ChannelSecret(TEST_SECRET)).link(TEST_DEPOT)
    }

    fn make_request(depot_time: u32, path_len: u8, path: &[u8], op: Op) -> Request {
        Request {
            tag: TEST_TAG,
            depot_time,
            reply_path: Path::from_wire(path_len, path).unwrap(),
            op,
        }
    }

    fn prefixes(n: usize) -> Vec<Prefix, MAX_GET_PREFIXES> {
        (0..n)
            .map(|i| {
                let b = i as u8;
                Prefix([b, b.wrapping_add(1), b.wrapping_add(2), b.wrapping_add(3)])
            })
            .collect()
    }

    fn hashes(n: usize) -> Vec<PacketHash, MAX_CHECK_HASHES> {
        (0..n)
            .map(|i| {
                let b = i as u8;
                PacketHash([b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7])
            })
            .collect()
    }

    /// The five requests whose bytes tools/crosscheck/requests.py pins.
    fn crosschecked() -> [(&'static str, Request); 5] {
        [
            (
                "list",
                make_request(
                    0x0a0b_0c0d,
                    0x40,
                    &[],
                    Op::List {
                        since: 0x20,
                        max: 32,
                    },
                ),
            ),
            (
                "get",
                make_request(
                    0x0102_0304,
                    0x42,
                    &[0xa1, 0xa2, 0xb1, 0xb2],
                    Op::Get {
                        prefixes: heapless::Vec::from_slice(&[
                            Prefix([0x01, 0x02, 0x03, 0x04]),
                            Prefix([0x05, 0x06, 0x07, 0x08]),
                        ])
                        .unwrap(),
                    },
                ),
            ),
            (
                "check",
                make_request(
                    0x1122_3344,
                    0x42,
                    &[0xa1, 0xa2, 0xb1, 0xb2],
                    Op::Check {
                        hashes: heapless::Vec::from_slice(&[
                            PacketHash(hex::<8>("0011223344556677")),
                            PacketHash(hex::<8>("8899aabbccddeeff")),
                        ])
                        .unwrap(),
                    },
                ),
            ),
            (
                "need",
                make_request(
                    0x5566_7788,
                    0x41,
                    &[0xa1, 0xa2],
                    Op::Need {
                        batch_id: 0x0102,
                        count: 3,
                        missing: 0x0000_000b,
                    },
                ),
            ),
            (
                "push",
                make_request(
                    0x99aa_bbcc,
                    0x43,
                    &[0xa1, 0xa2, 0xb1, 0xb2, 0xc1, 0xc2],
                    Op::Push {
                        since: 0x30,
                        lacking: 2,
                    },
                ),
            ),
        ]
    }

    // Expected values from tools/crosscheck/requests.py. The script asserts
    // the same hex, so a drift on either side fails.
    const EXPECTED: [(&str, &str, &str, usize); 5] = [
        (
            "list",
            "0d0c0b0a40012000000020",
            "6b12010203043412deadbeef54a57ee4a15976d1e466881e30ea109f3cffdd",
            31,
        ),
        (
            "get",
            "0403020142a1a2b1b202020102030405060708",
            "6b12010203043412deadbeef5daa77efa3f9f4605664aab03c57154c876bafa3f39f30561e1cd7",
            39,
        ),
        (
            "check",
            "4433221142a1a2b1b2030200112233445566778899aabbccddeeff",
            "6b12010203043412deadbeef1d9a57ffa3f9f4605665aab12f76220dd40ad0804944972a2bc13527c5861cfcf7004e",
            47,
        ),
        (
            "need",
            "8877665541a1a2040201030b000000",
            "6b12010203043412deadbeefd1de13bba0f9f4d5e667abba3e5411e200b0b8fd79e324",
            35,
        ),
        (
            "push",
            "ccbbaa9943a1a2b1b2c1c2053000000002",
            "6b12010203043412deadbeef9512df77a2f9f46056a76ab40e54114983834f34b45cfebdcf",
            37,
        ),
    ];

    fn assert_hex(got: &[u8], expected: &str, what: &str) {
        assert_eq!(got.len() * 2, expected.len(), "{what} length");
        for (i, byte) in got.iter().enumerate() {
            assert_eq!(
                *byte,
                u8::from_str_radix(&expected[2 * i..2 * i + 2], 16).unwrap(),
                "{what} byte {i}"
            );
        }
    }

    #[test]
    fn bodies_and_packets_match_python_crosscheck() {
        let keys = keys();
        for ((name, request), (_, body_hex, packet_hex, size)) in
            crosschecked().into_iter().zip(EXPECTED)
        {
            let body = request.encode_body().unwrap();
            assert_hex(&body, body_hex, name);
            let sealed = request.seal(&keys, TEST_DEPOT, TEST_EPOCH).unwrap();
            assert_hex(&sealed, packet_hex, name);
            assert_eq!(sealed.len(), size, "{name} size");

            let (hdr, opened) = Request::open(&keys, &sealed).unwrap();
            assert_eq!(hdr.kind, super::super::LinkKind::Request);
            assert_eq!(hdr.depot, TEST_DEPOT);
            assert_eq!(hdr.epoch, TEST_EPOCH);
            assert_eq!(hdr.n, TEST_TAG);
            assert_eq!(opened, request, "{name} round trip");
        }
    }

    #[test]
    fn sizes_on_air_follow_the_formulas() {
        // R is the reply path length in bytes.
        for (path_len, path_bytes) in [(0x40u8, 0usize), (0x42, 4), (0x50, 32)] {
            let path: heapless::Vec<u8, 64> = (0..path_bytes).map(|i| i as u8).collect();
            let time = 0u32;
            let cases = [
                (
                    Op::List {
                        since: 0,
                        max: MAX_LIST_ENTRIES,
                    },
                    31 + path_bytes,
                ),
                (
                    Op::Get {
                        prefixes: prefixes(0),
                    },
                    27 + path_bytes,
                ),
                (
                    Op::Get {
                        prefixes: prefixes(MAX_GET_PREFIXES),
                    },
                    27 + path_bytes + 4 * MAX_GET_PREFIXES,
                ),
                (Op::Check { hashes: hashes(0) }, 27 + path_bytes),
                (
                    Op::Check {
                        hashes: hashes(MAX_CHECK_HASHES),
                    },
                    27 + path_bytes + 8 * MAX_CHECK_HASHES,
                ),
                (
                    Op::Need {
                        batch_id: 0,
                        count: 0,
                        missing: 0,
                    },
                    33 + path_bytes,
                ),
                (
                    Op::Push {
                        since: 0,
                        lacking: 0,
                    },
                    31 + path_bytes,
                ),
            ];
            for (op, expected) in cases {
                let request = make_request(time, path_len, &path, op.clone());
                let sealed = request.seal(&keys(), TEST_DEPOT, TEST_EPOCH).unwrap();
                assert_eq!(sealed.len(), expected, "{op:?}");
            }
        }

        // The largest request, a check with eight hashes along 32 path bytes,
        // fits the 140-byte send budget on that path.
        let path: heapless::Vec<u8, 64> = (0..32).map(|i| i as u8).collect();
        let largest = make_request(
            0,
            0x50,
            &path,
            Op::Check {
                hashes: hashes(MAX_CHECK_HASHES),
            },
        );
        let sealed = largest.seal(&keys(), TEST_DEPOT, TEST_EPOCH).unwrap();
        assert_eq!(sealed.len(), 123);
        assert!(sealed.len() <= 172 - 32);
    }

    #[test]
    fn round_trip_every_op_at_its_limits() {
        let keys = keys();
        let ops = [
            Op::List {
                since: u32::MAX - 15,
                max: MAX_LIST_ENTRIES,
            },
            Op::Get {
                prefixes: prefixes(MAX_GET_PREFIXES),
            },
            Op::Get {
                prefixes: prefixes(0),
            },
            Op::Check {
                hashes: hashes(MAX_CHECK_HASHES),
            },
            Op::Check { hashes: hashes(0) },
            Op::Need {
                batch_id: 0xffff,
                count: 255,
                missing: 0xffff_ffff,
            },
            Op::Push {
                since: 0,
                lacking: 255,
            },
        ];
        let path: heapless::Vec<u8, 64> = (0..32).map(|i| i as u8).collect();
        for op in ops {
            for (path_len, path_bytes) in [(0x40u8, 0usize), (0x50, 32)] {
                let p: heapless::Vec<u8, 64> = path[..path_bytes].iter().copied().collect();
                let request = make_request(0x1234_5678, path_len, &p, op.clone());
                let sealed = request.seal(&keys, TEST_DEPOT, TEST_EPOCH).unwrap();
                let (_, opened) = Request::open(&keys, &sealed).unwrap();
                assert_eq!(opened, request, "{op:?}");
            }
        }
    }

    #[test]
    fn a_reply_path_over_32_bytes_is_refused() {
        let keys = keys();
        // 16 hops of 2 bytes is 32 bytes, the last permitted.
        let ok: heapless::Vec<u8, 64> = (0..32).map(|i| i as u8).collect();
        let request = make_request(
            0,
            0x50,
            &ok,
            Op::Get {
                prefixes: prefixes(0),
            },
        );
        assert!(request.encode_body().is_ok());
        assert!(request.seal(&keys, TEST_DEPOT, TEST_EPOCH).is_ok());

        // 17 hops of 2 bytes is 34 bytes.
        let over: heapless::Vec<u8, 64> = (0..34).map(|i| i as u8).collect();
        let request = make_request(
            0,
            0x51,
            &over,
            Op::Get {
                prefixes: prefixes(0),
            },
        );
        assert_eq!(request.encode_body(), Err(Error::TooLong));
        assert_eq!(
            request.seal(&keys, TEST_DEPOT, TEST_EPOCH),
            Err(Error::TooLong)
        );

        // A sealed request is refused on opening if it names one, even with a
        // valid MAC, because a conforming sender never builds it.
        let hdr = super::super::LinkHeader {
            kind: super::super::LinkKind::Request,
            depot: TEST_DEPOT,
            epoch: TEST_EPOCH,
            n: TEST_TAG,
        };
        let mut body: heapless::Vec<u8, 172> = heapless::Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes()).unwrap();
        body.push(0x51).unwrap();
        body.extend_from_slice(&over).unwrap();
        body.extend_from_slice(&[OP_LIST, 0, 0, 0, 0, 0]).unwrap();
        let sealed = super::super::seal(&keys, &hdr, 0, &body, true, 34).unwrap();
        assert_eq!(Request::open(&keys, &sealed), Err(Error::TooLong));
    }

    #[test]
    fn reply_paths_of_every_hash_size_round_trip() {
        let keys = keys();
        // 32 hops of 1 byte, 16 of 2 bytes and 10 of 3 bytes are all 30 or
        // 32 bytes, inside the limit; the path_len byte carries the size.
        for (path_len, path_bytes) in [(0x20u8, 32usize), (0x50, 32), (0x8a, 30)] {
            let path: heapless::Vec<u8, 64> = (0..path_bytes).map(|i| i as u8).collect();
            let request = make_request(0, path_len, &path, Op::Check { hashes: hashes(1) });
            let sealed = request.seal(&keys, TEST_DEPOT, TEST_EPOCH).unwrap();
            let (_, opened) = Request::open(&keys, &sealed).unwrap();
            assert_eq!(opened, request, "path_len {path_len:#04x}");
        }

        // 11 hops of 3 bytes is 33 bytes, over the limit.
        let over: heapless::Vec<u8, 64> = (0..33).map(|i| i as u8).collect();
        let request = make_request(
            0,
            0x8b,
            &over,
            Op::Push {
                since: 0,
                lacking: 0,
            },
        );
        assert_eq!(request.encode_body(), Err(Error::TooLong));

        // Hash size 4 is reserved, whatever the hop count.
        let mut body: heapless::Vec<u8, 172> = heapless::Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes()).unwrap();
        body.push(0xc0).unwrap();
        body.extend_from_slice(&[OP_LIST, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(
            Request::decode_body(TEST_TAG, &body),
            Err(Error::Invalid("path hash size 4"))
        );
    }

    #[test]
    fn a_request_round_trips_with_an_odd_tag() {
        // The tag is opaque bytes, not an integer: no byte order applies.
        let keys = keys();
        let mut request = make_request(
            0xffff_ffff,
            0x40,
            &[],
            Op::List {
                since: 0xffff_fff0,
                max: 0,
            },
        );
        request.tag = [0x00, 0xff, 0x00, 0xff];
        let sealed = request.seal(&keys, TEST_DEPOT, TEST_EPOCH).unwrap();
        let (hdr, opened) = Request::open(&keys, &sealed).unwrap();
        assert_eq!(hdr.n, [0x00, 0xff, 0x00, 0xff]);
        assert_eq!(opened, request);
    }

    #[test]
    fn a_since_that_is_not_a_multiple_of_16_is_refused_on_encode() {
        for since in [1u32, 0x0f, 0x11, 0x21, 0xffff_ffff] {
            let list = Op::List { since, max: 0 };
            assert_eq!(
                list.encode_body(),
                Err(Error::Invalid("since is not a multiple of 16")),
                "list since {since:#x}"
            );
            let push = Op::Push { since, lacking: 0 };
            assert_eq!(
                push.encode_body(),
                Err(Error::Invalid("since is not a multiple of 16")),
                "push since {since:#x}"
            );
        }
        for since in [0u32, 16, 0x20, 0xffff_fff0] {
            assert!(Op::List { since, max: 0 }.encode_body().is_ok());
            assert!(Op::Push { since, lacking: 0 }.encode_body().is_ok());
        }
    }

    #[test]
    fn a_since_that_is_not_a_multiple_of_16_is_refused_on_decode() {
        let request = make_request(
            0,
            0x40,
            &[],
            Op::List {
                since: 0x20,
                max: 1,
            },
        );
        let mut body = request.encode_body().unwrap();
        // The since field follows depot time (4), path_len (1) and op (1).
        body[6] = 0x21;
        assert_eq!(
            Request::decode_body(TEST_TAG, &body),
            Err(Error::Invalid("since is not a multiple of 16"))
        );

        let request = make_request(
            0,
            0x40,
            &[],
            Op::Push {
                since: 0,
                lacking: 0,
            },
        );
        let mut body = request.encode_body().unwrap();
        body[6] = 0x0f;
        assert_eq!(
            Request::decode_body(TEST_TAG, &body),
            Err(Error::Invalid("since is not a multiple of 16"))
        );
    }

    #[test]
    fn a_list_max_over_32_is_refused() {
        for max in [33u8, 255] {
            assert_eq!(
                Op::List { since: 0, max }.encode_body(),
                Err(Error::Invalid("list max"))
            );
        }

        let mut body = make_request(0, 0x40, &[], Op::List { since: 0, max: 0 })
            .encode_body()
            .unwrap();
        // The max byte is the last of the list arguments.
        let len = body.len();
        body[len - 1] = 33;
        assert_eq!(
            Request::decode_body(TEST_TAG, &body),
            Err(Error::Invalid("list max"))
        );
    }

    #[test]
    fn counts_over_the_limits_are_refused_on_decode() {
        // A body with an empty reply path, one op byte and the given args.
        let with_args = |op: u8, args: &[u8]| {
            let mut body: heapless::Vec<u8, 172> = heapless::Vec::new();
            body.extend_from_slice(&0u32.to_le_bytes()).unwrap();
            body.push(0x40).unwrap();
            body.push(op).unwrap();
            body.extend_from_slice(args).unwrap();
            body
        };

        // get with 17 entries.
        let mut args: heapless::Vec<u8, 100> = heapless::Vec::new();
        args.push(17).unwrap();
        args.extend_from_slice(&[0u8; 68]).unwrap();
        assert_eq!(
            Request::decode_body(TEST_TAG, &with_args(OP_GET, &args)),
            Err(Error::Invalid("get count"))
        );

        // check with 9 entries.
        let mut args: heapless::Vec<u8, 100> = heapless::Vec::new();
        args.push(9).unwrap();
        args.extend_from_slice(&[0u8; 72]).unwrap();
        assert_eq!(
            Request::decode_body(TEST_TAG, &with_args(OP_CHECK, &args)),
            Err(Error::Invalid("check count"))
        );
    }

    #[test]
    fn unknown_ops_are_unknown_kinds() {
        for op in [0u8, 6, 7, 255] {
            let mut body: heapless::Vec<u8, 172> = heapless::Vec::new();
            body.extend_from_slice(&0u32.to_le_bytes()).unwrap();
            body.push(0x40).unwrap();
            body.push(op).unwrap();
            assert_eq!(
                Request::decode_body(TEST_TAG, &body),
                Err(Error::UnknownKind),
                "op {op}"
            );
        }
    }

    #[test]
    fn every_truncation_and_trailing_byte_is_an_error() {
        for (_, request) in crosschecked() {
            let body = request.encode_body().unwrap();
            for len in 0..body.len() {
                assert!(Request::decode_body(TEST_TAG, &body[..len]).is_err());
            }
            let mut over = body;
            over.push(0).unwrap();
            assert!(Request::decode_body(TEST_TAG, &over).is_err());
        }
    }

    #[test]
    fn every_flipped_byte_fails_the_mac() {
        let keys = keys();
        for (_, request) in crosschecked() {
            let sealed = request.seal(&keys, TEST_DEPOT, TEST_EPOCH).unwrap();
            for pos in 0..sealed.len() {
                let mut damaged = sealed.clone();
                damaged[pos] ^= 0x01;
                assert_eq!(
                    Request::open(&keys, &damaged),
                    Err(Error::BadMac),
                    "byte {pos}"
                );
            }
        }
    }

    #[test]
    fn open_refuses_other_link_kinds() {
        let keys = keys();
        let status = Status {
            depot_time: 1,
            code: StatusCode::Done,
            n: 0,
            bitmap: 0,
        };
        let hdr = super::super::LinkHeader {
            kind: super::super::LinkKind::Status,
            depot: TEST_DEPOT,
            epoch: TEST_EPOCH,
            n: TEST_TAG,
        };
        let sealed = super::super::seal(&keys, &hdr, 0, &status.encode_body(), true, 0).unwrap();
        assert_eq!(
            Request::open(&keys, &sealed),
            Err(Error::Invalid("link kind is not a request"))
        );
    }

    #[test]
    fn constants_match_the_wire_format() {
        assert_eq!(MAX_REPLY_PATH, 32);
        assert_eq!(SINCE_ALIGN, 16);
        assert_eq!(MAX_GET_PREFIXES, 16);
        assert_eq!(MAX_CHECK_HASHES, 8);
        assert_eq!(MAX_LIST_ENTRIES, 32);
        assert_eq!(MAX_BODY, 103);
        assert_eq!(MAX_BODY + 12 + 8, 123);
    }
}

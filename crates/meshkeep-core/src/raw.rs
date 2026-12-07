//! Whole MeshCore raw packets, as Meshkeep sends and hears them.
//!
//! A raw packet is `header (1) || [transport codes (4), scoped only] ||
//! path_len (1) || path || payload` (meshcore-dev `src/Packet.cpp` L52-63,
//! `writeTo`, at commit a2921870). The header carries the route type in bits
//! 1-0, the payload type in bits 5-2 and the version in bits 7-6
//! (`src/Packet.h` L8-17, route types L14-17); `path_len` holds the hash count
//! in bits 5-0 and the hash size minus one in bits 7-6 (`src/Packet.h` L79-83).

use heapless::Vec;

use crate::error::Error;
use crate::types::Path;

/// MeshCore group datagram payload type (`PAYLOAD_TYPE_GRP_DATA`,
/// `src/Packet.h` L25).
pub const PT_GRP_DATA: u8 = 0x06;
/// MeshCore custom raw payload type (`PAYLOAD_TYPE_RAW_CUSTOM`,
/// `src/Packet.h` L32).
pub const PT_RAW_CUSTOM: u8 = 0x0F;

/// Longest whole raw packet a stock companion accepts from its app
/// (`CMD_SEND_RAW_PACKET` is limited by `MAX_FRAME_SIZE`,
/// `examples/companion_radio/MyMesh.cpp` L2036).
pub const MAX_APP_TX: usize = 174;

/// Longest whole raw packet a stock companion reports to its app
/// (`PUSH_CODE_LOG_RX_DATA`, `examples/companion_radio/MyMesh.cpp` L293).
pub const MAX_APP_RX_LOG: usize = 173;

/// Version 1 packets carry version 0 in header bits 7-6.
const VERSION: u8 = 0;

const ROUTE_TRANSPORT_FLOOD: u8 = 0x00;
const ROUTE_FLOOD: u8 = 0x01;
const ROUTE_DIRECT: u8 = 0x02;

/// How a raw packet is routed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// A flood with no region scope: header 0x19 for `GRP_DATA`.
    Flood,
    /// A flood carrying region transport codes: header 0x18 for `GRP_DATA`.
    ScopedFlood { codes: [u16; 2] },
    /// Along a path, or zero-hop when the path is empty: header 0x1A for
    /// `GRP_DATA` and 0x3E for `RAW_CUSTOM`.
    Direct,
}

/// One whole raw packet.
///
/// The payload holds at most 184 bytes, MeshCore's `MAX_PACKET_PAYLOAD`
/// (`src/MeshCore.h` L20).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RawPacket {
    pub route: Route,
    pub payload_type: u8,
    pub path: Path,
    pub payload: Vec<u8, 184>,
}

impl RawPacket {
    /// The bytes MeshCore puts on air.
    ///
    /// A direct packet with no hops is zero-hop and writes `path_len` 0x00,
    /// whatever hash size its `Path` carries: stock firmware writes 0 there
    /// (`src/Mesh.cpp` L717-726) and hash size means nothing with no hashes.
    ///
    /// This does not apply the companion protocol limits ([`MAX_APP_TX`] and
    /// [`MAX_APP_RX_LOG`]); those belong to whoever passes the packet to or
    /// from a companion.
    pub fn encode(&self) -> Result<Vec<u8, 256>, Error> {
        if self.payload_type > 0x0f {
            return Err(Error::Invalid("payload type does not fit 4 header bits"));
        }

        let route_type = match self.route {
            Route::Flood => ROUTE_FLOOD,
            Route::ScopedFlood { .. } => ROUTE_TRANSPORT_FLOOD,
            Route::Direct => ROUTE_DIRECT,
        };
        let header = route_type | (self.payload_type << 2) | (VERSION << 6);
        let zero_hop = self.route == Route::Direct && self.path.hops() == 0;
        let path_len = if zero_hop {
            0x00
        } else {
            self.path.path_len_byte()
        };

        let mut out = Vec::new();
        out.push(header).map_err(|_| Error::TooLong)?;
        if let Route::ScopedFlood { codes } = self.route {
            out.extend_from_slice(&codes[0].to_le_bytes())
                .map_err(|_| Error::TooLong)?;
            out.extend_from_slice(&codes[1].to_le_bytes())
                .map_err(|_| Error::TooLong)?;
        }
        out.push(path_len).map_err(|_| Error::TooLong)?;
        out.extend_from_slice(self.path.bytes())
            .map_err(|_| Error::TooLong)?;
        out.extend_from_slice(&self.payload)
            .map_err(|_| Error::TooLong)?;
        Ok(out)
    }

    /// Decodes one whole raw packet.
    ///
    /// Transport-direct packets (route type 3) are refused: Meshkeep has no
    /// route for them. A scoped or direct packet keeps every path byte as it
    /// arrives, including an empty path written as 0x00 or 0x40.
    ///
    /// A packet must carry at least one payload byte, as MeshCore's parser
    /// requires (`src/Packet.cpp` L80); an empty payload is [`Error::Truncated`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (header, rest) = bytes.split_first().ok_or(Error::Truncated)?;
        if header >> 6 != VERSION {
            return Err(Error::UnknownVersion);
        }

        let route_type = header & 0x03;
        let (route, rest) = match route_type {
            ROUTE_FLOOD => (Route::Flood, rest),
            ROUTE_TRANSPORT_FLOOD => {
                let codes = rest.get(..4).ok_or(Error::Truncated)?;
                let codes = [
                    u16::from_le_bytes([codes[0], codes[1]]),
                    u16::from_le_bytes([codes[2], codes[3]]),
                ];
                (Route::ScopedFlood { codes }, &rest[4..])
            }
            ROUTE_DIRECT => (Route::Direct, rest),
            _ => return Err(Error::Invalid("transport-direct route")),
        };

        let (path_len, rest) = rest.split_first().ok_or(Error::Truncated)?;
        let hash_size = ((path_len >> 6) + 1) as usize;
        if hash_size == 4 {
            return Err(Error::Invalid("path hash size 4"));
        }
        let path_bytes = (path_len & 0x3f) as usize * hash_size;
        if rest.len() < path_bytes {
            return Err(Error::Truncated);
        }
        let path = Path::from_wire(*path_len, &rest[..path_bytes])?;
        let payload = &rest[path_bytes..];
        if payload.is_empty() {
            return Err(Error::Truncated);
        }
        if payload.len() > 184 {
            return Err(Error::TooLong);
        }

        let mut stored = Vec::new();
        stored
            .extend_from_slice(payload)
            .map_err(|_| Error::TooLong)?;

        Ok(Self {
            route,
            payload_type: (header >> 2) & 0x0f,
            path,
            payload: stored,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{packet_hash, region_key, transport_code};

    const REGION: &str = "#reading-half-k3f9";

    /// A GRP_DATA payload of the largest size a Meshkeep v1 message produces
    /// (wire format section 2, "Data budget").
    fn payload() -> Vec<u8, 184> {
        (0..147u16).map(|i| i as u8).collect()
    }

    fn packet(route: Route, payload_type: u8, path: Path) -> RawPacket {
        RawPacket {
            route,
            payload_type,
            path,
            payload: payload(),
        }
    }

    #[test]
    fn constants_match_meshcore() {
        assert_eq!(PT_GRP_DATA, 0x06);
        assert_eq!(PT_RAW_CUSTOM, 0x0f);
        assert_eq!(MAX_APP_TX, 174);
        assert_eq!(MAX_APP_RX_LOG, 173);
    }

    #[test]
    fn flood_grp_data_header_0x19() {
        let p = packet(Route::Flood, PT_GRP_DATA, Path::empty(2));
        let bytes = p.encode().unwrap();

        assert_eq!(bytes.len(), 149);
        assert_eq!(&bytes[..2], &[0x19, 0x40]);
        assert_eq!(&bytes[2..], &p.payload[..]);
        assert!(bytes.len() <= MAX_APP_TX);

        let decoded = RawPacket::decode(&bytes).unwrap();
        assert_eq!(decoded, p);
        assert_eq!(decoded.path.hops(), 0);
    }

    #[test]
    fn scoped_flood_grp_data_header_0x18() {
        let key = region_key(REGION).unwrap();
        let code = transport_code(&key, PT_GRP_DATA, &payload());
        // From tools/crosscheck/region.py.
        assert_eq!(code, 0x85ca);

        let p = packet(
            Route::ScopedFlood { codes: [code, 0] },
            PT_GRP_DATA,
            Path::empty(2),
        );
        let bytes = p.encode().unwrap();

        assert_eq!(bytes.len(), 153);
        assert_eq!(&bytes[..6], &[0x18, 0xca, 0x85, 0x00, 0x00, 0x40]);
        assert!(bytes.len() <= MAX_APP_TX);

        let decoded = RawPacket::decode(&bytes).unwrap();
        assert_eq!(decoded, p);
        assert_eq!(decoded.route, Route::ScopedFlood { codes: [0x85ca, 0] });
    }

    #[test]
    fn direct_grp_data_header_0x1a() {
        // Two hops with 2-byte hashes: path_len 0x40 | 2.
        let path = Path::from_wire(0x42, &[0xa1, 0xa2, 0xb1, 0xb2]).unwrap();
        let p = packet(Route::Direct, PT_GRP_DATA, path);
        let bytes = p.encode().unwrap();

        assert_eq!(&bytes[..6], &[0x1a, 0x42, 0xa1, 0xa2, 0xb1, 0xb2]);
        assert_eq!(RawPacket::decode(&bytes).unwrap(), p);
        assert_eq!(RawPacket::decode(&bytes).unwrap().path.hops(), 2);
    }

    #[test]
    fn link_packet_along_path_header_0x3e() {
        // Three hops with 2-byte hashes: path_len 0x40 | 3.
        let path = Path::from_wire(0x43, &[0xa1, 0xa2, 0xb1, 0xb2, 0xc1, 0xc2]).unwrap();
        let p = packet(Route::Direct, PT_RAW_CUSTOM, path);
        let bytes = p.encode().unwrap();

        assert_eq!(
            &bytes[..8],
            &[0x3e, 0x43, 0xa1, 0xa2, 0xb1, 0xb2, 0xc1, 0xc2]
        );
        assert_eq!(RawPacket::decode(&bytes).unwrap(), p);
        assert_eq!(RawPacket::decode(&bytes).unwrap().path.hops(), 3);
    }

    #[test]
    fn zero_hop_grp_data_writes_path_len_0x00() {
        // Stock firmware writes path_len 0 for zero-hop (Mesh.cpp L717-726).
        let p = packet(Route::Direct, PT_GRP_DATA, Path::empty(1));
        let bytes = p.encode().unwrap();

        assert_eq!(&bytes[..2], &[0x1a, 0x00]);
        let decoded = RawPacket::decode(&bytes).unwrap();
        assert_eq!(decoded, p);
        assert_eq!(decoded.path.hops(), 0);

        // Receivers test only the hash count, so 0x40 is also zero-hop and
        // decodes with hash size 2.
        let mut with_0x40 = bytes.clone();
        with_0x40[1] = 0x40;
        let decoded = RawPacket::decode(&with_0x40).unwrap();
        assert_eq!(decoded.path.hops(), 0);
        assert_eq!(decoded.path.hash_size(), 2);
    }

    #[test]
    fn zero_hop_writes_path_len_0x00_for_any_hash_size() {
        for payload_type in [PT_GRP_DATA, PT_RAW_CUSTOM] {
            let header = if payload_type == PT_GRP_DATA {
                0x1a
            } else {
                0x3e
            };
            for hash_size in 1..=3 {
                let p = packet(Route::Direct, payload_type, Path::empty(hash_size));
                let bytes = p.encode().unwrap();
                assert_eq!(
                    &bytes[..2],
                    &[header, 0x00],
                    "payload type {payload_type:#04x}, hash size {hash_size}"
                );
                assert_eq!(RawPacket::decode(&bytes).unwrap().path.hops(), 0);
            }
        }
    }

    #[test]
    fn zero_hop_link_packet_header_0x3e() {
        let p = packet(Route::Direct, PT_RAW_CUSTOM, Path::empty(1));
        let bytes = p.encode().unwrap();

        assert_eq!(&bytes[..2], &[0x3e, 0x00]);
        assert_eq!(RawPacket::decode(&bytes).unwrap(), p);
    }

    #[test]
    fn flood_with_three_two_byte_hops_decodes_three_hops() {
        let path = Path::from_wire(0x43, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]).unwrap();
        let bytes = packet(Route::Flood, PT_GRP_DATA, path).encode().unwrap();

        let decoded = RawPacket::decode(&bytes).unwrap();
        assert_eq!(decoded.path.hops(), 3);
        assert_eq!(decoded.path.hash_size(), 2);
        assert_eq!(decoded.path.bytes(), &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    }

    #[test]
    fn packet_hash_ignores_route_and_path() {
        let flood = packet(Route::Flood, PT_GRP_DATA, Path::empty(2));
        let scoped = packet(
            Route::ScopedFlood { codes: [0x1234, 0] },
            PT_GRP_DATA,
            Path::empty(2),
        );
        let direct = packet(
            Route::Direct,
            PT_GRP_DATA,
            Path::from_wire(0x41, &[0xaa, 0xbb]).unwrap(),
        );

        let first = packet_hash(flood.payload_type, &flood.payload);
        for p in [&flood, &scoped, &direct] {
            assert_eq!(packet_hash(p.payload_type, &p.payload), first);
        }
        // From tools/crosscheck/region.py.
        assert_eq!(
            first,
            crate::PacketHash([0xe1, 0x0f, 0xdd, 0xa5, 0xa6, 0xb2, 0x4b, 0x9d])
        );
    }

    #[test]
    fn decode_rejects_short_packets() {
        assert_eq!(RawPacket::decode(&[]), Err(Error::Truncated));
        assert_eq!(RawPacket::decode(&[0x19]), Err(Error::Truncated));
        assert_eq!(
            RawPacket::decode(&[0x18, 0x01, 0x02]),
            Err(Error::Truncated)
        );
        // Three hops promised, only five path bytes present.
        assert_eq!(
            RawPacket::decode(&[0x19, 0x43, 1, 2, 3, 4, 5]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn decode_rejects_bad_header_and_path_len() {
        // Version 1 in bits 7-6.
        assert_eq!(RawPacket::decode(&[0x59, 0x40]), Err(Error::UnknownVersion));
        // Route type 3, transport direct.
        assert_eq!(
            RawPacket::decode(&[0x1b, 0x40]),
            Err(Error::Invalid("transport-direct route"))
        );
        // Path hash size 4 is reserved.
        assert_eq!(
            RawPacket::decode(&[0x19, 0xc0]),
            Err(Error::Invalid("path hash size 4"))
        );
    }

    #[test]
    fn decode_rejects_payload_over_184_bytes() {
        let mut bytes = Vec::<u8, 512>::new();
        bytes.extend_from_slice(&[0x19, 0x40]).unwrap();
        bytes.extend_from_slice(&[0u8; 185]).unwrap();
        assert_eq!(RawPacket::decode(&bytes), Err(Error::TooLong));
    }

    #[test]
    fn decode_rejects_empty_payload() {
        // Stock firmware's readFrom refuses a packet with no payload byte
        // (Packet.cpp L80).
        assert_eq!(RawPacket::decode(&[0x19, 0x40]), Err(Error::Truncated));
        assert_eq!(RawPacket::decode(&[0x1a, 0x00]), Err(Error::Truncated));
        assert_eq!(
            RawPacket::decode(&[0x18, 0x01, 0x02, 0x03, 0x04, 0x40]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn encode_rejects_payload_type_over_4_bits() {
        let p = packet(Route::Flood, 0x10, Path::empty(2));
        assert_eq!(
            p.encode(),
            Err(Error::Invalid("payload type does not fit 4 header bits"))
        );
    }
}

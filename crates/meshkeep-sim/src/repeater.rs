//! A stock MeshCore repeater, as the spec's `docs/firmware-facts.md`
//! ("Repeaters", "Regions") describes it, checked against meshcore-dev at
//! commit a2921870 (`src/Mesh.cpp`, `src/helpers/SimpleMeshTables.h`,
//! `examples/simple_repeater/MyMesh.cpp`).
//!
//! What it does with a packet it decodes:
//!
//! - **Direct** (along a path): forwarded when the path's first hash is its
//!   own, it is not disabled and the packet is not in the seen table. It
//!   removes its hash from the front of the path and sends at the highest
//!   priority after a random delay. Regions, scopes and transport codes play
//!   no part. A direct packet with an empty path is forwarded by nobody.
//!   A zero-hop packet of a known type is still marked seen.
//!   Direct CONTROL packets with bit 0x80 in the first payload byte are never
//!   forwarded. TRACE is not modelled and is dropped.
//! - **Flood** of a known payload type (0 to 8, group text and data included,
//!   whether or not it holds the channel key): marked seen, then forwarded
//!   unless a limit stops it. Forwarding appends its hash (of the packet's own
//!   hash size) to the path and queues at priority equal to the new hop count
//!   after a random delay.
//! - **Never flooded**: `RAW_CUSTOM` (also not accepted unless direct),
//!   `MULTIPART`, `CONTROL`, `TRACE` and unknown payload types.
//!
//! Flood limits, in the order the firmware applies them: forwarding disabled;
//! hop count at or over `flood_max` (64), `flood_max_unscoped` (64, for plain
//! floods and scope-0 floods) or `flood_max_advert` (8, adverts); a scoped
//! flood whose region code matches none of its regions, or a plain flood when
//! the wildcard region denies floods; the path would exceed 64 bytes; loop
//! detection (default minimal: this node already in the path 4, 2 or 1 times
//! for 1, 2 or 3 byte hashes).
//!
//! The seen table holds the last 160 packet hashes (SHA-256 of payload type
//! and payload, first 8 bytes) in a ring. It is shared by flood and direct
//! packets and ignores the route, so a direct packet whose payload was
//! already seen is dropped.
//!
//! Not modelled: adverts and every request the repeater answers itself,
//! TRACE, ACK special cases, parent regions, and the receive-side score
//! delay.

use meshkeep_core::{
    Millis, PT_GRP_DATA, PT_RAW_CUSTOM, Path, RawPacket, Route, packet_hash, region_key,
    transport_code,
};

use crate::engine::{Rx, SimNode, Tx};
use crate::radio::RadioParams;
use crate::rng::SimRng;

/// Packet hashes the seen table holds (`MAX_PACKET_HASHES`, 128 + 32).
pub const SEEN_CAPACITY: usize = 160;
/// Longest path in bytes (`MAX_PATH_SIZE`).
pub const MAX_PATH_BYTES: usize = 64;

const PT_ADVERT: u8 = 0x04;
const PT_GRP_TXT: u8 = 0x05;
const PT_TRACE: u8 = 0x09;
const PT_CONTROL: u8 = 0x0B;
/// Payload types 0 to 8 are flooded by `routeRecvPacket`.
const LAST_FLOODED_TYPE: u8 = 0x08;

/// Loop detection level (`loop_detect`); stock repeaters default to minimal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoopDetect {
    Off,
    Minimal,
    Moderate,
    Strict,
}

impl LoopDetect {
    /// Most times this node may already be in the path, by hash size 1 to 3.
    fn max(self, hash_size: u8) -> Option<u8> {
        let table = match self {
            Self::Off => return None,
            Self::Minimal => [4, 2, 1],
            Self::Moderate => [2, 1, 1],
            Self::Strict => [1, 1, 1],
        };
        table.get(usize::from(hash_size).wrapping_sub(1)).copied()
    }
}

/// One configured region.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RegionCfg {
    pub key: [u8; 16],
    /// The region allows floods (the default for `region put`).
    pub allow_flood: bool,
}

impl RegionCfg {
    /// A region by name, as `region put <name>` makes it. The name must start
    /// with `#` and pass the firmware's name rules.
    pub fn named(name: &str) -> Self {
        Self {
            key: region_key(name).expect("a valid region name"),
            allow_flood: true,
        }
    }
}

/// A repeater's settings. [`RepeaterConfig::new`] gives the stock defaults.
#[derive(Clone, PartialEq, Debug)]
pub struct RepeaterConfig {
    /// The first three bytes of the repeater's public key; a path names it by
    /// the first 1, 2 or 3 of them.
    pub hash: [u8; 3],
    pub radio: RadioParams,
    pub regions: Vec<RegionCfg>,
    /// False models a repeater before firmware 1.10: no regions, scoped
    /// floods forward like any other.
    pub regions_supported: bool,
    /// Plain floods and scope-0 floods are allowed (the wildcard region).
    pub wildcard_allows_flood: bool,
    /// `disable_fwd`: forwards nothing.
    pub disable_fwd: bool,
    pub flood_max: u8,
    pub flood_max_unscoped: u8,
    pub flood_max_advert: u8,
    pub loop_detect: LoopDetect,
    /// Flood retransmit delay factor (`tx_delay_factor`).
    pub tx_delay_factor: f32,
    /// Direct retransmit delay factor (`direct_tx_delay_factor`).
    pub direct_tx_delay_factor: f32,
}

impl RepeaterConfig {
    pub fn new(hash: [u8; 3], radio: RadioParams) -> Self {
        Self {
            hash,
            radio,
            regions: Vec::new(),
            regions_supported: true,
            wildcard_allows_flood: true,
            disable_fwd: false,
            flood_max: 64,
            flood_max_unscoped: 64,
            flood_max_advert: 8,
            loop_detect: LoopDetect::Minimal,
            tx_delay_factor: 0.5,
            direct_tx_delay_factor: 0.3,
        }
    }

    pub fn with_region(mut self, name: &str) -> Self {
        self.regions.push(RegionCfg::named(name));
        self
    }
}

/// What the repeater did, for assertions.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RepeaterStats {
    pub flood_forwarded: u64,
    pub direct_forwarded: u64,
    /// Dropped because the packet hash was already in the seen table.
    pub seen_drops: u64,
    /// Scoped flood with no matching region, or a plain flood the wildcard
    /// denies.
    pub region_drops: u64,
    /// Stopped by a hop limit, the 64-byte path limit or loop detection.
    pub limit_drops: u64,
    /// Flood not forwarded for its type, or forwarding disabled.
    pub not_forwarded: u64,
}

/// The seen table: a ring of the last [`SEEN_CAPACITY`] packet hashes.
#[derive(Clone, Debug)]
pub struct SeenTable {
    ring: [Option<[u8; 8]>; SEEN_CAPACITY],
    next: usize,
}

impl Default for SeenTable {
    fn default() -> Self {
        Self {
            ring: [None; SEEN_CAPACITY],
            next: 0,
        }
    }
}

impl SeenTable {
    pub fn was_seen(&self, hash: &[u8; 8]) -> bool {
        self.ring.iter().any(|h| h.as_ref() == Some(hash))
    }

    /// Records a hash, overwriting the oldest entry once full. Like the
    /// firmware, it does not check for a duplicate first.
    pub fn mark_seen(&mut self, hash: [u8; 8]) {
        self.ring[self.next] = Some(hash);
        self.next = (self.next + 1) % SEEN_CAPACITY;
    }
}

/// A stock repeater node.
pub struct StockRepeater {
    cfg: RepeaterConfig,
    seen: SeenTable,
    stats: RepeaterStats,
}

impl StockRepeater {
    pub fn new(cfg: RepeaterConfig) -> Self {
        Self {
            cfg,
            seen: SeenTable::default(),
            stats: RepeaterStats::default(),
        }
    }

    pub fn stats(&self) -> RepeaterStats {
        self.stats
    }

    pub fn seen(&self) -> &SeenTable {
        &self.seen
    }

    pub fn config(&self) -> &RepeaterConfig {
        &self.cfg
    }

    fn seen_hash(pkt: &RawPacket) -> [u8; 8] {
        packet_hash(pkt.payload_type, &pkt.payload).0
    }

    /// Does the path start with this repeater's hash?
    fn names_me(&self, path: &Path) -> bool {
        let hs = usize::from(path.hash_size());
        path.bytes().get(..hs) == Some(&self.cfg.hash[..hs])
    }

    /// `getRetransmitDelay` and `getDirectRetransmitDelay`: a uniform draw
    /// from `0..=5t`, with `t` the estimated airtime times the factor.
    fn delay(&self, pkt: &RawPacket, factor: f32, rng: &mut SimRng) -> Millis {
        let len = pkt.path.bytes().len() + pkt.payload.len() + 2;
        let t = (self.cfg.radio.est_airtime_ms(len) as f32 * factor) as u64;
        rng.below(5 * t + 1)
    }

    fn encode(pkt: &RawPacket, keep_empty_hash_size: bool) -> Option<Vec<u8>> {
        let mut raw = pkt.encode().ok()?.to_vec();
        if keep_empty_hash_size && pkt.route == Route::Direct && pkt.path.hops() == 0 {
            // The firmware keeps the hash size bits when it removes the last
            // hop; the core encoder writes 0x00 for a zero-hop packet.
            raw[1] = pkt.path.path_len_byte();
        }
        Some(raw)
    }

    fn on_direct(&mut self, pkt: RawPacket, rng: &mut SimRng) -> Vec<Tx> {
        if pkt.payload_type == PT_TRACE {
            return Vec::new();
        }
        if pkt.payload_type == PT_CONTROL && pkt.payload.first().is_some_and(|b| b & 0x80 != 0) {
            return Vec::new();
        }
        if pkt.path.hops() == 0 {
            // Upstream's direct branch needs a non-empty path, so a zero-hop
            // packet falls through to the payload switch, which marks the
            // types it knows as seen (`Mesh.cpp` L225-248, L292-295).
            let known = pkt.payload_type <= LAST_FLOODED_TYPE || pkt.payload_type == PT_RAW_CUSTOM;
            let short =
                matches!(pkt.payload_type, PT_GRP_TXT | PT_GRP_DATA) && pkt.payload.len() <= 3;
            if known && !short {
                let hash = Self::seen_hash(&pkt);
                if !self.seen.was_seen(&hash) {
                    self.seen.mark_seen(hash);
                }
            }
            return Vec::new();
        }
        if !self.names_me(&pkt.path) || self.cfg.disable_fwd {
            return Vec::new();
        }
        let hash = Self::seen_hash(&pkt);
        if self.seen.was_seen(&hash) {
            self.stats.seen_drops += 1;
            return Vec::new();
        }
        self.seen.mark_seen(hash);
        let delay = self.delay(&pkt, self.cfg.direct_tx_delay_factor, rng);
        let hs = usize::from(pkt.path.hash_size());
        let rest = &pkt.path.bytes()[hs..];
        let len = ((pkt.path.hash_size() - 1) << 6) | (pkt.path.hops() as u8 - 1);
        let Ok(path) = Path::from_wire(len, rest) else {
            return Vec::new();
        };
        let out = RawPacket { path, ..pkt };
        let Some(raw) = Self::encode(&out, true) else {
            return Vec::new();
        };
        self.stats.direct_forwarded += 1;
        vec![Tx::new(raw, 0).delayed(delay)]
    }

    /// The region check of `MyMesh::onRecvPacket`: true when the packet's
    /// scope is allowed to flood here.
    fn region_allows(&self, pkt: &RawPacket) -> bool {
        if !self.cfg.regions_supported {
            return true;
        }
        match pkt.route {
            Route::Flood => self.cfg.wildcard_allows_flood,
            Route::ScopedFlood { codes } if codes[0] == 0 => self.cfg.wildcard_allows_flood,
            Route::ScopedFlood { codes } => self.cfg.regions.iter().any(|r| {
                r.allow_flood && transport_code(&r.key, pkt.payload_type, &pkt.payload) == codes[0]
            }),
            Route::Direct => false,
        }
    }

    fn hop_limit_exceeded(&self, pkt: &RawPacket) -> bool {
        let hops = pkt.path.hops();
        let c = &self.cfg;
        if hops >= usize::from(c.flood_max) {
            return true;
        }
        let unscoped = match pkt.route {
            Route::Flood => true,
            Route::ScopedFlood { codes } => codes[0] == 0,
            Route::Direct => false,
        };
        if unscoped && hops >= usize::from(c.flood_max_unscoped) {
            return true;
        }
        pkt.payload_type == PT_ADVERT && hops >= usize::from(c.flood_max_advert)
    }

    fn looped(&self, pkt: &RawPacket) -> bool {
        let hs = pkt.path.hash_size();
        let Some(max) = self.cfg.loop_detect.max(hs) else {
            return false;
        };
        let n = pkt
            .path
            .bytes()
            .chunks(usize::from(hs))
            .filter(|h| **h == self.cfg.hash[..usize::from(hs)])
            .count();
        n >= usize::from(max)
    }

    fn on_flood(&mut self, pkt: RawPacket, rng: &mut SimRng) -> Vec<Tx> {
        let known = pkt.payload_type <= LAST_FLOODED_TYPE && pkt.payload_type != PT_TRACE;
        if !known {
            // RAW_CUSTOM, MULTIPART, CONTROL, TRACE and unknown types.
            self.stats.not_forwarded += 1;
            return Vec::new();
        }
        if matches!(pkt.payload_type, PT_GRP_TXT | PT_GRP_DATA) && pkt.payload.len() <= 3 {
            return Vec::new(); // incomplete
        }
        let hash = Self::seen_hash(&pkt);
        if self.seen.was_seen(&hash) {
            self.stats.seen_drops += 1;
            return Vec::new();
        }
        self.seen.mark_seen(hash);

        if self.cfg.disable_fwd {
            self.stats.not_forwarded += 1;
            return Vec::new();
        }
        if self.hop_limit_exceeded(&pkt) {
            self.stats.limit_drops += 1;
            return Vec::new();
        }
        if !self.region_allows(&pkt) {
            self.stats.region_drops += 1;
            return Vec::new();
        }
        if self.looped(&pkt) {
            self.stats.limit_drops += 1;
            return Vec::new();
        }
        let hs = usize::from(pkt.path.hash_size());
        let n = pkt.path.hops();
        if (n + 1) * hs > MAX_PATH_BYTES {
            self.stats.limit_drops += 1;
            return Vec::new();
        }
        let mut bytes = pkt.path.bytes().to_vec();
        bytes.extend_from_slice(&self.cfg.hash[..hs]);
        let len = ((pkt.path.hash_size() - 1) << 6) | (n as u8 + 1);
        let Ok(path) = Path::from_wire(len, &bytes) else {
            return Vec::new();
        };
        let out = RawPacket { path, ..pkt };
        let delay = self.delay(&out, self.cfg.tx_delay_factor, rng);
        let Some(raw) = Self::encode(&out, false) else {
            return Vec::new();
        };
        self.stats.flood_forwarded += 1;
        vec![Tx::new(raw, (n + 1) as u8).delayed(delay)]
    }
}

impl SimNode for StockRepeater {
    fn on_receive(&mut self, _now: Millis, rx: &Rx<'_>, rng: &mut SimRng) -> Vec<Tx> {
        let Ok(pkt) = RawPacket::decode(rx.raw) else {
            return Vec::new();
        };
        match pkt.route {
            Route::Direct => self.on_direct(pkt, rng),
            Route::Flood | Route::ScopedFlood { .. } => self.on_flood(pkt, rng),
        }
    }

    fn on_timer(&mut self, _now: Millis, _rng: &mut SimRng) -> Vec<Tx> {
        Vec::new()
    }

    fn next_deadline(&self) -> Option<Millis> {
        None
    }
}

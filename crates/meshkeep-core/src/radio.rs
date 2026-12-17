//! Radio timing: time on air and the waits built on it (meshkeep-spec
//! `docs/state-machines.md`, "Sharing the channel").
//!
//! A stock companion sends a packet the moment it is handed one and the
//! channel sounds clear, and carrier sense is blind for the first symbols of
//! a transmission. So a node that answers the instant it hears a packet
//! collides with whatever the sender transmits next, and a repeater on a path
//! cannot forward one packet while the next arrives. The waits here keep the
//! machines out of both.

use crate::time::Millis;

/// `TURNAROUND`: after the end of any packet heard, a node hands nothing to
/// its radio for this long, so carrier sense can hear a packet sent straight
/// after it. Longer than the preamble of every stock setting with symbols of
/// 4.1 ms or less (148.5 ms at UK/EU Narrow).
pub const TURNAROUND: Millis = 200;

/// `BURST_GAP`: the least gap a depot leaves after each packet it sends,
/// twice `TURNAROUND`, so a node waiting out its turnaround gets in first.
pub const BURST_GAP: Millis = 2 * TURNAROUND;

/// LoRa modulation settings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RadioParams {
    /// Spreading factor, 5 to 12.
    pub sf: u8,
    /// Bandwidth in Hz.
    pub bw_hz: u32,
    /// Coding rate denominator, 5 to 8 (4/5 to 4/8).
    pub cr: u8,
    /// Preamble symbols. The firmware uses 32 at SF8 and below, 16 above.
    pub preamble: u8,
}

impl RadioParams {
    /// UK/EU Narrow: 62.5 kHz, SF8, CR 4/8, 32-symbol preamble.
    pub const UK_NARROW: Self = Self {
        sf: 8,
        bw_hz: 62_500,
        cr: 8,
        preamble: 32,
    };

    /// The settings a companion reports at `app_start`: spreading factor,
    /// bandwidth in Hz and coding rate (5 to 8). The preamble follows the
    /// firmware: 32 symbols at SF8 and below, 16 above
    /// (`RadioLibWrappers.h` `preambleLengthForSF`).
    pub fn from_companion(sf: u8, bw_hz: u32, cr: u8) -> Self {
        Self {
            sf,
            bw_hz,
            cr,
            preamble: if sf <= 8 { 32 } else { 16 },
        }
    }

    /// Time on air for `len` raw bytes, in microseconds (SX126x, explicit
    /// header, CRC on; meshkeep-spec `docs/airtime.md`).
    pub fn airtime_us(&self, len: usize) -> u64 {
        let sf = u64::from(self.sf.clamp(5, 12));
        let bw = u64::from(self.bw_hz.max(1));
        let tsym_ns = (1_000_000_000u64 << sf) / bw;
        // Low data rate optimisation is on when a symbol lasts 16 ms or more.
        let de = if tsym_ns >= 16_000_000 { 2 } else { 0 };
        let pre_ns = (4 * u64::from(self.preamble) + 17) * tsym_ns / 4;
        let num = (8 * len as u64 + 28 + 16).saturating_sub(4 * sf);
        let blocks = num.div_ceil(4 * (sf - de));
        let npay = 8 + blocks * u64::from(self.cr.clamp(5, 8));
        (pre_ns + npay * tsym_ns + 500) / 1000
    }

    /// Time on air rounded up to whole milliseconds.
    pub fn airtime_ms(&self, len: usize) -> Millis {
        self.airtime_us(len).div_ceil(1000)
    }

    /// The longest a stock repeater takes to pass on a direct packet of `len`
    /// raw bytes, from the end of hearing it to the end of sending it: its
    /// random delay of up to 1.5 airtimes (`getDirectRetransmitDelay`, factor
    /// 0.3, five steps), then the airtime.
    pub fn forward_ms(&self, len: usize) -> Millis {
        let t = self.airtime_ms(len);
        t + t * 3 / 2
    }

    /// How long a depot waits after handing over a packet of `len` raw bytes
    /// along `hops` repeaters before it hands over the next: the packet's
    /// airtime, then the time for the first two repeaters to pass it on (the
    /// second is heard by the first, so it would spoil the next packet
    /// there), and never less than `BURST_GAP`.
    pub fn burst_spacing_ms(&self, len: usize, hops: usize) -> Millis {
        let fwd = self.forward_ms(len) * hops.min(2) as Millis;
        self.airtime_ms(len) + fwd.max(BURST_GAP)
    }
}

impl Default for RadioParams {
    fn default() -> Self {
        Self::UK_NARROW
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_airtime_doc() {
        let r = RadioParams::UK_NARROW;
        // docs/airtime.md: 53 bytes 0.64 s, 85 bytes 0.90 s, 149 bytes
        // 1.43 s, 250 bytes 2.25 s.
        for (len, ms) in [(53usize, 640u64), (85, 900), (149, 1430), (250, 2250)] {
            assert!(r.airtime_ms(len).abs_diff(ms) <= 5, "{len}");
        }
    }

    #[test]
    fn turnaround_outlasts_the_preamble() {
        // 36.25 symbols of 4.096 ms: 148.5 ms.
        let r = RadioParams::UK_NARROW;
        let preamble_us =
            (4 * u64::from(r.preamble) + 17) * (1_000_000u64 << r.sf) / u64::from(r.bw_hz) / 4;
        assert_eq!(preamble_us, 148_480);
        assert!(TURNAROUND * 1000 > preamble_us);
    }

    #[test]
    fn companion_settings_take_the_firmware_preamble() {
        assert_eq!(
            RadioParams::from_companion(8, 62_500, 8),
            RadioParams::UK_NARROW
        );
        assert_eq!(RadioParams::from_companion(9, 125_000, 5).preamble, 16);
    }

    #[test]
    fn spacing_by_hops() {
        let r = RadioParams::UK_NARROW;
        let t = r.airtime_ms(100);
        assert_eq!(r.burst_spacing_ms(100, 0), t + BURST_GAP);
        assert_eq!(r.burst_spacing_ms(100, 1), t + r.forward_ms(100));
        assert_eq!(r.burst_spacing_ms(100, 2), t + 2 * r.forward_ms(100));
        assert_eq!(r.burst_spacing_ms(100, 5), r.burst_spacing_ms(100, 2));
    }
}

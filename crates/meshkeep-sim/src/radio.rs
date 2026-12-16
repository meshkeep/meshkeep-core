//! Radio parameters and time on air.
//!
//! The airtime formula is the bench harness one from the spec's
//! `docs/airtime.md` (SX126x, explicit header, CRC on):
//!
//! ```text
//! Tsym = 2^SF / BW
//! Tpre = (preamble + 4.25) Tsym
//! Npay = 8 + max(ceil((8L - 4 SF + 28 + 16) / (4 (SF - 2 DE))) (CR + 4), 0)
//! T(L) = Tpre + Npay Tsym
//! ```

use meshkeep_core::Millis;

/// LoRa modulation settings shared by every node in a scenario.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct RadioParams {
    /// Spreading factor, 5 to 12.
    pub sf: u32,
    /// Bandwidth in Hz.
    pub bw_hz: u32,
    /// Coding rate denominator, 5 to 8 (4/5 to 4/8).
    pub cr: u32,
    /// Preamble symbols. The firmware uses 32 at SF8 and below, 16 above.
    pub preamble: u32,
}

impl RadioParams {
    /// UK/EU Narrow: 869.618 MHz, 62.5 kHz, SF8, CR 4/8, 32-symbol preamble.
    pub const UK_NARROW: Self = Self {
        sf: 8,
        bw_hz: 62_500,
        cr: 8,
        preamble: 32,
    };

    /// Time on air for `len` raw bytes, in microseconds.
    pub fn airtime_us(&self, len: usize) -> u64 {
        let sf = f64::from(self.sf);
        let tsym_us = (2f64.powi(self.sf as i32) / f64::from(self.bw_hz)) * 1e6;
        // Low data rate optimisation is on when a symbol lasts 16 ms or more.
        let de = if tsym_us >= 16_000.0 { 2.0 } else { 0.0 };
        let tpre = (f64::from(self.preamble) + 4.25) * tsym_us;
        let num = 8.0 * len as f64 - 4.0 * sf + 28.0 + 16.0;
        let den = 4.0 * (sf - de);
        let blocks = (num / den).ceil().max(0.0);
        let npay = 8.0 + blocks * f64::from(self.cr);
        (tpre + npay * tsym_us).round() as u64
    }

    /// Time on air rounded up to whole milliseconds: how long the channel is
    /// held.
    pub fn airtime_ms(&self, len: usize) -> Millis {
        self.airtime_us(len).div_ceil(1000)
    }

    /// The firmware's estimate, truncated to whole milliseconds
    /// (`getEstAirtimeFor`), used for its own delays and budget.
    pub fn est_airtime_ms(&self, len: usize) -> Millis {
        self.airtime_us(len) / 1000
    }
}

impl Default for RadioParams {
    fn default() -> Self {
        Self::UK_NARROW
    }
}

/// One directed link: what node B hears of node A's transmissions.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LinkCfg {
    /// Probability that a packet sent over this link is not heard at all,
    /// 0.0 to 1.0. A lost packet leaves no signal at the receiver: it causes
    /// no collision and is not sensed as a busy channel.
    pub loss: f64,
    /// SNR reported to the receiver, in quarter dB.
    pub snr_x4: i8,
    /// RSSI reported to the receiver, dBm.
    pub rssi: i8,
}

impl LinkCfg {
    /// A link that loses `loss` of packets, with a typical good signal.
    pub fn lossy(loss: f64) -> Self {
        Self {
            loss,
            snr_x4: 40,
            rssi: -90,
        }
    }

    /// A link that never loses a packet.
    pub fn perfect() -> Self {
        Self::lossy(0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_airtime_doc() {
        let r = RadioParams::UK_NARROW;
        // docs/airtime.md: 53 bytes 0.64 s, 85 bytes 0.90 s, 149 bytes 1.43 s,
        // 250 bytes 2.25 s.
        let secs = |l| r.airtime_us(l) as f64 / 1e6;
        assert!((secs(53) - 0.64).abs() < 0.005, "{}", secs(53));
        assert!((secs(85) - 0.90).abs() < 0.005, "{}", secs(85));
        assert!((secs(149) - 1.43).abs() < 0.005, "{}", secs(149));
        assert!((secs(250) - 2.25).abs() < 0.005, "{}", secs(250));
    }

    #[test]
    fn whole_ms_rounds_up_and_estimate_truncates() {
        let r = RadioParams::UK_NARROW;
        let us = r.airtime_us(149);
        assert_eq!(r.airtime_ms(149), us.div_ceil(1000));
        assert_eq!(r.est_airtime_ms(149), us / 1000);
    }

    #[test]
    fn the_core_estimates_the_same_airtime() {
        // The depot spaces its packets by the core's integer estimate.
        let core = meshkeep_core::radio::RadioParams::UK_NARROW;
        let sim = RadioParams::UK_NARROW;
        for len in 2..=255 {
            assert_eq!(core.airtime_us(len), sim.airtime_us(len), "{len}");
        }
    }

    #[test]
    fn longer_packets_take_longer() {
        let r = RadioParams::UK_NARROW;
        assert!(r.airtime_ms(100) < r.airtime_ms(200));
    }
}

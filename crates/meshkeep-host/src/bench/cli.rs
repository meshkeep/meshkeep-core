//! Serial CLI nodes for the bench: a repeater build (stock or Meshkeep depot) answers text lines,
//! not the companion protocol.
//!
//! A repeater's CLI echoes what it is sent, then prints `  -> <reply>` (meshkeep-firmware
//! `meshkeep/depot/main.cpp`, upstream `examples/simple_repeater/main.cpp`). A multi-line reply
//! (`neighbors`) follows the first line without the arrow. A node is reached on a serial path or,
//! for a board on another host, a `host:port` line bridge (see `meshkeep/COMPAT.md`).
//!
//! The guard is the same as for companions: before it passes, only commands that read; once armed,
//! only `advert` and `advert.zerohop` transmit. Everything else, `set`, `tempradio`, `reboot`,
//! `erase`, never reaches a radio.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use meshkeep_companion::{Clock, SelfInfo};

/// A line pipe to a repeater CLI.
pub trait CliLink: Send {
    /// Writes `line` and the end-of-line the firmware waits for.
    fn send_line(&mut self, line: &str) -> impl Future<Output = io::Result<()>> + Send;
    /// The next line, without its end of line. Cancel-safe.
    fn recv_line(&mut self) -> impl Future<Output = io::Result<String>> + Send;
}

/// Lines over any byte stream (serial or TCP). Bytes read are kept, so a cancelled `recv_line`
/// loses nothing.
pub struct LineLink<S> {
    io: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> LineLink<S> {
    pub fn new(io: S) -> Self {
        LineLink {
            io,
            buf: Vec::new(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> CliLink for LineLink<S> {
    async fn send_line(&mut self, line: &str) -> io::Result<()> {
        // The firmware ends a line on '\r'.
        let mut b = line.as_bytes().to_vec();
        b.push(b'\r');
        self.io.write_all(&b).await?;
        self.io.flush().await
    }

    async fn recv_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(p) = self.buf.iter().position(|&c| c == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=p).collect();
                let text = String::from_utf8_lossy(&line[..line.len() - 1]);
                return Ok(text.trim_end_matches('\r').to_string());
            }
            let mut chunk = [0u8; 256];
            let n = self.io.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "CLI closed"));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Deadline for the reply to one CLI line, on the injected clock.
pub const CLI_TIMEOUT_MS: u64 = 5_000;
/// Quiet time that ends the drain of stale output after connecting (a reset board prints its
/// boot lines).
pub const CLI_QUIET_MS: u64 = 3_000;
/// Quiet time that ends a multi-line reply.
pub const CLI_TAIL_MS: u64 = 300;
/// Longest reply the firmware builds (`char reply[160]`).
const MAX_LINES: usize = 64;

/// Whether a CLI line may reach a radio. Reads always; `advert` and `advert.zerohop` only once the
/// guard has passed. Matches the whole trimmed line, so nothing with arguments or a prefix gets
/// through.
pub fn cli_allowed(line: &str, armed: bool) -> bool {
    match line {
        "get radio" | "get tx" | "get repeat" | "get public.key" | "get name" | "ver"
        | "neighbors" | "stats-packets" | "stats-radio" => true,
        "advert" | "advert.zerohop" => armed,
        _ => false,
    }
}

/// What `get radio` and `get tx` said.
#[derive(Clone, Debug, PartialEq)]
pub struct CliRadio {
    pub freq_mhz: f64,
    pub bw_khz: f64,
    pub sf: u8,
    pub cr: u8,
    pub tx_dbm: i8,
}

impl CliRadio {
    /// `> 869.462,62.500,8,8` and `> -9`.
    pub fn parse(radio: &str, tx: &str) -> Result<Self, String> {
        let body = |s: &str| {
            s.trim()
                .strip_prefix('>')
                .map(|b| b.trim().to_string())
                .ok_or_else(|| format!("unexpected reply {s:?}"))
        };
        let r = body(radio)?;
        let parts: Vec<&str> = r.split(',').collect();
        let [f, b, sf, cr] = parts[..] else {
            return Err(format!("get radio: {radio:?}"));
        };
        let bad = |what: &str| format!("get radio: bad {what} in {radio:?}");
        Ok(CliRadio {
            freq_mhz: f.trim().parse().map_err(|_| bad("frequency"))?,
            bw_khz: b.trim().parse().map_err(|_| bad("bandwidth"))?,
            sf: sf.trim().parse().map_err(|_| bad("SF"))?,
            cr: cr.trim().parse().map_err(|_| bad("CR"))?,
            tx_dbm: body(tx)?.parse().map_err(|_| format!("get tx: {tx:?}"))?,
        })
    }

    /// The same numbers as a companion would report them, so one guard covers both kinds.
    pub fn as_self_info(&self, name: &str, public_key: [u8; 32]) -> SelfInfo {
        SelfInfo {
            adv_type: 2,
            tx_power_dbm: self.tx_dbm,
            max_tx_power_dbm: self.tx_dbm,
            public_key,
            lat_micro: 0,
            lon_micro: 0,
            multi_acks: 0,
            advert_loc_policy: 0,
            telemetry_modes: 0,
            manual_add_contacts: 0,
            freq_khz: (self.freq_mhz * 1000.0).round() as u32,
            bw_hz: (self.bw_khz * 1000.0).round() as u32,
            sf: self.sf,
            cr: self.cr,
            name: name.to_string(),
        }
    }
}

/// What the harness reads from a CLI node when it connects.
#[derive(Clone, Debug)]
pub struct CliReport {
    pub radio: CliRadio,
    pub repeat: bool,
    pub public_key: [u8; 32],
    pub ver: String,
    pub name: String,
}

impl CliReport {
    pub fn me(&self) -> SelfInfo {
        self.radio.as_self_info(&self.name, self.public_key)
    }
}

/// Parses `> <hex>` into a public key.
pub fn parse_public_key(reply: &str) -> Result<[u8; 32], String> {
    let h = reply
        .trim()
        .strip_prefix('>')
        .map(str::trim)
        .ok_or_else(|| format!("get public.key: {reply:?}"))?;
    if h.len() != 64 {
        return Err(format!("get public.key: {} hex digits", h.len()));
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16)
            .map_err(|_| format!("get public.key: {reply:?}"))?;
    }
    Ok(k)
}

/// Sends one line and returns its reply (the text after `-> `, plus any following lines joined
/// with `\n`). Stale output is drained first. Deadlines are on `clock`.
pub async fn exchange<L: CliLink, C: Clock>(
    link: &mut L,
    clock: &C,
    line: &str,
) -> io::Result<String> {
    drain(link, clock, 100).await?;
    link.send_line(line).await?;
    let first = loop {
        let l = tokio::select! {
            biased;
            l = link.recv_line() => l?,
            _ = clock.sleep_ms(CLI_TIMEOUT_MS) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no reply to {line:?}")));
            }
        };
        if let Some(r) = l.trim_start().strip_prefix("-> ") {
            break r.to_string();
        }
    };
    let mut out = first;
    for _ in 0..MAX_LINES {
        let l = tokio::select! {
            biased;
            l = link.recv_line() => l?,
            _ = clock.sleep_ms(CLI_TAIL_MS) => break,
        };
        out.push('\n');
        out.push_str(&l);
    }
    Ok(out)
}

/// Reads and drops lines until none arrives for `quiet_ms`.
pub async fn drain<L: CliLink, C: Clock>(link: &mut L, clock: &C, quiet_ms: u64) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            l = link.recv_line() => { l?; }
            _ = clock.sleep_ms(quiet_ms) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reads_and_the_two_adverts_pass() {
        for l in [
            "get radio",
            "get tx",
            "get repeat",
            "get public.key",
            "ver",
            "neighbors",
            "stats-packets",
            "stats-radio",
        ] {
            assert!(cli_allowed(l, false), "{l}");
            assert!(cli_allowed(l, true), "{l}");
        }
        for l in ["advert", "advert.zerohop"] {
            assert!(!cli_allowed(l, false), "{l}");
            assert!(cli_allowed(l, true), "{l}");
        }
        for l in [
            "set tx 22",
            "set repeat on",
            "set radio 869.618,62.5,8,8",
            "tempradio 869.6 62.5 8 8 10",
            "reboot",
            "erase",
            "advert ",
            " advert",
            "advert.zerohop x",
            "get prv.key",
            "start ota",
            "discover.neighbors",
            "",
        ] {
            assert!(!cli_allowed(l, true), "{l:?}");
        }
    }

    #[test]
    fn radio_replies_parse() {
        let r = CliRadio::parse("> 869.462,62.500,8,8", "> -9").unwrap();
        assert_eq!(r.as_self_info("n", [0; 32]).freq_khz, 869_462);
        assert_eq!(r.as_self_info("n", [0; 32]).bw_hz, 62_500);
        assert_eq!(r.tx_dbm, -9);
        assert!(CliRadio::parse("unknown config", "> -9").is_err());
        assert!(CliRadio::parse("> 869.462,62.5,8", "> -9").is_err());
        assert!(CliRadio::parse("> 869.462,62.5,8,8", "ERR").is_err());
    }

    #[test]
    fn public_key_parses() {
        let hex: String = (0..32).map(|i| format!("{:02x}", i)).collect();
        let k = parse_public_key(&format!("> {hex}")).unwrap();
        assert_eq!(k[31], 31);
        assert!(parse_public_key("> 00").is_err());
    }
}

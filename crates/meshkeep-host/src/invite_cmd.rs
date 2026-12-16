//! `mkhost invite create` and `mkhost invite reissue`: make the event invite
//! and add depots to it.
//!
//! An invite holds the channel secret. It goes to stdout and to a file written
//! with mode 0600, and nowhere else: nothing here logs it.

use std::fs;
use std::io::Write;

use meshkeep_core::invite::Invite;
use meshkeep_core::keys::ChannelSecret;
use meshkeep_core::types::DepotId;
use rand_core::RngCore;

use crate::depot_cmd::{CmdError, OsRng};

const MAX_NAME: usize = 32;

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` as unix seconds at 00:00:00 UTC.
pub fn parse_date(s: &str) -> Result<u32, CmdError> {
    let bad = || CmdError::Usage(format!("{s:?} is not a date, use YYYY-MM-DD"));
    let mut it = s.split('-');
    let (y, m, d) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(y), Some(m), Some(d), None) if y.len() == 4 && m.len() == 2 && d.len() == 2 => (
            y.parse::<i64>().map_err(|_| bad())?,
            m.parse::<i64>().map_err(|_| bad())?,
            d.parse::<i64>().map_err(|_| bad())?,
        ),
        _ => return Err(bad()),
    };
    if !(1..=12).contains(&m) {
        return Err(bad());
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=dim).contains(&d) {
        return Err(bad());
    }
    u32::try_from(days_from_civil(y, m, d) * 86_400).map_err(|_| bad())
}

/// What `invite create` needs. The window is whole days in UTC: from the start
/// of `from` to the last second of `until`.
pub struct CreateArgs<'a> {
    pub event: &'a str,
    pub from: &'a str,
    pub until: &'a str,
    pub espnow_channel: Option<u8>,
}

/// A new invite: random secret, version 1, no depots, no region.
pub fn create(a: &CreateArgs, rng: &mut impl RngCore) -> Result<Invite, CmdError> {
    if a.event.is_empty() || a.event.len() > MAX_NAME || !a.event.is_ascii() {
        return Err(CmdError::Usage(format!(
            "event name must be 1 to {MAX_NAME} ASCII characters"
        )));
    }
    let valid_from = parse_date(a.from)?;
    let valid_until = parse_date(a.until)?
        .checked_add(86_399)
        .ok_or_else(|| CmdError::Usage("--until is out of range".into()))?;
    if valid_until < valid_from {
        return Err(CmdError::Usage("--until is before --from".into()));
    }
    meshkeep_core::invite::validate_espnow_channel(a.espnow_channel)
        .map_err(|_| CmdError::Usage("--espnow-channel must be 1 to 13".into()))?;
    let mut secret = [0u8; 16];
    rng.fill_bytes(&mut secret);
    let mut event_name = heapless::String::new();
    event_name
        .push_str(a.event)
        .map_err(|_| CmdError::Usage("event name is too long".into()))?;
    Ok(Invite {
        version: 1,
        secret: ChannelSecret(secret),
        valid_from,
        valid_until,
        depots: heapless::Vec::new(),
        region: heapless::String::new(),
        event_name,
        espnow_channel: a.espnow_channel,
    })
}

/// The invite with one more depot and the next version.
pub fn reissue(invite_text: &str, depot_hex: &str) -> Result<Invite, CmdError> {
    let invite = Invite::from_text(invite_text)
        .map_err(|_| CmdError::Config("invite is not valid".into()))?;
    let id = parse_depot_id(depot_hex)?;
    invite.with_depot(id).map_err(|e| match e {
        meshkeep_core::Error::TooLong => CmdError::Usage("invite already lists 8 depots".into()),
        _ => CmdError::Usage("depot is already in the invite".into()),
    })
}

fn parse_depot_id(s: &str) -> Result<DepotId, CmdError> {
    let bad = || CmdError::Usage("depot ID is 8 hex digits".into());
    if s.len() != 8 || !s.is_ascii() {
        return Err(bad());
    }
    let mut id = [0u8; 4];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(DepotId(id))
}

/// The QR code as ASCII, two columns per module, with a quiet zone.
pub fn qr_text(text: &str) -> Result<String, CmdError> {
    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|_| CmdError::Config("invite is too long for a QR code".into()))?;
    Ok(code
        .render::<char>()
        .module_dimensions(2, 1)
        .dark_color(' ')
        .light_color('#')
        .build())
}

/// The QR code as an SVG document, dark modules on white.
pub fn qr_svg(text: &str) -> Result<String, CmdError> {
    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|_| CmdError::Config("invite is too long for a QR code".into()))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(400, 400)
        .build())
}

/// The text printed to stdout: the invite string, then the QR code.
pub fn render(invite: &Invite) -> Result<String, CmdError> {
    let text = invite.to_text();
    Ok(format!("{text}\n\n{}\n", qr_text(&text)?))
}

fn write_private(path: &str, text: &str, overwrite: bool) -> Result<(), CmdError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if !overwrite && fs::symlink_metadata(path).is_ok() {
        return Err(CmdError::Usage(format!("{path} exists, use another --out")));
    }
    let tmp = format!("{path}.tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    if overwrite {
        fs::rename(&tmp, path)?;
    } else {
        // hard_link fails if the path appeared meanwhile, so nothing is replaced.
        let r = fs::hard_link(&tmp, path);
        let _ = fs::remove_file(&tmp);
        r.map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                CmdError::Usage(format!("{path} exists, use another --out"))
            }
            _ => CmdError::Io(e),
        })?;
    }
    Ok(())
}

/// Rejects any `--flag` not in `known`.
fn check_flags(args: &[String], known: &[&str]) -> Result<(), CmdError> {
    for a in args {
        if a.starts_with("--") && !known.contains(&a.as_str()) {
            return Err(CmdError::Usage(format!("unknown option {a}")));
        }
    }
    Ok(())
}

fn flag_values(args: &[String], names: &[&str]) -> Vec<String> {
    args.windows(2)
        .filter(|w| names.contains(&w[0].as_str()) && !w[1].starts_with("--"))
        .map(|w| w[1].clone())
        .collect()
}

fn opt_flag(args: &[String], names: &[&str]) -> Result<Option<String>, CmdError> {
    let mut v = flag_values(args, names);
    match v.len() {
        0 => Ok(None),
        1 => Ok(Some(v.remove(0))),
        _ => Err(CmdError::Usage(format!("{} given twice", names[0]))),
    }
}

fn need_flag(args: &[String], names: &[&str]) -> Result<String, CmdError> {
    opt_flag(args, names)?.ok_or_else(|| CmdError::Usage(format!("missing {}", names[0])))
}

/// `mkhost invite create|reissue ...`
pub fn cmd_invite(args: &[String]) -> Result<(), CmdError> {
    match args.first().map(String::as_str) {
        Some("create") => {
            let a = &args[1..];
            check_flags(
                a,
                &["--event", "--from", "--until", "--espnow-channel", "--out", "--qr-svg"],
            )?;
            let event = need_flag(a, &["--event"])?;
            let from = need_flag(a, &["--from"])?;
            let until = need_flag(a, &["--until"])?;
            let espnow_channel = match opt_flag(a, &["--espnow-channel"])? {
                Some(c) => Some(c.parse::<u8>().map_err(|_| {
                    CmdError::Usage("--espnow-channel must be 1 to 13".into())
                })?),
                None => None,
            };
            let invite = create(
                &CreateArgs {
                    event: &event,
                    from: &from,
                    until: &until,
                    espnow_channel,
                },
                &mut OsRng::new()?,
            )?;
            finish(&invite, opt_flag(a, &["--out"])?, opt_flag(a, &["--qr-svg"])?, false)
        }
        Some("reissue") => {
            let a = &args[1..];
            check_flags(a, &["--in", "--add-depot", "--depot", "--out", "--qr-svg"])?;
            let inp = need_flag(a, &["--in"])?;
            let depot = need_flag(a, &["--add-depot", "--depot"])?;
            let invite = reissue(&fs::read_to_string(&inp)?, &depot)?;
            finish(&invite, opt_flag(a, &["--out"])?, opt_flag(a, &["--qr-svg"])?, true)
        }
        _ => Err(CmdError::Usage(
            "usage: mkhost invite create --event <name> --from <YYYY-MM-DD> --until <YYYY-MM-DD> [--espnow-channel <1-13>] [--out <file>] [--qr-svg <file>]\n       mkhost invite reissue --in <file> --add-depot <id> [--out <file>] [--qr-svg <file>]"
                .into(),
        )),
    }
}

fn finish(
    invite: &Invite,
    out: Option<String>,
    svg: Option<String>,
    overwrite: bool,
) -> Result<(), CmdError> {
    let text = invite.to_text();
    if let Some(path) = &out {
        write_private(path, &format!("{text}\n"), overwrite)?;
    }
    if let Some(path) = &svg {
        write_private(path, &qr_svg(&text)?, true)?;
    }
    print!("{}", render(invite)?);
    if out.is_some() {
        eprintln!("mkhost: invite version {} written", invite.version);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed-seed generator. The seed is fixed and must not change.
    struct TestRng(u32);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.0 = x;
            x
        }
        fn next_u64(&mut self) -> u64 {
            (u64::from(self.next_u32()) << 32) | u64::from(self.next_u32())
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for c in dest.chunks_mut(4) {
                let w = self.next_u32().to_le_bytes();
                c.copy_from_slice(&w[..c.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    fn args(esp: Option<u8>) -> CreateArgs<'static> {
        CreateArgs {
            event: "Field test",
            from: "2027-03-06",
            until: "2027-03-07",
            espnow_channel: esp,
        }
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date("1970-01-01").unwrap(), 0);
        assert_eq!(parse_date("2000-03-01").unwrap(), 951_868_800);
        assert_eq!(parse_date("2024-02-29").unwrap(), 1_709_164_800);
        assert!(parse_date("2023-02-29").is_err());
        assert!(parse_date("2027-13-01").is_err());
        assert!(parse_date("2027-1-01").is_err());
        assert!(parse_date("tomorrow").is_err());
    }

    #[test]
    fn create_parses_back_and_window_matches() {
        let inv = create(&args(None), &mut TestRng(0x1234_5678)).unwrap();
        let back = Invite::from_text(&inv.to_text()).unwrap();
        assert_eq!(back.version, 1);
        assert!(back.depots.is_empty());
        assert!(back.region.is_empty());
        assert_eq!(back.event_name.as_str(), "Field test");
        assert_eq!(back.secret.0, inv.secret.0);
        let from = parse_date("2027-03-06").unwrap();
        let until = parse_date("2027-03-07").unwrap() + 86_399;
        assert!(!back.is_valid_at(from - 1));
        assert!(back.is_valid_at(from));
        assert!(back.is_valid_at(until));
        assert!(!back.is_valid_at(until + 1));
    }

    #[test]
    fn secret_comes_from_the_rng() {
        let a = create(&args(None), &mut TestRng(1)).unwrap();
        let b = create(&args(None), &mut TestRng(1)).unwrap();
        let c = create(&args(None), &mut TestRng(2)).unwrap();
        assert_eq!(a.secret.0, b.secret.0);
        assert_ne!(a.secret.0, c.secret.0);
    }

    #[test]
    fn espnow_channel_round_trips_and_is_checked() {
        let inv = create(&args(Some(6)), &mut TestRng(7)).unwrap();
        assert_eq!(
            Invite::from_text(&inv.to_text()).unwrap().espnow_channel,
            Some(6)
        );
        assert!(create(&args(Some(14)), &mut TestRng(7)).is_err());
        assert!(create(&args(Some(0)), &mut TestRng(7)).is_err());
    }

    #[test]
    fn rejects_bad_input() {
        let mut a = args(None);
        a.until = "2027-03-05";
        assert!(create(&a, &mut TestRng(3)).is_err());
        let mut a = args(None);
        a.event = "";
        assert!(create(&a, &mut TestRng(3)).is_err());
        let long = "x".repeat(33);
        let mut a = args(None);
        a.event = &long;
        assert!(create(&a, &mut TestRng(3)).is_err());
    }

    #[test]
    fn whole_order_create_provision_reissue() {
        let v1 = create(&args(None), &mut TestRng(0xdead_beef)).unwrap();
        let v1_text = v1.to_text();
        let prov = crate::depot_cmd::provision(&v1_text, &[], &mut TestRng(99)).unwrap();
        let id_hex: String = prov
            .keys
            .depot_id
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let v2 = reissue(&v1_text, &id_hex).unwrap();
        let v2 = Invite::from_text(&v2.to_text()).unwrap();
        assert_eq!(v2.version, 2);
        assert_eq!(v2.secret.0, v1.secret.0);
        assert!(v2.replaces(&v1));
        assert_eq!(v2.depots.as_slice(), &[prov.keys.depot_id]);
        assert_eq!(v2.valid_from, v1.valid_from);
        assert_eq!(v2.valid_until, v1.valid_until);
    }

    #[test]
    fn reissue_rejects_duplicates_and_bad_ids() {
        let v1 = create(&args(None), &mut TestRng(5)).unwrap();
        let v2 = reissue(&v1.to_text(), "a1b2c3d4").unwrap();
        assert!(reissue(&v2.to_text(), "a1b2c3d4").is_err());
        assert!(reissue(&v1.to_text(), "a1b2c3").is_err());
        assert!(reissue(&v1.to_text(), "zzzzzzzz").is_err());
        assert!(reissue("MESHKEEP:NOPE", "a1b2c3d4").is_err());
    }

    #[test]
    fn output_is_ascii_with_invite_first() {
        let inv = create(&args(None), &mut TestRng(11)).unwrap();
        let out = render(&inv).unwrap();
        assert!(out.is_ascii());
        assert!(out.starts_with(&inv.to_text()));
        assert!(out.contains('#'));
    }

    #[test]
    fn svg_is_ascii_svg() {
        let inv = create(&args(None), &mut TestRng(13)).unwrap();
        let svg = qr_svg(&inv.to_text()).unwrap();
        assert!(svg.is_ascii());
        assert!(svg.contains("<svg"));
    }

    #[test]
    fn unknown_flags_are_errors() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(check_flags(&a(&["--out", "x"]), &["--out"]).is_ok());
        let e = check_flags(&a(&["--ot", "x"]), &["--out"]).unwrap_err();
        assert!(e.to_string().contains("--ot"));
    }

    #[test]
    fn existing_out_file_is_a_friendly_error() {
        let dir = std::env::temp_dir().join(format!("mkhost-invite-exist-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("invite.txt");
        let p = p.to_str().unwrap();
        write_private(p, "x", false).unwrap();
        let e = write_private(p, "y", false).unwrap_err();
        assert!(e.to_string().ends_with("exists, use another --out"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mkhost-invite-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("invite.txt");
        let p = p.to_str().unwrap();
        write_private(p, "MESHKEEP:A", false).unwrap();
        assert!(write_private(p, "MESHKEEP:B", false).is_err());
        write_private(p, "MESHKEEP:C", true).unwrap();
        assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(p).unwrap(), "MESHKEEP:C");
        assert!(!dir.join("invite.txt.tmp").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}

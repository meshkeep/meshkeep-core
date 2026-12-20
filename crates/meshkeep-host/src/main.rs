//! `mkhost`: Meshkeep host tools.

use meshkeep_host::{bench, client_cmd, depot_cmd, depot_prov, invite_cmd, radio_cmd};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("{}", depot_cmd::version_line());
            Ok(())
        }
        Some("provision") => depot_cmd::cmd_provision(&args[1..]),
        Some("invite") => invite_cmd::cmd_invite(&args[1..]),
        Some("depot") if depot_prov::is_prov_command(&args[1..]) => {
            depot_prov::cmd_depot_prov(&args[1..]).await
        }
        Some("depot") => depot_cmd::cmd_depot(&args[1..]).await,
        Some("bench") => match bench::cmd_bench(&args[1..]).await {
            Ok(0) => Ok(()),
            Ok(code) => std::process::exit(code),
            Err(e) => Err(depot_cmd::CmdError::Usage(e.to_string())),
        },
        Some("client") => client_cmd::cmd_client(&args[1..]).await.map_err(|e| depot_cmd::CmdError::Usage(e.to_string())),
        Some("radio") => radio_cmd::cmd_radio(&args[1..]).await,
        _ => Err(depot_cmd::CmdError::Usage(
            "usage: mkhost provision (--invite <MESHKEEP:...> | --invite-file <file>) --out <file> [--area <size:hex>]...\n       mkhost invite create --event <name> --from <YYYY-MM-DD> --until <YYYY-MM-DD> [--espnow-channel <1-13>] [--out <file>] [--qr-svg <file>]\n       mkhost invite reissue --in <file> --add-depot <id> [--out <file>] [--qr-svg <file>]\n       mkhost depot --config <file> --port <serial path or host:port> --data <dir>\n       mkhost depot info|reset --port <serial> [--yes]\n       mkhost depot claim|unlock|list --port <serial> [--password-file <file>]\n       mkhost depot add --port <serial> (--invite <MESHKEEP:...> | --invite-file <file>) [--area-path <hex>]... [--clear-paths] [--password-file <file>]\n       mkhost depot remove --port <serial> --depot-id <hex> [--password-file <file>]\n       mkhost depot settings --port <serial> [--espnow on|off] [--channel <1-13>] [--password-file <file>]\n       mkhost bench <test> --bench <file> [--transmit] [--out <dir>] [--invite-file <file>] [--rts-seed <n>] (exit 0 PASS or dry run, 1 FAIL/INCONCLUSIVE/refused, 3 NOT RUN)\n       mkhost --version\n       mkhost client [--state <dir>] (--tcp <host:port> | --port <path>) join|send|watch|status|history
       mkhost radio <hello|status|join|leave|send|try-again|watch|report> --port <serial or host:port> [--no-clock]"
                .into(),
        )),
    };
    if let Err(e) = r {
        eprintln!("mkhost: {e}");
        std::process::exit(1);
    }
}

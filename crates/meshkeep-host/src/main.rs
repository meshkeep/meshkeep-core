//! `mkhost`: Meshkeep host tools.

use meshkeep_host::{client_cmd, depot_cmd};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("provision") => depot_cmd::cmd_provision(&args[1..]),
        Some("depot") => depot_cmd::cmd_depot(&args[1..]).await,
        Some("client") => client_cmd::cmd_client(&args[1..]).await.map_err(|e| depot_cmd::CmdError::Usage(e.to_string())),
        _ => Err(depot_cmd::CmdError::Usage(
            "usage: mkhost provision --invite <MESHKEEP:...> --out <file> [--area <size:hex>]...\n       mkhost depot --config <file> --radio <serial path or host:port> --data <dir>\n       mkhost client [--state <dir>] (--tcp <host:port> | --serial <path>) join|send|watch|status|history"
                .into(),
        )),
    };
    if let Err(e) = r {
        eprintln!("mkhost: {e}");
        std::process::exit(1);
    }
}

//! `mkpage-test`: a stand-in radio for the web page's browser tests
//! (meshkeep-spec#82, `docs/web-interface.md`).
//!
//! Serves the page's files from a directory as the firmware does (`/`,
//! `/mk.js`, `/mk.wasm`; a file's `.gz` sibling is sent with
//! `Content-Encoding: gzip`), and the `/mk` WebSocket: each binary message is
//! one companion protocol frame, handled by the core's `proto::Server` as a
//! depot reached through its own access point. The depot node behind it is a
//! fake that applies the provisioning rules of wire format section 8.
//!
//! No real time: the depot's monotonic clock starts at 0 and moves only on
//! `POST /test/advance?ms=N`. Randomness comes from `--seed`.
//!
//!     mkpage-test <dir> [--port N] [--seed N]
//!
//! Prints `listening http://127.0.0.1:<port>` once it accepts connections.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use meshkeep_core::Now;
use meshkeep_core::depot::DepotChannelRecord;
use meshkeep_core::proto::{
    Backend, ChannelRead, Config, DepotInfo, HelloInfo, Server, StatusInfo, Transport,
};
use rand_core::{CryptoRng, RngCore};
use tungstenite::protocol::{Role, WebSocket};
use tungstenite::{Message, handshake::derive_accept_key};

/// The seed when `--seed` is not given, chosen before any test was written.
const DEFAULT_SEED: u64 = 0x5eed_0000_0000_0082;
/// Running time at mono 0, so announcement times are never negative.
const RUNNING_BASE_S: u32 = 3600;
/// Frames over this are dropped, as on the radio.
const FRAME_MAX: usize = 176;
const STORE_BYTES: u32 = 3 * 1024 * 1024;
const MAX_CHANNELS: usize = 9;
const ERR_INPUT: i32 = -5;
const ERR_FULL: i32 = -8;

#[derive(Clone)]
struct Xorshift(u64);

impl RngCore for Xorshift {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u32() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Xorshift {}

struct Held {
    rec: DepotChannelRecord,
    epoch: u16,
    /// Running time in seconds when it was added.
    added_s: u32,
}

/// A depot node with the provisioning rules of wire format section 8, depot
/// ID. Held packets and announcements are fixed per slot.
struct Node {
    held: Vec<Held>,
    epochs: Xorshift,
    mono: u64,
}

fn running_s(mono: u64) -> u32 {
    RUNNING_BASE_S + (mono / 1000) as u32
}

impl Backend for Node {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            abi_version: 3,
            command_version: 1,
            event_version: 1,
            ..HelloInfo::default()
        }
    }

    fn status(&self) -> StatusInfo {
        StatusInfo::default()
    }

    fn depot_info(&self) -> DepotInfo {
        let held: u32 = (0..self.held.len()).map(|i| held_packets(i as u8)).sum();
        DepotInfo {
            channels: self.held.len() as u8,
            store_state: 0,
            store_bytes: STORE_BYTES,
            store_used: held * 256,
            running_s: running_s(self.mono),
            faults: 0,
        }
    }

    fn configure(&mut self, now: Now, kind: u8, bytes: &[u8]) -> Result<(), i32> {
        match kind {
            1 => {
                let rec = DepotChannelRecord::from_bytes(bytes).map_err(|_| ERR_INPUT)?;
                if let Some(h) = self
                    .held
                    .iter_mut()
                    .find(|h| h.rec.keys.depot_id == rec.keys.depot_id)
                {
                    if !h.rec.same_keys(&rec.keys) {
                        return Err(ERR_INPUT);
                    }
                    h.rec = rec;
                    return Ok(());
                }
                if self.held.iter().any(|h| {
                    h.rec.keys.channel_hash == rec.keys.channel_hash
                        && h.rec.keys.depot == rec.keys.depot
                }) {
                    return Err(ERR_INPUT);
                }
                if self.held.len() >= MAX_CHANNELS {
                    return Err(ERR_FULL);
                }
                let epoch = self.epochs.next_u32() as u16;
                self.held.push(Held {
                    rec,
                    epoch,
                    added_s: running_s(now.mono),
                });
                Ok(())
            }
            4 if bytes.len() == 4 => {
                self.held.retain(|h| h.rec.keys.depot_id.0 != bytes);
                Ok(())
            }
            _ => Err(ERR_INPUT),
        }
    }

    fn depot_channel(&self, index: u8) -> Option<ChannelRead> {
        let h = self.held.get(usize::from(index))?;
        Some(ChannelRead {
            hash: h.rec.keys.channel_hash,
            depot_id: h.rec.keys.depot_id.0,
            epoch: h.epoch,
            held: held_packets(index),
            oldest_s: running_s(self.mono) - h.added_s,
            path_count: h.rec.area_paths.len() as u8,
            digest: h.rec.paths_digest(),
        })
    }

    fn depot_announcements(&self, index: u8, out: &mut Vec<u8>) {
        let Some(h) = self.held.get(usize::from(index)) else {
            return;
        };
        // Newest first: new prefixes zero-hop when added, then idle along the
        // first area path and on a reversed arrival path before that.
        let list: [(u32, u8, u8, u8); 3] = [
            (h.added_s, 1, 0, 2),
            (h.added_s.saturating_sub(300), 0, 1, 0),
            (h.added_s.saturating_sub(900), 0, 0xFF, 0),
        ];
        out.push(list.len() as u8);
        for (t, kind, where_, prefixes) in list {
            out.extend_from_slice(&t.to_le_bytes());
            out.extend_from_slice(&[kind, where_, prefixes]);
        }
    }
}

fn held_packets(index: u8) -> u32 {
    3 + u32::from(index)
}

struct State {
    server: Server,
    node: Node,
    rng: Xorshift,
    mono: u64,
    next_client: u8,
}

impl State {
    fn now(&self) -> Now {
        Now::new(self.mono, None)
    }

    /// One frame from `client`; the replies for it, every write done first.
    fn frame(&mut self, client: u8, frame: &[u8]) -> Vec<Vec<u8>> {
        let now = self.now();
        self.server.rx(
            now,
            Transport::OwnAp,
            client,
            frame,
            &mut self.node,
            &mut self.rng,
        );
        let mut out = Vec::new();
        loop {
            while self.server.poll_output().is_some() {
                self.server.persist_done(now, true);
            }
            match self.server.poll() {
                Some(r) if r.client == client => out.push(r.frame),
                Some(_) => {}
                None if self.server.output_ready() => {}
                None => break,
            }
        }
        out
    }

    fn advance(&mut self, ms: u64) {
        self.mono += ms;
        self.node.mono = self.mono;
        let now = self.now();
        self.server.tick(now);
    }
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
}

fn read_request(r: &mut impl BufRead) -> Option<Request> {
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            return None;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(Request {
        method,
        path: path.to_string(),
        query: query.to_string(),
        headers,
    })
}

fn respond(s: &mut TcpStream, status: &str, headers: &[(&str, &str)], body: &[u8]) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
}

fn serve_file(s: &mut TcpStream, dir: &Path, name: &str, kind: &str) {
    let gz = dir.join(format!("{name}.gz"));
    if let Ok(body) = std::fs::read(&gz) {
        let h = [
            ("Content-Type", kind),
            ("Content-Encoding", "gzip"),
            ("Cache-Control", "no-cache"),
        ];
        return respond(s, "200 OK", &h, &body);
    }
    match std::fs::read(dir.join(name)) {
        Ok(body) => respond(
            s,
            "200 OK",
            &[("Content-Type", kind), ("Cache-Control", "no-cache")],
            &body,
        ),
        Err(_) => respond(s, "404 Not Found", &[], b""),
    }
}

fn websocket(mut s: TcpStream, req: &Request, state: &Mutex<State>) {
    let Some(key) = req.headers.get("sec-websocket-key") else {
        return respond(&mut s, "400 Bad Request", &[], b"");
    };
    let accept = derive_accept_key(key.as_bytes());
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if s.write_all(head.as_bytes()).is_err() {
        return;
    }
    let client = {
        let mut st = state.lock().unwrap();
        st.next_client = st.next_client.wrapping_add(1);
        st.next_client
    };
    let mut ws = WebSocket::from_raw_socket(s, Role::Server, None);
    loop {
        match ws.read() {
            Ok(Message::Binary(frame)) => {
                if frame.len() > FRAME_MAX {
                    continue;
                }
                let replies = state.lock().unwrap().frame(client, &frame);
                for r in replies {
                    if ws.send(Message::binary(r)).is_err() {
                        break;
                    }
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => {}
        }
    }
    state
        .lock()
        .unwrap()
        .server
        .session_end(Transport::OwnAp, client);
}

fn handle(s: TcpStream, dir: &Path, state: &Mutex<State>) {
    let mut reader = BufReader::new(match s.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    });
    let Some(req) = read_request(&mut reader) else {
        return;
    };
    let mut s = s;
    let upgrade = req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/mk") if upgrade => websocket(s, &req, state),
        ("GET", "/") => serve_file(&mut s, dir, "index.html", "text/html; charset=utf-8"),
        ("GET", "/mk.js") => serve_file(&mut s, dir, "mk.js", "text/javascript"),
        ("GET", "/mk.wasm") => serve_file(&mut s, dir, "mk.wasm", "application/wasm"),
        ("POST", "/test/advance") => {
            let ms = req
                .query
                .split('&')
                .find_map(|kv| kv.strip_prefix("ms="))
                .and_then(|v| v.parse::<u64>().ok());
            match ms {
                Some(ms) => {
                    let mut st = state.lock().unwrap();
                    st.advance(ms);
                    let body = st.mono.to_string();
                    drop(st);
                    respond(&mut s, "200 OK", &[], body.as_bytes());
                }
                None => respond(&mut s, "400 Bad Request", &[], b"ms= needed"),
            }
        }
        _ => {
            // Drain any body so the client sees the reply.
            let mut sink = [0u8; 256];
            let _ = s.set_nonblocking(true);
            let _ = reader.read(&mut sink);
            let _ = s.set_nonblocking(false);
            respond(&mut s, "404 Not Found", &[], b"");
        }
    }
}

fn usage() -> ! {
    eprintln!("usage: mkpage-test <dir> [--port N] [--seed N]");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir: Option<PathBuf> = None;
    let mut port = 0u16;
    let mut seed = DEFAULT_SEED;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => {
                port = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| usage())
            }
            "--seed" => {
                seed = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| usage())
            }
            _ if dir.is_none() && !a.starts_with('-') => dir = Some(PathBuf::from(a)),
            _ => usage(),
        }
    }
    let dir = Arc::new(dir.unwrap_or_else(|| usage()));
    if seed == 0 {
        eprintln!("--seed must not be 0");
        std::process::exit(2);
    }

    let mut server = Server::new(Config {
        depot: true,
        espnow: true,
        member: false,
    });
    server.start(Now::new(0, None));
    let state = Arc::new(Mutex::new(State {
        server,
        node: Node {
            held: Vec::new(),
            epochs: Xorshift(seed ^ 0x0e90_c400_0000_0001),
            mono: 0,
        },
        rng: Xorshift(seed),
        mono: 0,
        next_client: 0,
    }));

    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("cannot listen on port {port}: {e}");
        std::process::exit(1);
    });
    let addr = listener.local_addr().expect("local address");
    println!("listening http://{addr}");
    let _ = std::io::stdout().flush();
    for s in listener.incoming().flatten() {
        let dir = Arc::clone(&dir);
        let state = Arc::clone(&state);
        std::thread::spawn(move || handle(s, &dir, &state));
    }
}

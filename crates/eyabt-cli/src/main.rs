// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! `eyabt-cli`: run a bridge or a demo node.
//!
//! ```text
//! eyabt-cli bridge --enable --local-listen 127.0.0.1:7001 --tunnel-listen 127.0.0.1:7100
//! eyabt-cli bridge --enable --local-listen 127.0.0.1:7002 --tunnel-connect 127.0.0.1:7100
//! eyabt-cli node --name alice --connect 127.0.0.1:7001 --send bob:hello
//! eyabt-cli node --name bob   --connect 127.0.0.1:7002 --wait 10
//! ```

mod api;
mod apps;

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{
    load_or_create, parse_node_id_hex, printable, BridgeRunner, Chat, NodeClient, OsRng,
    SystemClock, TunnelMode,
};
use eyabt_core::Rng;
use eyabt_nat::lan;
use eyabt_nat::{Limits, Options, RelayLimits, Rendezvous, Route};
use eyabt_proto::NodeId;
use eyabt_secure::SecureConfig;
use std::collections::HashMap;
use std::io::{BufRead, Read};
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const USAGE: &str = "\
eyabt-cli — EYabT demo node and bridge (the bridge tunnel is encrypted)

USAGE:
  eyabt-cli id --identity-file FILE
  eyabt-cli bridge --enable --identity-file FILE
                   (--tunnel-listen ADDR | --tunnel-connect ADDR)
                   (--tunnel-peer ID | --tunnel-any-peer) [options]
  eyabt-cli node --identity-file FILE --connect ADDR [options]
  eyabt-cli passwd --identity-file FILE [--remove]     protect the key
  eyabt-cli block|unblock --identity-file FILE --id ID  (and: blocked)
  eyabt-cli rotate|revoke --identity-file FILE          new key / retire key
  eyabt-cli accept-certificate --identity-file FILE --certificate TEXT
  eyabt-cli relay --enable --identity-file FILE [--local-listen ADDR]
                  [--peer ADDR[@ID]]... [--serial DEV] [--block ID]...
                  (multi-hop: passes frames on between neighbours and relays)
  eyabt-cli send-file  LINK --to ID --file PATH
  eyabt-cli receive    LINK --from ID [--from ID] --dir DIR
  eyabt-cli gateway    LINK --user ID --host NAME [--minutes N] [--total-mb N]
  eyabt-cli fetch      LINK --gateway ID --url URL
  eyabt-cli api        LINK                (JSON lines for any language)
      LINK = --identity-file FILE --connect ADDR|serial:DEVICE [--bridge ID]
  eyabt-cli rendezvous --listen ADDR [--relay] [--relay-kbps N] [--relay-pairs N]
                       [--run-secs N]

RENDEZVOUS:
  A small public UDP server that tells two bridges each other's public address,
  only when both ask for each other. It is not trusted: the tunnel still
  authenticates the pinned peer. It does see who asks for whom.
  --relay           when two bridges cannot connect directly, carry their (still
                    encrypted) traffic. Off by default: it costs your bandwidth.
  --relay-kbps N    cap per direction of each pair, kilobytes per second [1000]
  --relay-pairs N   how many pairs may be relayed at once [100]

ID:
  Prints this node's ID (creating the identity file on first use). Share the
  ID, never the file: whoever holds the file can impersonate you.

BRIDGE OPTIONS:
  --enable               turn the bridge on (it is OFF by default; this is your consent)
  --serial DEVICE        also serve a neighbour on a serial port, e.g. a
                         Bluetooth /dev/rfcomm0 (Linux; repeatable)
  --identity-file FILE   this bridge's long-term key (created if missing, mode 0600)
  --tunnel-peer ID       only accept the remote bridge with this 64-hex node ID (recommended)
  --tunnel-any-peer      accept any remote bridge that authenticates (encrypted, but
                         you do not know WHO is on the other end)
  --local-listen ADDR    where local neighbours connect        [127.0.0.1:7001]
  --tunnel-transport T   tcp (default) or quic (UDP, better through NATs)
  --tunnel-punch ADDR    QUIC NAT traversal, with --tunnel-listen: keep sending packets to
                         ADDR (the other bridge's public address) so our NAT lets it in;
                         the other bridge then uses --tunnel-connect to us
  --tunnel-rendezvous ADDR
                         automatic NAT traversal (QUIC): meet the pinned --tunnel-peer
                         at this rendezvous server; replaces listen/connect/punch
  --discoverable         let nodes on the local network find this bridge
  --discovery-port N     UDP port for that [7401]
  --mailbox-file PATH    keep waiting offline mail on disk across restarts
  --tunnel-local ADDR    UDP address to use with --tunnel-rendezvous [0.0.0.0:0]
  --rendezvous-wait N    how long to wait for the other bridge, seconds [60]
  --force-relay          skip the direct path and use the server's relay
  --tunnel-listen ADDR   wait for the remote bridge on ADDR
  --tunnel-connect ADDR  connect to the remote bridge at ADDR
  --allow-broadcast      also carry broadcast frames over the tunnel
  --run-secs N           stop after N seconds (default: run until killed)

NODE OPTIONS:
  --identity-file FILE   this node's long-term key (created if missing, mode 0600)
  --connect ADDR         the bridge (or node) to connect to
  (offline peers: after you talked once, --send to an absent node leaves encrypted
   mail at the bridge; keep --wait at 4 or more. State is in <identity-file>.mail,
   which holds secrets.)
  --send ID:TEXT         send TEXT to the node with 64-hex ID (repeatable); the
                         message is signed and end-to-end encrypted
  --chat                 type and receive in one window (--to WHO to start)
  --connect auto         find a discoverable bridge (--bridge picks a specific one)
  --wait N               keep listening for N seconds after sending [5]; 6 or more
                         lets an unconfirmed message be resent as offline mail
  --bridge ID            accept only this bridge (recommended)
  (links are always encrypted; --insecure-plaintext is accepted and ignored)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("bridge") => run_bridge(&args[1..], false),
        Some("relay") => run_bridge(&args[1..], true),
        Some("node") => run_node(&args[1..]),
        Some("api") => apps::run_api(&args[1..]),
        Some("passwd") => apps::run_passwd(&args[1..]),
        Some("block") => apps::run_block(&args[1..], Some(true)),
        Some("unblock") => apps::run_block(&args[1..], Some(false)),
        Some("blocked") => apps::run_block(&args[1..], None),
        Some("rotate") => apps::run_rotate(&args[1..]),
        Some("revoke") => apps::run_revoke(&args[1..]),
        Some("accept-certificate") => apps::run_accept(&args[1..]),
        Some("send-file") => apps::run_send_file(&args[1..]),
        Some("receive") => apps::run_receive(&args[1..]),
        Some("gateway") => apps::run_gateway(&args[1..]),
        Some("fetch") => apps::run_fetch(&args[1..]),
        Some("id") => run_id(&args[1..]),
        Some("rendezvous") => run_rendezvous(&args[1..]),
        Some("-h" | "--help" | "help") | None => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(other) => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Minimal flag parser: `--flag` and `--key value`, repeatable keys allowed.
struct Flags {
    values: HashMap<String, Vec<String>>,
}

impl Flags {
    fn parse(args: &[String], switches: &[&str], keys: &[&str]) -> Result<Self, String> {
        let mut values: HashMap<String, Vec<String>> = HashMap::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let name = arg
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument '{arg}'"))?;
            if switches.contains(&name) {
                values
                    .entry(name.to_string())
                    .or_default()
                    .push(String::new());
            } else if keys.contains(&name) {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("--{name} needs a value"))?;
                values
                    .entry(name.to_string())
                    .or_default()
                    .push(value.clone());
            } else {
                return Err(format!("unknown option '--{name}'"));
            }
        }
        Ok(Self { values })
    }

    fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    fn one(&self, name: &str) -> Result<Option<&str>, String> {
        match self.values.get(name).map(Vec::as_slice) {
            None => Ok(None),
            Some([v]) => Ok(Some(v)),
            Some(_) => Err(format!("--{name} given more than once")),
        }
    }

    fn all(&self, name: &str) -> &[String] {
        self.values.get(name).map_or(&[], Vec::as_slice)
    }
}

fn parse_addr(text: &str, what: &str) -> Result<SocketAddr, String> {
    text.parse()
        .map_err(|_| format!("{what}: '{text}' is not an IP:PORT address"))
}

fn parse_secs(text: &str, what: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("{what}: '{text}' is not a whole number of seconds"))
}

/// A bridge joins two networks through a tunnel; a relay has no tunnel and
/// passes frames between the neighbours it has and the relays it joins.
fn run_bridge(args: &[String], relay: bool) -> Result<(), String> {
    let flags = Flags::parse(
        args,
        &[
            "enable",
            "allow-broadcast",
            "insecure-plaintext",
            "tunnel-any-peer",
            "force-relay",
            "discoverable",
        ],
        &[
            "local-listen",
            "serial",
            "peer",
            "block",
            "tunnel-listen",
            "tunnel-connect",
            "run-secs",
            "identity-file",
            "tunnel-peer",
            "tunnel-transport",
            "tunnel-punch",
            "tunnel-rendezvous",
            "tunnel-local",
            "rendezvous-wait",
            "mailbox-file",
            "discovery-port",
        ],
    )?;

    let tunnel_flags = args.iter().any(|a| a.starts_with("--tunnel-"));
    if relay && tunnel_flags {
        return Err("a relay has no tunnel; use 'bridge' for --tunnel-* options".into());
    }

    if !flags.has("enable") {
        return Err(
            "the bridge is off by default; pass --enable to confirm you want to carry \
             traffic between two networks"
                .into(),
        );
    }

    let local_addr = parse_addr(
        flags.one("local-listen")?.unwrap_or("127.0.0.1:7001"),
        "--local-listen",
    )?;

    let identity_path = flags
        .one("identity-file")?
        .ok_or("--identity-file is required (the tunnel authenticates with it)")?;
    let (identity, created) = load_or_create(Path::new(identity_path))?;
    let identity = Arc::new(identity);

    let mut pinned_peer = None;
    let secure_config = match (flags.one("tunnel-peer")?, flags.has("tunnel-any-peer")) {
        (None, false) if relay => SecureConfig::any_peer(),
        (Some(hex), false) => {
            let peer = parse_node_id_hex(hex)?;
            pinned_peer = Some(peer);
            SecureConfig::pinned(peer)
        }
        (None, true) => SecureConfig::any_peer(),
        _ => {
            return Err("give exactly one of --tunnel-peer ID or --tunnel-any-peer".into());
        }
    };

    // The tunnel is encrypted, so it may cross the internet: no loopback check.
    let rendezvous = flags.one("tunnel-rendezvous")?;
    let default_transport = if rendezvous.is_some() { "quic" } else { "tcp" };
    let quic = match flags.one("tunnel-transport")?.unwrap_or(default_transport) {
        "tcp" => false,
        "quic" => true,
        other => return Err(format!("--tunnel-transport: '{other}' is not tcp or quic")),
    };
    let punch = flags.one("tunnel-punch")?;
    if punch.is_some() && !quic {
        return Err("--tunnel-punch needs --tunnel-transport quic".into());
    }
    let needs_rendezvous = ["tunnel-local", "rendezvous-wait", "force-relay"];
    if rendezvous.is_none() && needs_rendezvous.iter().any(|f| flags.has(f)) {
        return Err(
            "--tunnel-local, --rendezvous-wait and --force-relay need --tunnel-rendezvous".into(),
        );
    }
    let listen_or_connect = (flags.one("tunnel-listen")?, flags.one("tunnel-connect")?);
    let tunnel = match listen_or_connect {
        _ if relay => TunnelMode::Off,
        _ if rendezvous.is_some() => {
            let server = parse_addr(rendezvous.unwrap_or_default(), "--tunnel-rendezvous")?;
            if listen_or_connect != (None, None) || punch.is_some() || !quic {
                return Err(
                    "--tunnel-rendezvous is QUIC only and replaces --tunnel-listen, \
                     --tunnel-connect and --tunnel-punch"
                        .into(),
                );
            }
            let peer =
                pinned_peer.ok_or("--tunnel-rendezvous needs --tunnel-peer ID (who to meet)")?;
            let local = match flags.one("tunnel-local")? {
                Some(a) => parse_addr(a, "--tunnel-local")?,
                None if server.is_ipv4() => SocketAddr::from(([0, 0, 0, 0], 0)),
                None => SocketAddr::from(([0u16; 8], 0)),
            };
            let wait = parse_secs(
                flags.one("rendezvous-wait")?.unwrap_or("60"),
                "--rendezvous-wait",
            )?;
            println!("waiting at rendezvous {server} for {peer} ...");
            let (mode, found) = TunnelMode::quic_rendezvous(
                local,
                server,
                &identity,
                peer,
                Options {
                    timeout: Duration::from_secs(wait),
                    force_relay: flags.has("force-relay"),
                    ..Options::default()
                },
            )
            .map_err(|e| e.to_string())?;
            println!("rendezvous done: our public address is {}", found.public);
            match found.route {
                Route::Direct => println!("direct path to the other bridge: {}", found.peer),
                Route::Relay => println!(
                    "direct path failed: relaying through {} (it cannot read the traffic)",
                    found.peer
                ),
            }
            mode
        }
        (Some(listen), None) => {
            let addr = parse_addr(listen, "--tunnel-listen")?;
            let mode = match (quic, punch) {
                (true, Some(remote)) => {
                    TunnelMode::quic_punch(addr, parse_addr(remote, "--tunnel-punch")?)
                }
                (true, None) => TunnelMode::quic_listen(addr),
                (false, _) => TunnelMode::listen(addr),
            };
            mode.map_err(|e| format!("cannot listen on {addr}: {e}"))?
        }
        (None, Some(connect)) => {
            let remote = parse_addr(connect, "--tunnel-connect")?;
            if punch.is_some() {
                return Err(
                    "--tunnel-punch goes with --tunnel-listen, not --tunnel-connect".into(),
                );
            }
            if quic {
                let local: SocketAddr = if remote.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                TunnelMode::quic_connect(local, remote)
                    .map_err(|e| format!("cannot open a UDP socket: {e}"))?
            } else {
                TunnelMode::connect(remote)
            }
        }
        _ => return Err("give exactly one of --tunnel-listen or --tunnel-connect".into()),
    };

    let run_for = flags
        .one("run-secs")?
        .map(|s| parse_secs(s, "--run-secs"))
        .transpose()?
        .map(Duration::from_secs);

    let blocked: Result<std::collections::HashSet<NodeId>, String> = flags
        .all("block")
        .iter()
        .map(|b| parse_node_id_hex(b))
        .collect();
    let blocked = blocked?;
    let peers: Result<Vec<(SocketAddr, Option<NodeId>)>, String> = flags
        .all("peer")
        .iter()
        .map(|p| {
            let (addr, pin) = match p.split_once('@') {
                Some((addr, id)) => (addr, Some(parse_node_id_hex(id)?)),
                None => (p.as_str(), None),
            };
            Ok((parse_addr(addr, "--peer")?, pin))
        })
        .collect();
    let peers = peers?;
    let config = BridgeConfig {
        enabled: true,
        allow_broadcast: flags.has("allow-broadcast"),
        // Each TCP neighbour has its own link, so we pass frames between them.
        relay_between_locals: true,
        blocked,
        ..BridgeConfig::default()
    };
    let mut runner = BridgeRunner::new(config, local_addr, tunnel, identity.clone(), secure_config)
        .map_err(|e| format!("cannot listen on {local_addr}: {e}"))?;

    if let Some(path) = flags.one("mailbox-file")? {
        let restored = runner
            .set_mailbox_file(Path::new(path))
            .map_err(|e| format!("mailbox: {e}"))?;
        println!("mailbox: kept in {path} ({restored} waiting frame(s) restored)");
    }
    for (addr, pin) in peers {
        runner.add_peer(addr, pin);
        println!("joining the relay at {addr}");
        if pin.is_none() {
            println!("warning: any relay is accepted there; use --peer ADDR@ID");
        }
    }
    for device in flags.all("serial") {
        runner
            .add_serial(Path::new(device))
            .map_err(|e| format!("serial {device}: {e}"))?;
        println!("serving a neighbour on {device}");
    }
    println!("bridge ON — local neighbours: {local_addr}");
    if flags.has("discoverable") {
        let port = discovery_port(&flags)?;
        // Broadcasts only reach a socket bound to the wildcard address.
        let ip = if local_addr.ip().is_loopback() {
            [127, 0, 0, 1]
        } else {
            [0, 0, 0, 0]
        };
        runner
            .set_discoverable(SocketAddr::from((ip, port)))
            .map_err(|e| format!("discovery on udp port {port}: {e}"))?;
        println!("discoverable: answering on udp port {port}");
    } else if flags.has("discovery-port") {
        return Err("--discovery-port needs --discoverable".into());
    }
    println!(
        "node id: {}{}",
        identity.node_id(),
        if created {
            " (new identity created)"
        } else {
            ""
        }
    );
    if let Some(addr) = runner.tunnel_listen_addr() {
        println!("tunnel: waiting for the remote bridge on {addr}");
    }
    if relay {
        println!("relay ON: carrying other people's sealed frames between neighbours");
    } else {
        println!("tunnel: encrypted (Noise XX) and mutually authenticated");
    }
    println!("local links: encrypted (Noise + ML-KEM); neighbours prove their node id");

    let started = Instant::now();
    let mut last_report = Instant::now();
    let mut last_summary = String::new();
    loop {
        if run_for.is_some_and(|d| started.elapsed() >= d) {
            break;
        }
        if runner.tick() == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        if last_report.elapsed() >= Duration::from_secs(2) {
            last_report = Instant::now();
            let stats = runner.bridge().stats();
            let summary = format!(
                "tunnel {} | peer {} | local links {} | to tunnel {} | to local {} | dropped {}{}",
                if runner.bridge().tunnel_is_ready() {
                    "up"
                } else {
                    "down"
                },
                runner
                    .tunnel_peer()
                    .map_or_else(|| "-".to_string(), |p| p.to_string()[..16].to_string()),
                runner.bridge().local_count(),
                stats.forwarded_to_tunnel,
                stats.forwarded_to_local,
                stats.total_dropped(),
                match runner.peers_up() {
                    0 => String::new(),
                    n => format!(" | joined relays {n}"),
                },
            );
            if summary != last_summary {
                println!("{summary}");
                last_summary = summary;
            }
        }
    }
    runner.save_mailbox().map_err(|e| format!("mailbox: {e}"))?;
    Ok(())
}

fn run_rendezvous(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(
        args,
        &["relay"],
        &["listen", "run-secs", "relay-kbps", "relay-pairs"],
    )?;
    let number = |name: &str, default: u64| -> Result<u64, String> {
        match flags.one(name)? {
            None => Ok(default),
            Some(_) if !flags.has("relay") => Err(format!("--{name} needs --relay")),
            Some(text) => text
                .parse()
                .map_err(|_| format!("--{name}: '{text}' is not a whole number")),
        }
    };
    let kbps = number("relay-kbps", 1_000)?;
    let pairs = number("relay-pairs", 100)?;
    let relay = flags.has("relay").then(|| RelayLimits {
        max_pairs: usize::try_from(pairs).unwrap_or(usize::MAX),
        bytes_per_sec: kbps.saturating_mul(1_000),
    });
    let addr = parse_addr(
        flags.one("listen")?.ok_or("--listen is required")?,
        "--listen",
    )?;
    let socket = UdpSocket::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let run_for = flags
        .one("run-secs")?
        .map(|s| parse_secs(s, "--run-secs"))
        .transpose()?;
    let stop = Arc::new(AtomicBool::new(false));
    if let Some(secs) = run_for {
        let stop = stop.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(secs));
            stop.store(true, Ordering::SeqCst);
        });
    }
    let note = if relay.is_some() { "on" } else { "off" };
    println!("rendezvous server on udp {addr} (relay {note})");
    let limits = Limits {
        relay,
        ..Limits::default()
    };
    Rendezvous::new(&mut OsRng, limits)
        .serve(&socket, &SystemClock, &stop)
        .map_err(|e| e.to_string())
}

fn run_node(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(
        args,
        &["insecure-plaintext", "chat"],
        &[
            "to",
            "identity-file",
            "connect",
            "send",
            "wait",
            "bridge",
            "discovery-port",
        ],
    )?;
    let identity_path = flags
        .one("identity-file")?
        .ok_or("--identity-file is required")?;
    let (identity, _) = load_or_create(Path::new(identity_path))?;
    let identity = Arc::new(identity);
    let connect = flags.one("connect")?.ok_or("--connect is required")?;
    let mut pin = flags.one("bridge")?.map(parse_node_id_hex).transpose()?;
    if connect.starts_with("serial:") {
        return Err(
            "over serial use: send-file, receive, gateway, fetch or api; chat is TCP only for now"
                .into(),
        );
    }
    let addr = if connect == "auto" {
        let (addr, found) = find_bridge(&flags)?;
        // Whoever we then reach must be the bridge that answered.
        pin = Some(found);
        addr
    } else if flags.has("discovery-port") {
        return Err("--discovery-port needs --connect auto".into());
    } else {
        parse_addr(connect, "--connect")?
    };
    let wait = flags
        .one("wait")?
        .map(|s| parse_secs(s, "--wait"))
        .transpose()?
        .unwrap_or(5);

    let mut sends = Vec::new();
    for spec in flags.all("send") {
        let (to, text) = spec
            .split_once(':')
            .ok_or_else(|| format!("--send '{spec}' must look like ID:TEXT"))?;
        sends.push((parse_node_id_hex(to)?, text.to_string()));
    }

    // Prekeys and contacts live next to the identity.
    let state_file = format!("{identity_path}.mail");
    let state = Path::new(&state_file);
    let node = match pin {
        Some(bridge) => NodeClient::connect_pinned(identity.clone(), &addr, state, bridge),
        None => NodeClient::connect_with_state(identity.clone(), &addr, state),
    }
    .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    node.set_blocked(eyabt_sdk::load_blocked(Path::new(identity_path))?);
    println!("node {} connected to {addr}", identity.node_id());
    if let Some(bridge) = node.bridge_id() {
        println!("link encrypted; bridge id {bridge}");
    }
    if flags.one("bridge")?.is_none() {
        println!("warning: any bridge is accepted; pass --bridge ID to allow only yours");
    }

    if flags.has("chat") {
        if !sends.is_empty() {
            return Err("--chat and --send do not go together".into());
        }
        let names_file = format!("{identity_path}.names");
        let chat = Chat::new(node, names_file.into()).map_err(|e| e.to_string())?;
        return run_chat(chat, flags.one("to")?, Duration::from_secs(wait));
    }
    if flags.has("to") {
        return Err("--to needs --chat".into());
    }

    let mut unconfirmed = Vec::new();
    for (to, text) in &sends {
        let id = node
            .send_text(*to, text)
            .map_err(|e| format!("send to {to} failed: {e}"))?;
        unconfirmed.push(id);
        println!("queued for {}…: {text}", &to.to_string()[..16]);
    }

    let deadline = Instant::now() + Duration::from_secs(wait);
    while Instant::now() < deadline {
        match node.try_recv() {
            Ok(Some(msg)) => {
                println!(
                    "received from {}… (verified{}; hops left {}): {}",
                    &msg.source.to_string()[..16],
                    if msg.encrypted { ", encrypted" } else { "" },
                    msg.hop_limit,
                    printable(&msg.text)
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(format!("connection lost: {e}")),
        }
        for (from, id) in node.take_delivered() {
            let when = if unconfirmed.contains(&id) {
                ""
            } else {
                " (sent in an earlier run)"
            };
            unconfirmed.retain(|u| *u != id);
            println!("delivered to {}…{when}", &from.to_string()[..16]);
        }
    }
    if !unconfirmed.is_empty() {
        println!(
            "{} message(s) not confirmed yet; run the node again later to see receipts",
            unconfirmed.len()
        );
    }
    if node.mailed() > 0 {
        println!(
            "{} message(s) left as offline mail at the bridge",
            node.mailed()
        );
    }
    if node.rejected() > 0 {
        println!(
            "rejected {} frame(s) that failed verification",
            node.rejected()
        );
    }
    Ok(())
}

fn discovery_port(flags: &Flags) -> Result<u16, String> {
    match flags.one("discovery-port")? {
        None => Ok(lan::DISCOVERY_PORT),
        Some(text) => text
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("--discovery-port: '{text}' is not a port")),
    }
}

/// Look for a discoverable bridge: on this machine first, then by broadcast.
fn find_bridge(flags: &Flags) -> Result<(SocketAddr, NodeId), String> {
    let port = discovery_port(flags)?;
    let wanted = flags.one("bridge")?.map(parse_node_id_hex).transpose()?;
    let mut found = Vec::new();
    for ip in [[127, 0, 0, 1], [255, 255, 255, 255]] {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let target = SocketAddr::from((ip, port));
        match lan::find(target, nonce, wanted, Duration::from_secs(1)) {
            Ok(list) => found = list,
            // No network to broadcast on is not fatal if nothing else is wrong.
            Err(e) => eprintln!("discovery via {target}: {e}"),
        }
        if !found.is_empty() {
            break;
        }
    }
    match found.as_slice() {
        [] => {
            Err("no bridge found; start one with --discoverable, or give --connect IP:PORT".into())
        }
        [one] => {
            println!("found bridge {} at {}", one.id, one.addr);
            Ok((one.addr, one.id))
        }
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|f| format!("  {} at {}", f.id, f.addr))
                .collect();
            Err(format!(
                "several bridges answered; choose one with --bridge ID:\n{}",
                list.join("\n")
            ))
        }
    }
}

/// Typed lines go out, incoming ones are printed. After the input ends, keep
/// listening for `linger` so answers and receipts can still arrive.
fn run_chat(mut chat: Chat, to: Option<&str>, linger: Duration) -> Result<(), String> {
    let lost = |e: std::io::Error| format!("connection lost: {e}");
    let show = |lines: Vec<String>| lines.iter().for_each(|l| println!("{l}"));
    println!("chat: type and press Enter; /help for commands");
    if let Some(who) = to {
        show(chat.to(who).show);
    }

    // Bounded, so a huge paste waits for the network instead of piling up.
    let (tx, rx) = mpsc::sync_channel::<String>(64);
    thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            // One line, never more than 64 KiB of it at once.
            match (&mut input).take(64 * 1024).read_until(b'\n', &mut bytes) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if tx
                .send(String::from_utf8_lossy(&bytes).into_owned())
                .is_err()
            {
                break;
            }
        }
    });

    let mut input_ended: Option<Instant> = None;
    loop {
        match rx.try_recv() {
            Ok(line) => {
                let reply = chat.line(&line).map_err(lost)?;
                show(reply.show);
                if reply.quit {
                    break;
                }
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                input_ended.get_or_insert_with(Instant::now);
            }
        }
        show(chat.poll().map_err(lost)?);
        if input_ended.is_some_and(|t| t.elapsed() >= linger) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if chat.unconfirmed() > 0 {
        println!("* {} message(s) not confirmed yet", chat.unconfirmed());
    }
    Ok(())
}

fn run_id(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(args, &[], &["identity-file"])?;
    let path = flags
        .one("identity-file")?
        .ok_or("--identity-file is required")?;
    let (identity, created) = load_or_create(Path::new(path))?;
    println!("{}", identity.node_id());
    if created {
        eprintln!("created a new identity in {path} (keep this file private)");
    }
    Ok(())
}

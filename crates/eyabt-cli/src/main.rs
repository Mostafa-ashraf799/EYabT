// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! `eyabt-cli`: run a bridge or a demo node.
//!
//! ```text
//! eyabt-cli bridge --enable --local-listen 127.0.0.1:7001 --tunnel-listen 127.0.0.1:7100
//! eyabt-cli bridge --enable --local-listen 127.0.0.1:7002 --tunnel-connect 127.0.0.1:7100
//! eyabt-cli node --name alice --connect 127.0.0.1:7001 --send bob:hello
//! eyabt-cli node --name bob   --connect 127.0.0.1:7002 --wait 10
//! ```

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{
    ensure_loopback_or_allowed, load_or_create, parse_node_id_hex, BridgeRunner, NodeClient,
    TunnelMode,
};
use eyabt_secure::SecureConfig;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const USAGE: &str = "\
eyabt-cli — EYabT demo node and bridge (v0.3: the bridge tunnel is encrypted)

USAGE:
  eyabt-cli id --identity-file FILE
  eyabt-cli bridge --enable --identity-file FILE
                   (--tunnel-listen ADDR | --tunnel-connect ADDR)
                   (--tunnel-peer ID | --tunnel-any-peer) [options]
  eyabt-cli node --identity-file FILE --connect ADDR [options]

ID:
  Prints this node's ID (creating the identity file on first use). Share the
  ID, never the file: whoever holds the file can impersonate you.

BRIDGE OPTIONS:
  --enable               turn the bridge on (it is OFF by default; this is your consent)
  --identity-file FILE   this bridge's long-term key (created if missing, mode 0600)
  --tunnel-peer ID       only accept the remote bridge with this 64-hex node ID (recommended)
  --tunnel-any-peer      accept any remote bridge that authenticates (encrypted, but
                         you do not know WHO is on the other end)
  --local-listen ADDR    where local neighbours connect        [127.0.0.1:7001]
  --tunnel-listen ADDR   wait for the remote bridge on ADDR
  --tunnel-connect ADDR  connect to the remote bridge at ADDR
  --allow-broadcast      also carry broadcast frames over the tunnel
  --run-secs N           stop after N seconds (default: run until killed)
  --insecure-plaintext   allow a non-loopback --local-listen (local links are NOT
                         encrypted; the tunnel always is)

NODE OPTIONS:
  --identity-file FILE   this node's long-term key (created if missing, mode 0600)
  --connect ADDR         the bridge (or node) to connect to
  --send ID:TEXT         send TEXT to the node with 64-hex ID (repeatable); the
                         message is signed and end-to-end encrypted
  --wait N               keep listening for N seconds after sending [5]
  --insecure-plaintext   allow a non-loopback address (the link is not encrypted;
                         message bodies still are, headers are not)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("bridge") => run_bridge(&args[1..]),
        Some("node") => run_node(&args[1..]),
        Some("id") => run_id(&args[1..]),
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

fn run_bridge(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(
        args,
        &[
            "enable",
            "allow-broadcast",
            "insecure-plaintext",
            "tunnel-any-peer",
        ],
        &[
            "local-listen",
            "tunnel-listen",
            "tunnel-connect",
            "run-secs",
            "identity-file",
            "tunnel-peer",
        ],
    )?;

    if !flags.has("enable") {
        return Err(
            "the bridge is off by default; pass --enable to confirm you want to carry \
             traffic between two networks"
                .into(),
        );
    }
    let insecure = flags.has("insecure-plaintext");

    let local_addr = parse_addr(
        flags.one("local-listen")?.unwrap_or("127.0.0.1:7001"),
        "--local-listen",
    )?;
    ensure_loopback_or_allowed(&local_addr, insecure)?;

    let identity_path = flags
        .one("identity-file")?
        .ok_or("--identity-file is required (the tunnel authenticates with it)")?;
    let (identity, created) = load_or_create(Path::new(identity_path))?;
    let identity = Arc::new(identity);

    let secure_config = match (flags.one("tunnel-peer")?, flags.has("tunnel-any-peer")) {
        (Some(hex), false) => SecureConfig::pinned(parse_node_id_hex(hex)?),
        (None, true) => SecureConfig::any_peer(),
        _ => {
            return Err("give exactly one of --tunnel-peer ID or --tunnel-any-peer".into());
        }
    };

    // The tunnel is encrypted, so it may cross the internet: no loopback check.
    let tunnel = match (flags.one("tunnel-listen")?, flags.one("tunnel-connect")?) {
        (Some(listen), None) => {
            let addr = parse_addr(listen, "--tunnel-listen")?;
            TunnelMode::listen(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?
        }
        (None, Some(connect)) => TunnelMode::connect(parse_addr(connect, "--tunnel-connect")?),
        _ => return Err("give exactly one of --tunnel-listen or --tunnel-connect".into()),
    };

    let run_for = flags
        .one("run-secs")?
        .map(|s| parse_secs(s, "--run-secs"))
        .transpose()?
        .map(Duration::from_secs);

    let config = BridgeConfig {
        enabled: true,
        allow_broadcast: flags.has("allow-broadcast"),
        ..BridgeConfig::default()
    };
    let mut runner = BridgeRunner::new(config, local_addr, tunnel, identity.clone(), secure_config)
        .map_err(|e| format!("cannot listen on {local_addr}: {e}"))?;

    println!("bridge ON — local neighbours: {local_addr}");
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
    println!("tunnel: encrypted (Noise XX) and mutually authenticated");
    println!("note: local neighbour links are not encrypted");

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
                "tunnel {} | peer {} | local links {} | to tunnel {} | to local {} | dropped {}",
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
            );
            if summary != last_summary {
                println!("{summary}");
                last_summary = summary;
            }
        }
    }
    Ok(())
}

fn run_node(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(
        args,
        &["insecure-plaintext"],
        &["identity-file", "connect", "send", "wait"],
    )?;
    let identity_path = flags
        .one("identity-file")?
        .ok_or("--identity-file is required")?;
    let (identity, _) = load_or_create(Path::new(identity_path))?;
    let identity = Arc::new(identity);
    let addr = parse_addr(
        flags.one("connect")?.ok_or("--connect is required")?,
        "--connect",
    )?;
    ensure_loopback_or_allowed(&addr, flags.has("insecure-plaintext"))?;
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

    let node = NodeClient::connect(identity.clone(), &addr)
        .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    println!("node {} connected to {addr}", identity.node_id());

    for (to, text) in &sends {
        node.send_text(*to, text)
            .map_err(|e| format!("send to {to} failed: {e}"))?;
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
                    msg.text
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(format!("connection lost: {e}")),
        }
    }
    if node.rejected() > 0 {
        println!(
            "rejected {} frame(s) that failed verification",
            node.rejected()
        );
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

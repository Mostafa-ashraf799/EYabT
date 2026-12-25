// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Ready-made tools on top of the SDK: send and receive files, run a gateway,
//! fetch a page through one.

use crate::{parse_secs, Flags};
use eyabt_cli::{printable, NodeClient};
use eyabt_sdk::{
    accept_certificate, change_passphrase, load_blocked, load_or_create, parse_node_id_hex,
    revocation, rotate, set_block, split_page, Event, Eyabt, GatewayPolicy, NodeId,
};
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const CONNECT_KEYS: [&str; 3] = ["identity-file", "connect", "bridge"];

/// Connect to a bridge at `IP:PORT`, or over `serial:/dev/...`.
pub(crate) fn connect(flags: &Flags) -> Result<NodeClient, String> {
    let identity_path = flags
        .one("identity-file")?
        .ok_or("--identity-file is required")?;
    let (identity, _) = load_or_create(Path::new(identity_path))?;
    let identity = Arc::new(identity);
    let target = flags.one("connect")?.ok_or("--connect is required")?;
    let pin = flags.one("bridge")?.map(parse_node_id_hex).transpose()?;
    let state_file = format!("{identity_path}.mail");
    let state = Path::new(&state_file);
    let node = if let Some(device) = target.strip_prefix("serial:") {
        NodeClient::connect_serial(identity, Path::new(device), state, pin)
    } else {
        let addr = crate::parse_addr(target, "--connect")?;
        match pin {
            Some(bridge) => NodeClient::connect_pinned(identity, &addr, state, bridge),
            None => NodeClient::connect_with_state(identity, &addr, state),
        }
    }
    .map_err(|e| format!("cannot connect to {target}: {e}"))?;
    node.set_blocked(load_blocked(Path::new(identity_path))?);
    if pin.is_none() {
        eprintln!("warning: any bridge is accepted; pass --bridge ID to allow only yours");
    }
    Ok(node)
}

fn flags(args: &[String], extra: &[&str]) -> Result<Flags, String> {
    let keys: Vec<&str> = CONNECT_KEYS.iter().chain(extra).copied().collect();
    Flags::parse(args, &[], &keys)
}

fn peer(flags: &Flags, name: &str) -> Result<NodeId, String> {
    parse_node_id_hex(
        flags
            .one(name)?
            .ok_or_else(|| format!("--{name} is required"))?,
    )
}

fn seconds(flags: &Flags, name: &str, default: u64) -> Result<Duration, String> {
    let n = flags
        .one(name)?
        .map(|s| parse_secs(s, &format!("--{name}")))
        .transpose()?
        .unwrap_or(default);
    Ok(Duration::from_secs(n))
}

/// Poll until `react` returns a result or `limit` passes.
fn pump<T>(
    app: &mut Eyabt,
    limit: Option<Duration>,
    mut react: impl FnMut(&mut Eyabt, Event) -> Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    let start = Instant::now();
    while limit.is_none_or(|l| start.elapsed() < l) {
        for e in app.poll().map_err(|e| format!("connection lost: {e}"))? {
            if let Some(done) = react(app, e)? {
                return Ok(Some(done));
            }
        }
        thread::sleep(Duration::from_millis(3));
    }
    Ok(None)
}

pub(crate) fn run_api(args: &[String]) -> Result<(), String> {
    let flags = flags(args, &[])?;
    crate::api::serve(Eyabt::new(connect(&flags)?))
}

pub(crate) fn run_send_file(args: &[String]) -> Result<(), String> {
    let flags = flags(args, &["to", "file", "wait"])?;
    let to = peer(&flags, "to")?;
    let file = flags.one("file")?.ok_or("--file is required")?;
    let wait = seconds(&flags, "wait", 600)?;
    let mut app = Eyabt::new(connect(&flags)?);
    let id = app
        .send_file(to, Path::new(file))
        .map_err(|e| format!("{file}: {e}"))?;
    println!("offered {file}; waiting for the other side to accept");
    pump(&mut app, Some(wait), |_, e| match e {
        Event::FileSent { id: i, .. } if i == id => Ok(Some(())),
        Event::FileFailed { id: i, why, .. } if i == id => Err(format!("failed: {why}")),
        _ => Ok(None),
    })?
    .ok_or("not finished in time")?;
    println!("sent and verified");
    Ok(())
}

pub(crate) fn run_receive(args: &[String]) -> Result<(), String> {
    let flags = flags(args, &["from", "dir", "wait"])?;
    let dir = flags.one("dir")?.ok_or("--dir is required")?.to_string();
    let allowed: Result<HashSet<NodeId>, String> = flags
        .all("from")
        .iter()
        .map(|s| parse_node_id_hex(s))
        .collect();
    let allowed = allowed?;
    if allowed.is_empty() {
        return Err("--from ID is required: only files from listed nodes are accepted".into());
    }
    let wait = seconds(&flags, "wait", 600)?;
    let mut app = Eyabt::new(connect(&flags)?);
    println!("node {} waiting for files", app.id());
    pump(&mut app, Some(wait), |app, e| {
        match e {
            Event::FileOffered {
                from,
                id,
                name,
                size,
            } => {
                if allowed.contains(&from) {
                    println!("receiving {} ({size} bytes)", printable(&name));
                    app.accept_file(from, id, Path::new(&dir))
                        .map_err(|e| format!("cannot receive: {e}"))?;
                } else {
                    println!("refused a file from {from}");
                    app.reject_file(from, id).map_err(|e| e.to_string())?;
                }
            }
            Event::FileReceived { path, .. } => {
                println!("saved {}", printable(&path.to_string_lossy()));
            }
            Event::FileFailed { why, .. } => println!("a transfer failed: {why}"),
            _ => {}
        }
        Ok(None::<()>)
    })?;
    Ok(())
}

pub(crate) fn run_gateway(args: &[String]) -> Result<(), String> {
    let flags = flags(args, &["user", "host", "minutes", "total-mb"])?;
    let mut policy = GatewayPolicy::new();
    let users: Result<HashSet<NodeId>, String> = flags
        .all("user")
        .iter()
        .map(|s| parse_node_id_hex(s))
        .collect();
    policy.users = users?;
    policy.hosts = flags.all("host").to_vec();
    if policy.users.is_empty() || policy.hosts.is_empty() {
        return Err(
            "give at least one --user ID and one --host NAME: there is no open proxy".into(),
        );
    }
    let number = |name: &str| -> Result<Option<u64>, String> {
        flags
            .one(name)?
            .map(|s| {
                s.parse()
                    .map_err(|_| format!("--{name}: '{s}' is not a number"))
            })
            .transpose()
    };
    if let Some(n) = number("total-mb")? {
        policy.total_bytes = n.saturating_mul(1024 * 1024);
    }
    let lifetime = number("minutes")?.map(|n| Duration::from_secs(n.saturating_mul(60)));
    policy.lifetime = lifetime;
    let mut app = Eyabt::new(connect(&flags)?);
    println!("gateway ON as {} — press Ctrl+C to stop", app.id());
    println!("allowed hosts: {}", policy.hosts.join(", "));
    app.enable_gateway(policy);
    let mut total = 0u64;
    pump(&mut app, lifetime, |_, e| {
        if let Event::GatewayUsed {
            user,
            url,
            status,
            bytes,
        } = e
        {
            total += bytes;
            println!(
                "{}… {} -> {status}, {bytes} bytes (total {total})",
                &user.to_string()[..16],
                printable(&url)
            );
        }
        Ok(None::<()>)
    })?;
    println!("gateway OFF");
    Ok(())
}

pub(crate) fn run_fetch(args: &[String]) -> Result<(), String> {
    let flags = flags(args, &["gateway", "url", "wait"])?;
    let gateway = peer(&flags, "gateway")?;
    let url = flags.one("url")?.ok_or("--url is required")?;
    let wait = seconds(&flags, "wait", 60)?;
    let mut app = Eyabt::new(connect(&flags)?);
    let id = app
        .request_gateway(gateway, url)
        .map_err(|e| e.to_string())?;
    let (status, body) = pump(&mut app, Some(wait), |_, e| match e {
        Event::Response {
            id: i,
            status,
            body,
            ..
        } if i == id => Ok(Some((status, body))),
        Event::RequestFailed { id: i, .. } if i == id => Err("the gateway did not answer".into()),
        _ => Ok(None),
    })?
    .ok_or("the gateway did not answer in time")?;
    if !(100..600).contains(&status) {
        let why = String::from_utf8_lossy(&body);
        return Err(match status {
            eyabt_sdk::STATUS_NO_SERVICE => "that node has no gateway turned on".into(),
            _ => printable(&why),
        });
    }
    let (kind, page) = split_page(&body);
    eprintln!("HTTP {status} {} ({} bytes)", printable(&kind), page.len());
    std::io::stdout().write_all(page).map_err(|e| e.to_string())
}

fn identity_file(flags: &Flags) -> Result<&Path, String> {
    flags
        .one("identity-file")?
        .map(Path::new)
        .ok_or_else(|| "--identity-file is required".into())
}

pub(crate) fn run_passwd(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(args, &["remove"], &["identity-file"])?;
    let sealed = change_passphrase(identity_file(&flags)?, flags.has("remove"))?;
    println!(
        "{}",
        if sealed {
            "the identity is now protected by your passphrase. If you forget it, it is gone."
        } else {
            "the passphrase was removed"
        }
    );
    Ok(())
}

/// `block`, `unblock` and `blocked`.
pub(crate) fn run_block(args: &[String], action: Option<bool>) -> Result<(), String> {
    let flags = Flags::parse(args, &[], &["identity-file", "id"])?;
    let file = identity_file(&flags)?;
    match action {
        Some(blocked) => {
            set_block(file, peer(&flags, "id")?, blocked)?;
            println!("done; programs already running see it after a restart");
        }
        None => load_blocked(file)?.iter().for_each(|id| println!("{id}")),
    }
    Ok(())
}

pub(crate) fn run_rotate(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(args, &[], &["identity-file"])?;
    let (id, certificate) = rotate(identity_file(&flags)?)?;
    println!("new node ID: {id}");
    println!("give your friends this certificate:\n{certificate}");
    Ok(())
}

pub(crate) fn run_revoke(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(args, &[], &["identity-file"])?;
    println!("{}", revocation(identity_file(&flags)?)?);
    eprintln!("keep it offline; give it to friends only if this key is lost or stolen");
    Ok(())
}

pub(crate) fn run_accept(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(args, &[], &["identity-file", "certificate"])?;
    let text = flags
        .one("certificate")?
        .ok_or("--certificate is required")?;
    let change = accept_certificate(identity_file(&flags)?, text)?;
    println!("old ID, now blocked: {}", change.old);
    match change.new {
        Some(new) => println!("replaced by: {new}\ncheck with your friend that they did this"),
        None => println!("retired with no replacement"),
    }
    Ok(())
}

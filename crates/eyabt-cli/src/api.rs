// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The local API: any language can drive a node by writing one JSON object per
//! line to `eyabt-cli api` and reading one per line back. It uses the process's
//! own pipes, so nothing is opened on the network. See `docs/API.md`.

use eyabt_sdk::{parse_node_id_hex, split_page, Event, Eyabt, GatewayPolicy, Id, NodeId};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_LINE: u64 = 4 * 1024 * 1024;
/// After the input ends, keep going this long so answers can arrive.
const LINGER: Duration = Duration::from_secs(2);

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn text<'a>(c: &'a Value, key: &str) -> Result<&'a str, String> {
    c[key].as_str().ok_or_else(|| format!("'{key}' is missing"))
}

fn node(c: &Value, key: &str) -> Result<NodeId, String> {
    parse_node_id_hex(text(c, key)?)
}

fn number(c: &Value) -> Result<Id, String> {
    unhex(text(c, "id")?)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "'id' must be 32 hex characters".into())
}

/// The bytes of a command: `"text"` or `"hex"`.
fn body(c: &Value) -> Result<Vec<u8>, String> {
    match (c["text"].as_str(), c["hex"].as_str()) {
        (Some(t), None) => Ok(t.as_bytes().to_vec()),
        (None, Some(h)) => unhex(h).ok_or_else(|| "bad 'hex'".into()),
        (None, None) => Ok(Vec::new()),
        _ => Err("give 'text' or 'hex', not both".into()),
    }
}

/// Add `data` as text when it is text, as hex otherwise.
fn with_data(mut v: Value, data: &[u8]) -> Value {
    match std::str::from_utf8(data) {
        Ok(t) => v["text"] = json!(t),
        Err(_) => v["hex"] = json!(hex(data)),
    }
    v
}

fn strings(c: &Value, key: &str) -> Vec<String> {
    c[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

/// Carry out one command and return what to add to the reply.
fn command(app: &mut Eyabt, c: &Value) -> Result<Value, String> {
    let io = |e: io::Error| e.to_string();
    let done = Ok(json!({}));
    let started = |id: Id| Ok(json!({ "id": hex(&id) }));
    match text(c, "cmd")? {
        "send" => {
            let id = app
                .send_message(node(c, "to")?, text(c, "text")?)
                .map_err(io)?;
            started(id)
        }
        "send_file" => {
            let id = app
                .send_file(node(c, "to")?, Path::new(text(c, "path")?))
                .map_err(io)?;
            started(id)
        }
        "accept_file" => {
            let path = app
                .accept_file(node(c, "from")?, number(c)?, Path::new(text(c, "dir")?))
                .map_err(io)?;
            Ok(json!({ "path": path.to_string_lossy() }))
        }
        "reject_file" => {
            app.reject_file(node(c, "from")?, number(c)?).map_err(io)?;
            done
        }
        "stream_open" => {
            let id = app
                .open_stream(node(c, "to")?, text(c, "name")?)
                .map_err(io)?;
            started(id)
        }
        "stream_accept" => {
            app.accept_stream(node(c, "from")?, number(c)?)
                .map_err(io)?;
            done
        }
        "stream_write" => {
            app.stream_write(node(c, "to")?, number(c)?, &body(c)?)
                .map_err(io)?;
            done
        }
        "stream_close" => {
            app.close_stream(node(c, "peer")?, number(c)?).map_err(io)?;
            done
        }
        "subscribe" => {
            app.subscribe(node(c, "to")?, text(c, "topic")?)
                .map_err(io)?;
            done
        }
        "unsubscribe" => {
            app.unsubscribe(node(c, "to")?, text(c, "topic")?)
                .map_err(io)?;
            done
        }
        "publish" => {
            let n = app.publish(text(c, "topic")?, &body(c)?).map_err(io)?;
            Ok(json!({ "subscribers": n }))
        }
        "register_service" => {
            app.register_service(text(c, "name")?).map_err(io)?;
            done
        }
        "unregister_service" => {
            app.unregister_service(text(c, "name")?);
            done
        }
        "discover" => {
            let peer = match c["to"].as_str() {
                Some(_) => Some(node(c, "to")?),
                None => None,
            };
            app.discover_services(peer).map_err(io)?;
            done
        }
        "request" => {
            let id = app
                .request(node(c, "to")?, text(c, "service")?, &body(c)?)
                .map_err(io)?;
            started(id)
        }
        "respond" => {
            let status = u16::try_from(c["status"].as_u64().unwrap_or(0))
                .map_err(|_| "bad 'status'".to_string())?;
            app.respond(node(c, "to")?, number(c)?, status, &body(c)?)
                .map_err(io)?;
            done
        }
        "gateway_on" => {
            let mut policy = GatewayPolicy::new();
            let users: Result<HashSet<NodeId>, String> = strings(c, "users")
                .iter()
                .map(|u| parse_node_id_hex(u))
                .collect();
            policy.users = users?;
            policy.hosts = strings(c, "hosts");
            if policy.users.is_empty() || policy.hosts.is_empty() {
                return Err("'users' and 'hosts' must both be listed".into());
            }
            if let Some(n) = c["minutes"].as_u64() {
                policy.lifetime = Some(Duration::from_secs(n.saturating_mul(60)));
            }
            if let Some(n) = c["total_mb"].as_u64() {
                policy.total_bytes = n.saturating_mul(1024 * 1024);
            }
            app.enable_gateway(policy);
            done
        }
        "gateway_off" => {
            app.disable_gateway();
            done
        }
        "fetch" => {
            let id = app
                .request_gateway(node(c, "gateway")?, text(c, "url")?)
                .map_err(io)?;
            started(id)
        }
        "status" => {
            let s = app.network_status();
            Ok(json!({
                "connected": s.connected,
                "node": s.node.to_string(),
                "bridge": s.bridge.map(|b| b.to_string()),
                "queued": s.queued,
                "rejected_frames": s.rejected_frames,
                "gateway_on": s.gateway_on,
                "gateway_bytes": s.gateway_bytes,
            }))
        }
        other => Err(format!("unknown cmd '{other}'")),
    }
}

fn event(e: Event) -> Value {
    let id = |i: Id| hex(&i);
    match e {
        Event::Message(m) => json!({
            "event": "message", "from": m.source.to_string(),
            "text": m.text, "encrypted": m.encrypted,
        }),
        Event::Delivered { to, id: i } => {
            json!({"event": "delivered", "to": to.to_string(), "id": id(i)})
        }
        Event::FileOffered {
            from,
            id: i,
            name,
            size,
        } => json!({
            "event": "file_offered", "from": from.to_string(), "id": id(i),
            "name": name, "size": size,
        }),
        Event::FileReceived { from, id: i, path } => json!({
            "event": "file_received", "from": from.to_string(), "id": id(i),
            "path": path.to_string_lossy(),
        }),
        Event::FileSent { to, id: i } => {
            json!({"event": "file_sent", "to": to.to_string(), "id": id(i)})
        }
        Event::FileFailed { peer, id: i, why } => json!({
            "event": "file_failed", "peer": peer.to_string(), "id": id(i), "why": why,
        }),
        Event::StreamOffered { from, id: i, name } => json!({
            "event": "stream_offered", "from": from.to_string(), "id": id(i), "name": name,
        }),
        Event::StreamOpened { peer, id: i } => {
            json!({"event": "stream_opened", "peer": peer.to_string(), "id": id(i)})
        }
        Event::StreamData { from, id: i, data } => with_data(
            json!({"event": "stream_data", "from": from.to_string(), "id": id(i)}),
            &data,
        ),
        Event::StreamClosed { peer, id: i } => {
            json!({"event": "stream_closed", "peer": peer.to_string(), "id": id(i)})
        }
        Event::Subscribed { from, topic } => {
            json!({"event": "subscribed", "from": from.to_string(), "topic": topic})
        }
        Event::Published { from, topic, data } => with_data(
            json!({"event": "published", "from": from.to_string(), "topic": topic}),
            &data,
        ),
        Event::Services { from, names } => {
            json!({"event": "services", "from": from.to_string(), "names": names})
        }
        Event::Request {
            from,
            id: i,
            service,
            body,
        } => with_data(
            json!({
                "event": "request", "from": from.to_string(), "id": id(i), "service": service,
            }),
            &body,
        ),
        Event::Response {
            from,
            id: i,
            status,
            body,
        } => {
            let v = json!({
                "event": "response", "from": from.to_string(), "id": id(i), "status": status,
            });
            // A gateway answer starts with its content type on a line.
            if (100..600).contains(&status) {
                let (kind, page) = split_page(&body);
                let mut v = with_data(v, page);
                v["content_type"] = json!(kind);
                v
            } else {
                with_data(v, &body)
            }
        }
        Event::RequestFailed { to, id: i } => {
            json!({"event": "request_failed", "to": to.to_string(), "id": id(i)})
        }
        Event::GatewayUsed {
            user,
            url,
            status,
            bytes,
        } => json!({
            "event": "gateway_used", "user": user.to_string(), "url": url,
            "status": status, "bytes": bytes,
        }),
    }
}

/// Read commands from stdin and write replies and events to stdout.
pub(crate) fn serve(mut app: Eyabt) -> Result<(), String> {
    let (tx, rx) = mpsc::sync_channel::<String>(64);
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            match (&mut input).take(MAX_LINE).read_until(b'\n', &mut bytes) {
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
    let mut out = io::stdout().lock();
    // The reader of our output went away: there is nobody left to serve.
    let mut say = move |v: Value| {
        writeln!(out, "{v}")
            .and_then(|()| out.flush())
            .map_err(|e| format!("output closed: {e}"))
    };
    say(json!({"event": "ready", "node": app.id().to_string()}))?;
    let mut ended: Option<Instant> = None;
    loop {
        match rx.try_recv() {
            Ok(line) if line.trim().is_empty() => {}
            Ok(line) => {
                let (reference, result) = match serde_json::from_str::<Value>(&line) {
                    Ok(c) => (c["ref"].clone(), command(&mut app, &c)),
                    Err(e) => (Value::Null, Err(format!("not JSON: {e}"))),
                };
                let mut reply = match result {
                    Ok(mut v) => {
                        v["ok"] = json!(true);
                        v
                    }
                    Err(e) => json!({"ok": false, "error": e}),
                };
                reply["ref"] = reference;
                say(reply)?;
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                ended.get_or_insert_with(Instant::now);
            }
        }
        for e in app.poll().map_err(|e| format!("connection lost: {e}"))? {
            say(event(e))?;
        }
        if ended.is_some_and(|t| t.elapsed() >= LINGER) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(3));
    }
}

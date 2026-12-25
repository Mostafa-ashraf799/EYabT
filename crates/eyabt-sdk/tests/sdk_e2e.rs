// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Files, streams, services and the gateway between two nodes and a real bridge.

use eyabt_bridge::{Bridge, BridgeConfig};
use eyabt_core::{Identity, Rng};
use eyabt_sdk::*;
use eyabt_secure::{Role, SecureConfig, SecureLink};
use eyabt_transport::{ClosedLink, Transport};
use eyabt_transport_tcp::TcpLink;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Net {
    stop: Arc<AtomicBool>,
    at: SocketAddr,
    dir: PathBuf,
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ident(n: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&[n; 32]))
}

impl Net {
    fn start(name: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let at = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        thread::spawn(move || {
            let config = BridgeConfig {
                enabled: true,
                relay_between_locals: true,
                ..BridgeConfig::default()
            };
            let mut bridge = Bridge::new(
                config,
                Arc::new(SystemClock),
                Vec::new(),
                Box::new(ClosedLink),
            );
            bridge.set_admission(Box::new(eyabt_e2e::admit));
            let mut pending: Vec<SecureLink> = Vec::new();
            while !done.load(Ordering::SeqCst) {
                if let Ok((stream, _)) = listener.accept() {
                    let link = SecureLink::new(
                        Box::new(TcpLink::from_stream(stream).unwrap()),
                        Role::Responder,
                        ident(1),
                        Arc::new(SystemClock),
                        SecureConfig::any_peer(),
                    )
                    .unwrap();
                    pending.push(link);
                }
                let mut i = 0;
                while i < pending.len() {
                    pending[i].advance_handshake();
                    if pending[i].is_ready() {
                        let link = pending.remove(i);
                        let peer = link.peer().unwrap();
                        bridge.add_local_peer(Box::new(link), peer);
                    } else {
                        i += 1;
                    }
                }
                bridge.poll();
                thread::sleep(Duration::from_millis(1));
            }
        });
        let dir = std::env::temp_dir().join(format!("eyabt-sdk-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { stop, at, dir }
    }

    fn app(&self, n: u8) -> Eyabt {
        let state = self.dir.join(format!("{n}.mail"));
        Eyabt::new(NodeClient::connect_with_state(ident(n), &self.at, &state).unwrap())
    }
}

/// Poll both, letting `react` answer events, until it returns true.
fn run(
    a: &mut Eyabt,
    b: &mut Eyabt,
    mut react: impl FnMut(&mut Eyabt, &mut Eyabt, bool, Event) -> bool,
) {
    let end = Instant::now() + Duration::from_secs(40);
    loop {
        for e in a.poll().unwrap() {
            if react(a, b, true, e) {
                return;
            }
        }
        for e in b.poll().unwrap() {
            if react(a, b, false, e) {
                return;
            }
        }
        assert!(Instant::now() < end, "timed out");
        thread::sleep(Duration::from_millis(2));
    }
}

fn noise(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    OsRng.fill_bytes(&mut v);
    v
}

#[test]
fn a_file_arrives_intact_only_after_consent_and_never_overwrites() {
    let net = Net::start("file");
    let (mut a, mut b) = (net.app(2), net.app(3));
    let data = noise(3_000_000);
    let source = net.dir.join("photo.bin");
    std::fs::write(&source, &data).unwrap();
    let inbox = net.dir.join("in");
    std::fs::create_dir_all(&inbox).unwrap();
    std::fs::write(inbox.join("photo.bin"), b"mine").unwrap();
    let id = a.send_file(b.id(), &source).unwrap();
    let (mut sent, mut got) = (false, None);
    run(&mut a, &mut b, |_, b, _, e| {
        match e {
            Event::FileOffered { from, id, size, .. } => {
                assert_eq!(size, data.len() as u64);
                b.accept_file(from, id, &net.dir.join("in")).unwrap();
            }
            Event::FileReceived { path, .. } => got = Some(path),
            Event::FileSent { id: done, .. } => {
                assert_eq!(done, id);
                sent = true;
            }
            Event::FileFailed { why, .. } => panic!("{why}"),
            _ => {}
        }
        sent && got.is_some()
    });
    let path = got.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), data);
    assert_eq!(path, inbox.join("1-photo.bin"));
    assert_eq!(std::fs::read(inbox.join("photo.bin")).unwrap(), b"mine");
}

#[test]
fn a_refused_file_leaves_nothing_behind() {
    let net = Net::start("refuse");
    let (mut a, mut b) = (net.app(2), net.app(3));
    let source = net.dir.join("x");
    std::fs::write(&source, b"data").unwrap();
    a.send_file(b.id(), &source).unwrap();
    run(&mut a, &mut b, |_, b, from_a, e| match e {
        Event::FileOffered { from, id, .. } => {
            b.reject_file(from, id).unwrap();
            false
        }
        Event::FileFailed { .. } => from_a,
        _ => false,
    });
}

#[test]
fn streams_topics_and_services() {
    let net = Net::start("svc");
    let (mut a, mut b) = (net.app(2), net.app(3));
    let (alice, bob) = (a.id(), b.id());

    // Discovery by broadcast, then a request with a large answer.
    b.register_service("files.list").unwrap();
    a.discover_services(None).unwrap();
    let big = noise(1_000_000);
    run(&mut a, &mut b, |a, b, _, e| {
        match e {
            Event::Services { from, names } => {
                assert_eq!((from, names), (bob, vec!["files.list".to_string()]));
                a.request(bob, "files.list", b"?").unwrap();
            }
            Event::Request { from, id, body, .. } => {
                assert_eq!(body, b"?");
                b.respond(from, id, 0, &big).unwrap();
                assert!(b.respond(from, id, 0, b"twice").is_err());
            }
            Event::Response { status, body, .. } => {
                assert_eq!((status, body.len()), (0, big.len()));
                assert!(body == big);
                return true;
            }
            _ => {}
        }
        false
    });

    // An unknown service says so.
    a.request(bob, "nope", b"").unwrap();
    run(
        &mut a,
        &mut b,
        |_, _, _, e| matches!(e, Event::Response { status, .. } if status == STATUS_NO_SERVICE),
    );

    // A stream: nothing flows before the other side accepts.
    let id = a.open_stream(bob, "camera").unwrap();
    assert!(a.stream_write(bob, id, b"early").is_err());
    let data = noise(200_000);
    let mut got = Vec::new();
    run(&mut a, &mut b, |a, b, _, e| {
        match e {
            Event::StreamOffered { from, id, name } => {
                assert_eq!(name, "camera");
                b.accept_stream(from, id).unwrap();
            }
            Event::StreamOpened { peer, id } => {
                a.stream_write(peer, id, &data).unwrap();
                a.close_stream(peer, id).unwrap();
            }
            Event::StreamData { data, .. } => got.extend(data),
            Event::StreamClosed { .. } => return true,
            _ => {}
        }
        false
    });
    assert!(got == data);

    // Topics reach only subscribers.
    assert_eq!(a.publish("news", b"nobody").unwrap(), 0);
    b.subscribe(alice, "news").unwrap();
    run(&mut a, &mut b, |a, _, _, e| match e {
        Event::Subscribed { .. } => {
            assert_eq!(a.publish("news", b"hello").unwrap(), 1);
            false
        }
        Event::Published { data, .. } => data == b"hello",
        _ => false,
    });
}

#[test]
fn the_gateway_serves_only_who_and_where_it_was_told() {
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = web.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in web.incoming().flatten() {
            let mut stream = stream;
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let _ = stream
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nfrom the web");
        }
    });
    let net = Net::start("gw");
    let (mut a, mut b) = (net.app(2), net.app(3));
    let bob = b.id();
    let url = format!("http://127.0.0.1:{port}/page");

    let ask = |a: &mut Eyabt, b: &mut Eyabt, url: &str| {
        a.request_gateway(bob, url).unwrap();
        let mut answer = None;
        run(a, b, |_, _, _, e| {
            if let Event::Response { status, body, .. } = e {
                answer = Some((status, body));
            }
            answer.is_some()
        });
        answer.unwrap()
    };

    assert_eq!(
        ask(&mut a, &mut b, &url).0,
        STATUS_NO_SERVICE,
        "off by default"
    );

    let mut policy = GatewayPolicy::new();
    policy.hosts.push("127.0.0.1".into());
    b.enable_gateway(policy.clone());
    assert_eq!(
        ask(&mut a, &mut b, &url).0,
        STATUS_DENIED,
        "not a listed user"
    );

    policy.users.insert(a.id());
    b.enable_gateway(policy.clone());
    // Listed user and host, but the address is private.
    assert_eq!(ask(&mut a, &mut b, "http://127.0.0.1/").0, STATUS_FAILED);
    assert_eq!(ask(&mut a, &mut b, "http://localhost/").0, STATUS_DENIED);

    policy.allow_private = true;
    b.enable_gateway(policy);
    let (status, body) = ask(&mut a, &mut b, &url);
    let (kind, page) = split_page(&body);
    assert_eq!(
        (status, kind.as_str(), page),
        (200, "text/plain", &b"from the web"[..])
    );
    assert!(b.network_status().gateway_bytes > 0);

    b.disable_gateway();
    assert_eq!(ask(&mut a, &mut b, &url).0, STATUS_NO_SERVICE);
}

#[test]
fn hostile_messages_cannot_break_the_app() {
    let net = Net::start("hostile");
    let (mut a, mut b) = (net.app(2), net.app(3));
    let bob = b.id();
    let raw = a.node();
    // Agree keys, then send junk and forged progress straight down the session.
    let end = Instant::now() + Duration::from_secs(10);
    while !raw.open_session(bob).unwrap() {
        raw.try_recv().unwrap();
        b.poll().unwrap();
        assert!(Instant::now() < end);
    }
    for kind in 0..=40u8 {
        let mut junk = vec![kind];
        junk.extend(noise(usize::from(kind) * 7));
        raw.send_data(bob, &junk).unwrap();
        thread::sleep(Duration::from_millis(30));
    }
    // It still works afterwards.
    a.send_message(bob, "still here?").unwrap();
    run(
        &mut a,
        &mut b,
        |_, _, _, e| matches!(e, Event::Message(m) if m.text == "still here?"),
    );
}

#[test]
fn a_blocked_node_is_not_heard_and_the_state_file_is_encrypted() {
    let net = Net::start("block");
    let (mut a, mut b) = (net.app(2), net.app(3));
    let bob = b.id();
    a.send_message(bob, "hello").unwrap();
    run(&mut a, &mut b, |_, _, _, e| {
        matches!(e, Event::Delivered { .. })
    });
    let state = std::fs::read(net.dir.join("2.mail")).unwrap();
    assert!(state.starts_with(b"EYST1"));
    b.node().set_blocked([a.id()].into());
    a.send_message(bob, "again").unwrap();
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        for e in a.poll().unwrap() {
            assert!(!matches!(e, Event::Delivered { .. }), "no receipt");
        }
        for e in b.poll().unwrap() {
            assert!(!matches!(e, Event::Message(_)), "not shown");
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(b.send_message(a.id(), "x").is_err());
    // Another identity cannot read the state.
    let wrong = NodeClient::connect_with_state(ident(9), &net.at, &net.dir.join("2.mail"));
    assert!(wrong.is_err());
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! What someone between a node and its bridge can see and do.

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{BridgeRunner, NodeClient, TunnelMode};
use eyabt_core::Identity;
use eyabt_secure::SecureConfig;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn ident(n: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&[n; 32]))
}

fn bridge() -> (SocketAddr, Arc<AtomicBool>) {
    let cfg = BridgeConfig {
        enabled: true,
        relay_between_locals: true,
        ..BridgeConfig::default()
    };
    let mut runner = BridgeRunner::new(
        cfg,
        loopback(),
        TunnelMode::listen(loopback()).unwrap(),
        ident(1),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let at = runner.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    thread::spawn(move || {
        while !flag.load(Ordering::SeqCst) {
            if runner.tick() == 0 {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });
    (at, stop)
}

fn copy(mut from: TcpStream, mut to: TcpStream, seen: Arc<Mutex<Vec<u8>>>) {
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = from.read(&mut buf) {
        seen.lock().unwrap().extend_from_slice(&buf[..n]);
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
}

/// A man in the middle that forwards and records everything.
type Recording = Arc<Mutex<Vec<u8>>>;

fn tap(to: SocketAddr) -> (SocketAddr, Recording, Recording) {
    let listener = TcpListener::bind(loopback()).unwrap();
    let at = listener.local_addr().unwrap();
    let (up, down) = (Arc::default(), Arc::default());
    let (u, d): (Recording, Recording) = (Arc::clone(&up), Arc::clone(&down));
    thread::spawn(move || {
        for client in listener.incoming() {
            let client = client.unwrap();
            let server = TcpStream::connect(to).unwrap();
            let (c2, s2) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            let (u, d) = (u.clone(), d.clone());
            thread::spawn(move || copy(client, server, u));
            thread::spawn(move || copy(s2, c2, d));
        }
    });
    (at, up, down)
}

fn state(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("eyabt-link-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn an_eavesdropper_sees_no_identities_and_a_recording_is_worthless() {
    let (at, stop) = bridge();
    let (tapped, up, down) = tap(at);
    let alice = NodeClient::connect(ident(11), &tapped).unwrap();
    let bob = NodeClient::connect(ident(12), &tapped).unwrap();
    alice.send_text(bob.id(), "quiet words").unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    while got.is_empty() {
        alice.try_recv().unwrap();
        got.extend(bob.try_recv().unwrap());
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    let recorded_up = up.lock().unwrap().clone();
    for bytes in [&recorded_up, &down.lock().unwrap().clone()] {
        assert!(bytes.len() > 2_000);
        for secret in [alice.id().0.as_slice(), &bob.id().0, b"quiet words"] {
            assert!(!contains(bytes, secret), "visible on the wire");
        }
    }

    // Play Alice's side again: the bridge's fresh keys make it noise.
    let mut replay = TcpStream::connect(at).unwrap();
    // The bridge may hang up while we are still writing: that is a pass.
    let _ = replay.write_all(&recorded_up);
    replay
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buf = [0u8; 65_536];
    let closed = loop {
        match replay.read(&mut buf) {
            Ok(0) => break true,
            Ok(_) => {}
            // Anything but "still open and quiet" means it hung up.
            Err(e) => {
                break !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
            }
        }
    };
    assert!(closed, "the bridge kept a replayed connection");
    stop.store(true, Ordering::SeqCst);
}

#[test]
fn a_pinned_node_refuses_any_other_bridge() {
    let (at, stop) = bridge();
    let path = state("pin");
    let wrong = ident(99).node_id();
    assert!(NodeClient::connect_pinned(ident(11), &at, &path, wrong).is_err());
    let node = NodeClient::connect_pinned(ident(11), &at, &path, ident(1).node_id()).unwrap();
    assert_eq!(node.bridge_id(), Some(ident(1).node_id()));
    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(path);
}

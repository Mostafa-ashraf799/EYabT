// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Writing to someone who is not connected: the bridge holds the sealed mail.

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{BridgeRunner, NodeClient, Received, TunnelMode};
use eyabt_core::Identity;
use eyabt_secure::SecureConfig;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn ident(n: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&[n; 32]))
}

struct Net {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<BridgeRunner>>,
    a: SocketAddr,
    b: SocketAddr,
    dir: PathBuf,
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Net {
    fn start(name: &str) -> Self {
        let cfg = BridgeConfig {
            enabled: true,
            relay_between_locals: true,
            ..BridgeConfig::default()
        };
        let listen = TunnelMode::listen(loopback()).unwrap();
        let r2 = BridgeRunner::new(
            cfg.clone(),
            loopback(),
            listen,
            ident(2),
            SecureConfig::pinned(ident(1).node_id()),
        )
        .unwrap();
        let tunnel = r2.tunnel_listen_addr().unwrap();
        let r1 = BridgeRunner::new(
            cfg,
            loopback(),
            TunnelMode::connect(tunnel),
            ident(1),
            SecureConfig::pinned(ident(2).node_id()),
        )
        .unwrap();
        let (a, b) = (r1.local_addr().unwrap(), r2.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let handles = [r1, r2]
            .into_iter()
            .map(|mut r| {
                let stop = stop.clone();
                thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        if r.tick() == 0 {
                            thread::sleep(Duration::from_millis(2));
                        }
                    }
                    r
                })
            })
            .collect();
        let dir = std::env::temp_dir().join(format!("eyabt-mail-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            stop,
            handles,
            a,
            b,
            dir,
        }
    }

    fn node(&self, n: u8, at: SocketAddr) -> NodeClient {
        NodeClient::connect_with_state(ident(n), &at, &self.dir.join(format!("{n}.mail"))).unwrap()
    }
}

fn poll(node: &NodeClient, into: &mut Vec<Received>) {
    while let Some(m) = node.try_recv().unwrap() {
        into.push(m);
    }
}

/// Talk once while both are online, so they swap prekeys.
fn introduce(alice: &NodeClient, bob: &NodeClient) {
    let end = Instant::now() + Duration::from_secs(15);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    alice.send_text(bob.id(), "hi").unwrap();
    while !(alice.can_mail(&bob.id()) && bob.can_mail(&alice.id()) && !b.is_empty()) {
        poll(alice, &mut a);
        poll(bob, &mut b);
        assert!(Instant::now() < end, "never exchanged prekeys");
        thread::sleep(Duration::from_millis(5));
    }
}

fn receive_for(node: &NodeClient, time: Duration) -> Vec<Received> {
    let end = Instant::now() + time;
    let mut got = Vec::new();
    while Instant::now() < end {
        poll(node, &mut got);
        thread::sleep(Duration::from_millis(5));
    }
    got
}

#[test]
fn mail_waits_at_the_bridge_and_survives_both_restarts() {
    let net = Net::start("restart");
    let (alice, bob) = (net.node(11, net.a), net.node(12, net.b));
    introduce(&alice, &bob);
    let (alice_id, bob_id) = (alice.id(), bob.id());
    drop(bob);
    drop(alice);

    // Alice comes back alone. Bob is away, so after a moment her text becomes mail.
    let alice = net.node(11, net.a);
    alice.send_text(bob_id, "see you tomorrow").unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while alice.mailed() == 0 {
        let _ = alice.try_recv().unwrap();
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(500));
    drop(alice); // the sender leaves before Bob returns

    let state = net.dir.join("12.mail");
    let before = std::fs::metadata(&state).unwrap().len();
    let bob = net.node(12, net.b);
    let got = receive_for(&bob, Duration::from_secs(2));
    // The accepted mail is on disk, so a crash now cannot make it replayable.
    assert!(std::fs::metadata(&state).unwrap().len() > before);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].text, "see you tomorrow");
    assert_eq!(got[0].source, alice_id);
    assert!(got[0].encrypted);
    assert_eq!(bob.rejected(), 0);
    drop(bob);

    // Coming back again does not deliver it twice.
    let bob = net.node(12, net.b);
    assert!(receive_for(&bob, Duration::from_millis(800)).is_empty());
}

#[test]
fn without_a_prekey_there_is_no_offline_mail() {
    let net = Net::start("stranger");
    let alice = net.node(11, net.a);
    let stranger = ident(30).node_id();
    assert!(!alice.can_mail(&stranger));
    assert!(alice.send_offline(stranger, "hello?").is_err());
}

#[test]
fn a_damaged_state_file_is_not_silently_replaced() {
    let net = Net::start("damaged");
    let path = net.dir.join("x.mail");
    std::fs::write(&path, b"not a state file").unwrap();
    assert!(NodeClient::connect_with_state(ident(11), &net.a, &path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"not a state file");
}

#[test]
fn the_sender_learns_that_a_message_arrived() {
    let net = Net::start("receipt");
    let (alice, bob) = (net.node(11, net.a), net.node(12, net.b));
    introduce(&alice, &bob);
    let id = alice.send_text(bob.id(), "got this?").unwrap();
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let mut confirmed = Vec::new();
    let end = Instant::now() + Duration::from_secs(5);
    while !confirmed.contains(&(bob.id(), id)) {
        poll(&alice, &mut a);
        poll(&bob, &mut b);
        confirmed.extend(alice.take_delivered());
        assert!(Instant::now() < end, "no receipt");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(b.iter().any(|m| m.text == "got this?"));
}

#[test]
fn a_message_to_a_peer_that_just_vanished_is_resent_as_mail_and_confirmed() {
    let net = Net::start("vanished");
    let (alice, bob) = (net.node(11, net.a), net.node(12, net.b));
    introduce(&alice, &bob);
    let (alice_id, bob_id) = (alice.id(), bob.id());
    receive_for(&alice, Duration::from_millis(300)); // earlier receipts
    alice.take_delivered();
    drop(bob); // Alice still has a live session and does not know
    thread::sleep(Duration::from_millis(200));

    let id = alice.send_text(bob_id, "are you there?").unwrap();
    assert_eq!(alice.mailed(), 0);
    let end = Instant::now() + Duration::from_secs(10);
    while alice.mailed() == 0 {
        let _ = alice.try_recv().unwrap();
        assert!(Instant::now() < end, "never resent");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(500));
    drop(alice);

    let bob = net.node(12, net.b);
    let got = receive_for(&bob, Duration::from_secs(2));
    let texts: Vec<&str> = got.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(texts, ["are you there?"]);
    assert_eq!(got[0].source, alice_id);
    drop(bob);

    // The receipt waited for Alice, who has restarted since sending.
    let alice = net.node(11, net.a);
    receive_for(&alice, Duration::from_secs(2));
    assert_eq!(alice.take_delivered(), [(bob_id, id)]);
}

#[test]
fn a_resend_after_a_slow_receipt_is_shown_only_once() {
    let net = Net::start("twice");
    let (alice, bob) = (net.node(11, net.a), net.node(12, net.b));
    introduce(&alice, &bob);
    receive_for(&alice, Duration::from_millis(500)); // read earlier receipts
    alice.send_text(bob.id(), "only once").unwrap();
    // Bob gets it and confirms, but Alice is busy and does not read in time.
    let mut got = receive_for(&bob, Duration::from_millis(4500));
    assert_eq!(alice.mailed(), 0);
    let _ = alice.try_recv().unwrap();
    assert_eq!(alice.mailed(), 1, "expected a resend");
    got.extend(receive_for(&bob, Duration::from_secs(1)));
    let copies = got.iter().filter(|m| m.text == "only once").count();
    assert_eq!(copies, 1);
}

#[test]
fn neighbours_on_the_same_bridge_can_talk_and_leave_mail() {
    let net = Net::start("same-bridge");
    let (alice, bob) = (net.node(11, net.a), net.node(12, net.a));
    let carol = net.node(13, net.a);
    introduce(&alice, &bob);
    let bob_id = bob.id();
    assert!(receive_for(&carol, Duration::from_millis(300)).is_empty());
    assert_eq!(carol.rejected(), 0);
    drop(bob);
    thread::sleep(Duration::from_millis(200));

    alice.send_offline(bob_id, "next door").unwrap();
    thread::sleep(Duration::from_millis(300));
    let bob = net.node(12, net.a);
    let got = receive_for(&bob, Duration::from_secs(2));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].text, "next door");
}

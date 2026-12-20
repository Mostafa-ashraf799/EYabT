// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The same two-island scenario as the bridge tests, but over real TCP sockets
//! on localhost: two bridges, a real tunnel, and demo nodes.

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{BridgeRunner, NodeClient, Received, TunnelMode};
use eyabt_core::Identity;
use eyabt_secure::SecureConfig;
use std::net::SocketAddr;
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

/// Bridge 1 is identity 1, bridge 2 is identity 2; each pins the other.
fn pinned_pair() -> (SecureConfig, SecureConfig) {
    (
        SecureConfig::pinned(ident(2).node_id()),
        SecureConfig::pinned(ident(1).node_id()),
    )
}

fn cfg() -> BridgeConfig {
    BridgeConfig {
        enabled: true,
        ..BridgeConfig::default()
    }
}

/// Run a bridge on its own thread until `stop` is set.
fn spawn(mut runner: BridgeRunner, stop: Arc<AtomicBool>) -> JoinHandle<BridgeRunner> {
    thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            if runner.tick() == 0 {
                thread::sleep(Duration::from_millis(2));
            }
        }
        runner
    })
}

fn wait_for(node: &NodeClient) -> Received {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(msg) = node.try_recv().unwrap() {
            return msg;
        }
        assert!(Instant::now() < deadline, "timed out waiting for a message");
        thread::sleep(Duration::from_millis(5));
    }
}

fn assert_nothing_arrives(node: &NodeClient) {
    thread::sleep(Duration::from_millis(300));
    assert_eq!(node.try_recv().unwrap(), None);
}

struct Setup {
    stop: Arc<AtomicBool>,
    handle1: JoinHandle<BridgeRunner>,
    handle2: JoinHandle<BridgeRunner>,
    alice: NodeClient,
    bob: NodeClient,
}

impl Setup {
    /// Bridge 2 listens for the tunnel; bridge 1 connects to it.
    fn new() -> Self {
        let (pin_for_1, pin_for_2) = pinned_pair();
        let runner2 = BridgeRunner::new(
            cfg(),
            loopback(),
            TunnelMode::listen(loopback()).unwrap(),
            ident(2),
            pin_for_2,
        )
        .unwrap();
        let tunnel_addr = runner2.tunnel_listen_addr().unwrap();
        let local2 = runner2.local_addr().unwrap();
        let runner1 = BridgeRunner::new(
            cfg(),
            loopback(),
            TunnelMode::connect(tunnel_addr),
            ident(1),
            pin_for_1,
        )
        .unwrap();
        let local1 = runner1.local_addr().unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let handle1 = spawn(runner1, stop.clone());
        let handle2 = spawn(runner2, stop.clone());

        let alice = NodeClient::connect("alice", &local1).unwrap();
        let bob = NodeClient::connect("bob", &local2).unwrap();
        Self {
            stop,
            handle1,
            handle2,
            alice,
            bob,
        }
    }

    /// Resend until the first message gets through: the tunnel connects asynchronously.
    fn first_delivery(&self, from: &NodeClient, to: &NodeClient, to_name: &str) -> Received {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            from.send_text(to_name, "ping").unwrap();
            let wait_until = Instant::now() + Duration::from_millis(300);
            while Instant::now() < wait_until {
                if let Some(msg) = to.try_recv().unwrap() {
                    return msg;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(Instant::now() < deadline, "tunnel never came up");
        }
    }

    fn finish(self) -> (BridgeRunner, BridgeRunner) {
        self.stop.store(true, Ordering::SeqCst);
        (self.handle1.join().unwrap(), self.handle2.join().unwrap())
    }
}

#[test]
fn alice_reaches_bob_over_a_real_tcp_tunnel_and_back() {
    let s = Setup::new();

    let got = s.first_delivery(&s.alice, &s.bob, "bob");
    assert_eq!(got.source, s.alice.id());
    assert_eq!(got.text, "ping");
    assert_eq!(got.hop_limit, 6, "two bridges each used one hop");

    // Bob replies through the routes the bridges learned.
    s.bob.send_text("alice", "pong").unwrap();
    let reply = wait_for(&s.alice);
    assert_eq!(reply.source, s.bob.id());
    assert_eq!(reply.text, "pong");

    let (b1, b2) = s.finish();
    assert!(b1.bridge().stats().forwarded_to_tunnel >= 1);
    assert!(b2.bridge().stats().forwarded_to_local >= 1);
}

#[test]
fn bridge_is_off_until_enabled() {
    let off = BridgeConfig::default();
    assert!(!off.enabled);

    let (pin_for_1, pin_for_2) = pinned_pair();
    let runner2 = BridgeRunner::new(
        off,
        loopback(),
        TunnelMode::listen(loopback()).unwrap(),
        ident(2),
        pin_for_2,
    )
    .unwrap();
    let tunnel_addr = runner2.tunnel_listen_addr().unwrap();
    let local2 = runner2.local_addr().unwrap();
    let runner1 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::connect(tunnel_addr),
        ident(1),
        pin_for_1,
    )
    .unwrap();
    let local1 = runner1.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let h1 = spawn(runner1, stop.clone());
    let h2 = spawn(runner2, stop.clone());
    let alice = NodeClient::connect("alice", &local1).unwrap();
    let bob = NodeClient::connect("bob", &local2).unwrap();

    // Give the tunnel time to connect, then send: bridge 2 (disabled) must not deliver.
    thread::sleep(Duration::from_millis(500));
    for _ in 0..5 {
        alice.send_text("bob", "should not arrive").unwrap();
        thread::sleep(Duration::from_millis(50));
    }
    assert_nothing_arrives(&bob);

    stop.store(true, Ordering::SeqCst);
    let r2 = h2.join().unwrap();
    h1.join().unwrap();
    assert!(r2.bridge().stats().total_dropped() >= 1);
    assert_eq!(r2.bridge().stats().forwarded_to_local, 0);
}

#[test]
fn tunnel_reconnects_after_a_drop() {
    let s = Setup::new();
    s.first_delivery(&s.alice, &s.bob, "bob");

    // Stop both bridges, then throw bridge 1 away (this closes the tunnel on
    // bridge 2's side). Bob stays connected to bridge 2.
    s.stop.store(true, Ordering::SeqCst);
    let b1 = s.handle1.join().unwrap();
    let b2 = s.handle2.join().unwrap();
    let tunnel_addr = b2.tunnel_listen_addr().unwrap();
    drop(b1);
    drop(s.alice);

    // Restart bridge 2 as-is and bring up a brand-new bridge 1 that connects
    // to the same tunnel address: bridge 2 must accept the new tunnel by itself.
    let stop = Arc::new(AtomicBool::new(false));
    let h2 = spawn(b2, stop.clone());
    let new1 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::connect(tunnel_addr),
        ident(1),
        SecureConfig::pinned(ident(2).node_id()),
    )
    .unwrap();
    let local1 = new1.local_addr().unwrap();
    let h1 = spawn(new1, stop.clone());

    let alice = NodeClient::connect("alice", &local1).unwrap();
    let bob = s.bob;
    let deadline = Instant::now() + Duration::from_secs(8);
    let got = loop {
        alice.send_text("bob", "again").unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        let mut found = None;
        while Instant::now() < until && found.is_none() {
            found = bob.try_recv().unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        if let Some(msg) = found {
            break msg;
        }
        assert!(Instant::now() < deadline, "no delivery after reconnect");
    };
    assert_eq!(got.text, "again");

    stop.store(true, Ordering::SeqCst);
    h1.join().unwrap();
    h2.join().unwrap();
}

#[test]
fn each_bridge_learns_who_is_on_the_other_end() {
    let s = Setup::new();
    s.first_delivery(&s.alice, &s.bob, "bob");
    let (b1, b2) = s.finish();
    assert_eq!(b1.tunnel_peer(), Some(ident(2).node_id()));
    assert_eq!(b2.tunnel_peer(), Some(ident(1).node_id()));
}

#[test]
fn a_bridge_pinned_to_someone_else_never_carries_traffic() {
    // Bridge 2 expects identity 9, but bridge 1 is identity 1.
    let runner2 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::listen(loopback()).unwrap(),
        ident(2),
        SecureConfig::pinned(ident(9).node_id()),
    )
    .unwrap();
    let tunnel_addr = runner2.tunnel_listen_addr().unwrap();
    let local2 = runner2.local_addr().unwrap();
    let runner1 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::connect(tunnel_addr),
        ident(1),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let local1 = runner1.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let h1 = spawn(runner1, stop.clone());
    let h2 = spawn(runner2, stop.clone());
    let alice = NodeClient::connect("alice", &local1).unwrap();
    let bob = NodeClient::connect("bob", &local2).unwrap();

    thread::sleep(Duration::from_millis(500));
    for _ in 0..5 {
        alice.send_text("bob", "must not cross").unwrap();
        thread::sleep(Duration::from_millis(50));
    }
    assert_nothing_arrives(&bob);

    stop.store(true, Ordering::SeqCst);
    h1.join().unwrap();
    let r2 = h2.join().unwrap();
    // Bridge 1 accepts any peer, so it may hand frames to its (encrypted) link
    // before bridge 2's refusal reaches it. What matters is that bridge 2 never
    // accepts the peer and never delivers anything.
    assert_eq!(
        r2.tunnel_peer(),
        None,
        "the unwanted peer is never accepted"
    );
    assert_eq!(r2.bridge().stats().forwarded_to_local, 0);
}

#[test]
fn any_peer_mode_still_encrypts_and_delivers() {
    let runner2 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::listen(loopback()).unwrap(),
        ident(2),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let tunnel_addr = runner2.tunnel_listen_addr().unwrap();
    let local2 = runner2.local_addr().unwrap();
    let runner1 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::connect(tunnel_addr),
        ident(1),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let local1 = runner1.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let h1 = spawn(runner1, stop.clone());
    let h2 = spawn(runner2, stop.clone());
    let alice = NodeClient::connect("alice", &local1).unwrap();
    let bob = NodeClient::connect("bob", &local2).unwrap();

    let deadline = Instant::now() + Duration::from_secs(8);
    let got = loop {
        alice.send_text("bob", "hello").unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        let mut found = None;
        while Instant::now() < until && found.is_none() {
            found = bob.try_recv().unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        if let Some(msg) = found {
            break msg;
        }
        assert!(Instant::now() < deadline, "tunnel never came up");
    };
    assert_eq!(got.text, "hello");
    stop.store(true, Ordering::SeqCst);
    h1.join().unwrap();
    h2.join().unwrap();
}

#[test]
fn an_idle_impostor_cannot_keep_the_real_peer_out() {
    use std::net::TcpStream;

    let (pin_for_1, pin_for_2) = pinned_pair();
    let runner2 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::listen(loopback()).unwrap(),
        ident(2),
        pin_for_2,
    )
    .unwrap();
    let tunnel_addr = runner2.tunnel_listen_addr().unwrap();
    let local2 = runner2.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let h2 = spawn(runner2, stop.clone());

    // An attacker connects first and then says nothing.
    let _squatter = TcpStream::connect(tunnel_addr).unwrap();
    thread::sleep(Duration::from_millis(200));

    // The real peer arrives afterwards and must still get through.
    let runner1 = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::connect(tunnel_addr),
        ident(1),
        pin_for_1,
    )
    .unwrap();
    let local1 = runner1.local_addr().unwrap();
    let h1 = spawn(runner1, stop.clone());

    let alice = NodeClient::connect("alice", &local1).unwrap();
    let bob = NodeClient::connect("bob", &local2).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let got = loop {
        alice.send_text("bob", "through the squatter").unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        let mut found = None;
        while Instant::now() < until && found.is_none() {
            found = bob.try_recv().unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        if let Some(msg) = found {
            break msg;
        }
        assert!(Instant::now() < deadline, "squatter blocked the real peer");
    };
    assert_eq!(got.text, "through the squatter");
    stop.store(true, Ordering::SeqCst);
    h1.join().unwrap();
    h2.join().unwrap();
}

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
    alice_bridge_addr: SocketAddr,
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

        let alice = NodeClient::connect(ident(11), &local1).unwrap();
        let bob = NodeClient::connect(ident(12), &local2).unwrap();
        Self {
            stop,
            handle1,
            handle2,
            alice,
            bob,
            alice_bridge_addr: local1,
        }
    }

    /// Resend until the first message gets through: the tunnel connects asynchronously.
    fn first_delivery(&self, from: &NodeClient, to: &NodeClient) -> Received {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            from.send_text(to.id(), "ping").unwrap();
            let wait_until = Instant::now() + Duration::from_millis(300);
            while Instant::now() < wait_until {
                let _ = from.try_recv().unwrap(); // finishes the key exchange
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

    let got = s.first_delivery(&s.alice, &s.bob);
    assert_eq!(got.source, s.alice.id());
    assert_eq!(got.text, "ping");
    assert_eq!(got.hop_limit, 6, "two bridges each used one hop");

    // Bob replies through the routes the bridges learned.
    s.bob.send_text(ident(11).node_id(), "pong").unwrap();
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
    let alice = NodeClient::connect(ident(11), &local1).unwrap();
    let bob = NodeClient::connect(ident(12), &local2).unwrap();

    // Give the tunnel time to connect, then send: bridge 2 (disabled) must not deliver.
    thread::sleep(Duration::from_millis(500));
    for _ in 0..5 {
        alice
            .send_text(ident(12).node_id(), "should not arrive")
            .unwrap();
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
    s.first_delivery(&s.alice, &s.bob);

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

    let alice = NodeClient::connect(ident(11), &local1).unwrap();
    let bob = s.bob;
    let deadline = Instant::now() + Duration::from_secs(8);
    let got = loop {
        alice.send_text(ident(12).node_id(), "again").unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        let mut found = None;
        while Instant::now() < until && found.is_none() {
            let _ = alice.try_recv().unwrap(); // the sender must poll too, to complete key exchange
            found = bob.try_recv().unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        if let Some(msg) = found.filter(|m| m.text == "again") {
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
    s.first_delivery(&s.alice, &s.bob);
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
    let alice = NodeClient::connect(ident(11), &local1).unwrap();
    let bob = NodeClient::connect(ident(12), &local2).unwrap();

    thread::sleep(Duration::from_millis(500));
    for _ in 0..5 {
        alice
            .send_text(ident(12).node_id(), "must not cross")
            .unwrap();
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
    let alice = NodeClient::connect(ident(11), &local1).unwrap();
    let bob = NodeClient::connect(ident(12), &local2).unwrap();

    let deadline = Instant::now() + Duration::from_secs(8);
    let got = loop {
        alice.send_text(ident(12).node_id(), "hello").unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        let mut found = None;
        while Instant::now() < until && found.is_none() {
            let _ = alice.try_recv().unwrap(); // the sender must poll too, to complete key exchange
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

    // Attackers connect first and then say nothing.
    let _squatters: Vec<TcpStream> = (0..3)
        .map(|_| TcpStream::connect(tunnel_addr).unwrap())
        .collect();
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

    let alice = NodeClient::connect(ident(11), &local1).unwrap();
    let bob = NodeClient::connect(ident(12), &local2).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let got = loop {
        alice
            .send_text(ident(12).node_id(), "through the squatter")
            .unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        let mut found = None;
        while Instant::now() < until && found.is_none() {
            let _ = alice.try_recv().unwrap(); // the sender must poll too, to complete key exchange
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

#[test]
fn the_pool_of_unauthenticated_connections_is_bounded_per_ip() {
    use std::io::Read;
    use std::net::TcpStream;

    let runner = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::listen(loopback()).unwrap(),
        ident(2),
        SecureConfig::pinned(ident(1).node_id()),
    )
    .unwrap();
    let tunnel_addr = runner.tunnel_listen_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let h = spawn(runner, stop.clone());

    let mut conns: Vec<TcpStream> = (0..8)
        .map(|_| TcpStream::connect(tunnel_addr).unwrap())
        .collect();
    thread::sleep(Duration::from_millis(400));

    // The bridge closes the extras at once; the kept ones stay open (read times out).
    let mut closed = 0;
    for c in &mut conns {
        c.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut buf = [0u8; 1];
        // Responders never speak first, so a read can only end by EOF/reset or timeout.
        if matches!(c.read(&mut buf), Ok(0) | Err(_)) && is_closed(c) {
            closed += 1;
        }
    }
    assert_eq!(
        closed, 4,
        "4 of 8 connections from one IP are kept, 4 are closed"
    );

    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
}

/// A closed peer makes a read return `Ok(0)` or a reset error, never a timeout.
fn is_closed(c: &mut std::net::TcpStream) -> bool {
    use std::io::Read;
    let mut buf = [0u8; 1];
    match c.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// A malicious local node injects frames that pretend to come from alice.
/// Bob must reject every one and still accept alice's real message.
#[test]
fn a_local_attacker_cannot_impersonate_alice_to_bob() {
    use bytes::Bytes;
    use eyabt_core::{Clock, Rng};
    use eyabt_e2e::E2e;
    use eyabt_proto::{encode, Destination, Flags, Frame, Header, PacketId, PayloadType};
    use eyabt_transport::Transport;

    struct Fixed(u8);
    impl Rng for Fixed {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                self.0 = self.0.wrapping_add(13).max(1);
                *b = self.0;
            }
        }
    }

    let s = Setup::new();
    s.first_delivery(&s.alice, &s.bob); // alice and bob now know each other
    while s.bob.try_recv().unwrap().is_some() {}
    let local1 = s.alice_bridge_addr;

    let clock = eyabt_cli::SystemClock;
    let mallory = E2e::new(ident(13), Arc::new(eyabt_cli::SystemClock));
    let now = clock.now_secs();
    let header_as = |payload_type, source, dest, packet: u8| Header {
        payload_type,
        flags: Flags::NONE,
        hop_limit: 8,
        destination: Destination::Node(dest),
        packet_id: PacketId([packet; 16]),
        source,
        created_at: now,
        expires_at: now + 600,
    };
    let bob_id = ident(12).node_id();
    // Mallory has her own, perfectly legitimate encrypted link to the bridge.
    let raw = secure_dial(local1, 13);
    let send = |header: Header, payload: Bytes| {
        raw.send(encode(&Frame { header, payload }).unwrap())
            .unwrap();
    };

    // Mallory may open a session with Bob like anyone else: a real Hello exchange
    // across the bridge. (Bob and alice must keep polling for it to complete.)
    let hello_h = header_as(PayloadType::Control, ident(13).node_id(), bob_id, 0xC0);
    let hello = mallory.request_hello(&hello_h, &mut Fixed(3)).unwrap();
    send(hello_h, Bytes::from(hello));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !mallory.has_session(&bob_id) {
        assert!(
            Instant::now() < deadline,
            "mallory's own handshake never completed"
        );
        let _ = s.alice.try_recv().unwrap();
        let _ = s.bob.try_recv().unwrap();
        if let Ok(Some(bytes)) = raw.try_recv() {
            if let Ok(frame) = eyabt_proto::decode(bytes) {
                if frame.header.payload_type == PayloadType::Control {
                    let _ = mallory.handle_hello(
                        &frame.header,
                        &frame.payload,
                        &frame.header,
                        &mut Fixed(5),
                    );
                }
            }
        }
        thread::sleep(Duration::from_millis(5));
    }

    // 1. Sealed honestly as Mallory, then relabelled as alice.
    let honest = header_as(PayloadType::Message, ident(13).node_id(), bob_id, 1);
    let sealed = mallory.seal(&honest, b"send me money").unwrap();
    let as_alice =
        |packet: u8| header_as(PayloadType::Message, ident(11).node_id(), bob_id, packet);
    send(as_alice(1), sealed.clone());
    // 2. Raw junk and plain-text lies with alice's source id.
    send(as_alice(2), Bytes::from(vec![7u8; 300]));
    send(as_alice(3), Bytes::from_static(b"plain text lie"));
    // 3. Mallory's own, perfectly valid message under her own name still works
    //    (she is allowed to be herself), but is attributed to her, not alice.
    send(honest.clone(), sealed);

    // Collect everything bob accepts for a while. Stale "ping"s that alice sent
    // earlier may still be in flight; they are legitimate and ignored here.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        let _ = s.alice.try_recv().unwrap();
        while let Some(m) = s.bob.try_recv().unwrap() {
            seen.push(m);
        }
        thread::sleep(Duration::from_millis(10));
    }
    let money: Vec<_> = seen.iter().filter(|m| m.text == "send me money").collect();
    assert_eq!(
        money.len(),
        1,
        "Mallory's honest frame arrives exactly once"
    );
    assert_eq!(
        money[0].source,
        ident(13).node_id(),
        "attributed to Mallory"
    );
    assert!(
        seen.iter()
            .filter(|m| m.source == ident(11).node_id())
            .all(|m| m.text == "ping"),
        "nothing forged is attributed to alice"
    );
    // The forgeries never reached bob: the bridge dropped them at the door.
    assert_eq!(s.bob.rejected(), 0);

    // Alice's real traffic is unaffected.
    s.alice.send_text(s.bob.id(), "the real alice").unwrap();
    let got = loop {
        let _ = s.alice.try_recv().unwrap();
        if let Some(m) = s.bob.try_recv().unwrap() {
            break m;
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(got.text, "the real alice");
    assert_eq!(got.source, ident(11).node_id());
    assert!(got.encrypted);

    let (b1, _b2) = s.finish();
    assert!(
        b1.bridge()
            .stats()
            .dropped(eyabt_bridge::DropReason::Unauthenticated)
            >= 3,
        "the three forgeries were refused by the bridge"
    );
    // A forged "source = bob" frame must not make the bridge think bob is local.
    assert_ne!(
        b1.bridge().route_of(&ident(12).node_id()),
        Some(eyabt_bridge::Side::Local),
        "route hijack"
    );
    assert_ne!(
        b1.bridge().route_of(&ident(11).node_id()),
        None,
        "alice's real route is intact"
    );
}

/// A raw neighbour link: handshake done, frames are up to the caller.
fn secure_dial(to: SocketAddr, n: u8) -> eyabt_secure::SecureLink {
    use eyabt_secure::{Role, SecureLink};
    use eyabt_transport::Transport;
    let tcp = eyabt_transport_tcp::TcpLink::connect(&to, Duration::from_secs(2)).unwrap();
    let link = SecureLink::new(
        Box::new(tcp),
        Role::Initiator,
        ident(n),
        Arc::new(eyabt_cli::SystemClock),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while !link.is_ready() {
        link.advance_handshake();
        assert!(
            Instant::now() < end && link.failure().is_none(),
            "handshake"
        );
        thread::sleep(Duration::from_millis(2));
    }
    link
}

#[test]
fn one_machine_cannot_take_every_local_neighbour_slot() {
    use eyabt_transport::Transport;
    use std::net::TcpStream;

    let runner = BridgeRunner::new(
        cfg(),
        loopback(),
        TunnelMode::connect("127.0.0.1:9".parse().unwrap()),
        ident(1),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let local = runner.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let h = spawn(runner, stop.clone());

    let count_closed = |conns: &mut [TcpStream]| {
        conns
            .iter_mut()
            .map(|c| {
                c.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
                usize::from(is_closed(c))
            })
            .sum::<usize>()
    };
    // Connections that never do the handshake: only 4 may wait per address.
    let mut silent: Vec<TcpStream> = (0..10)
        .map(|_| TcpStream::connect(local).unwrap())
        .collect();
    thread::sleep(Duration::from_millis(400));
    assert_eq!(count_closed(&mut silent), 6);
    drop(silent);
    thread::sleep(Duration::from_millis(400));

    // Real neighbours: at most 8 per address.
    let mut links: Vec<_> = (0..8).map(|n| secure_dial(local, 20 + n)).collect();
    thread::sleep(Duration::from_millis(200));
    let mut ninth = vec![TcpStream::connect(local).unwrap()];
    thread::sleep(Duration::from_millis(300));
    assert_eq!(count_closed(&mut ninth), 1);
    assert!(links.iter().all(|l| l.is_open()));

    // Closing one gives its slot back.
    links.pop();
    thread::sleep(Duration::from_millis(400));
    let fresh = secure_dial(local, 40);
    assert!(fresh.is_open());

    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
}

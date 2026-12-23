// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The two-island scenario over a QUIC (UDP) tunnel, including the NAT-punch mode.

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

fn cfg() -> BridgeConfig {
    BridgeConfig {
        enabled: true,
        ..BridgeConfig::default()
    }
}

fn free_udp_port() -> SocketAddr {
    let s = std::net::UdpSocket::bind(loopback()).unwrap();
    s.local_addr().unwrap()
}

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

struct Run {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<BridgeRunner>>,
    alice: NodeClient,
    bob: NodeClient,
}

impl Run {
    fn start(mode1: TunnelMode, mode2: TunnelMode, pin1: SecureConfig, pin2: SecureConfig) -> Self {
        let r1 = BridgeRunner::new(cfg(), loopback(), mode1, ident(1), pin1).unwrap();
        let r2 = BridgeRunner::new(cfg(), loopback(), mode2, ident(2), pin2).unwrap();
        let (l1, l2) = (r1.local_addr().unwrap(), r2.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let handles = vec![spawn(r1, stop.clone()), spawn(r2, stop.clone())];
        Self {
            stop,
            handles,
            alice: NodeClient::connect(ident(11), &l1).unwrap(),
            bob: NodeClient::connect(ident(12), &l2).unwrap(),
        }
    }

    /// Keep sending until `text` arrives (the tunnel connects asynchronously).
    fn deliver(&self, from: &NodeClient, to: &NodeClient, text: &str) -> Received {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            from.send_text(to.id(), text).unwrap();
            let until = Instant::now() + Duration::from_millis(400);
            while Instant::now() < until {
                let _ = from.try_recv().unwrap();
                if let Some(m) = to.try_recv().unwrap() {
                    if m.text == text {
                        return m;
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(Instant::now() < deadline, "tunnel never came up");
        }
    }

    fn finish(self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles {
            h.join().unwrap();
        }
    }
}

fn pins() -> (SecureConfig, SecureConfig) {
    (
        SecureConfig::pinned(ident(2).node_id()),
        SecureConfig::pinned(ident(1).node_id()),
    )
}

#[test]
fn alice_and_bob_talk_over_a_quic_tunnel() {
    let (p1, p2) = pins();
    let listener = TunnelMode::quic_listen(loopback()).unwrap();
    let addr = match &listener {
        TunnelMode::Quic { endpoint, .. } => endpoint.local_addr().unwrap(),
        _ => unreachable!(),
    };
    // Bridge 2 listens, bridge 1 dials.
    let run = Run::start(
        TunnelMode::quic_connect(loopback(), addr).unwrap(),
        listener,
        p1,
        p2,
    );
    let m = run.deliver(&run.alice, &run.bob, "hello over quic");
    assert!(m.encrypted && m.source == run.alice.id());
    run.deliver(&run.bob, &run.alice, "and back");
    run.finish();
}

#[test]
fn nat_punch_mode_connects_when_both_sides_know_each_others_address() {
    let (p1, p2) = pins();
    // Bridge 1 dials from a fixed port; bridge 2 only waits and punches toward it.
    let dialer_port = free_udp_port();
    let waiter = TunnelMode::quic_punch(loopback(), dialer_port).unwrap();
    let waiter_addr = match &waiter {
        TunnelMode::Quic { endpoint, .. } => endpoint.local_addr().unwrap(),
        _ => unreachable!(),
    };
    let dialer = TunnelMode::quic_connect(dialer_port, waiter_addr).unwrap();
    let run = Run::start(dialer, waiter, p1, p2);
    run.deliver(&run.alice, &run.bob, "through the punched hole");
    run.deliver(&run.bob, &run.alice, "reply");
    run.finish();
}

#[test]
fn a_quic_bridge_pinned_to_the_wrong_peer_carries_nothing() {
    // Bridge 1 expects identity 99, but bridge 2 is identity 2.
    let p1 = SecureConfig::pinned(ident(99).node_id());
    let p2 = SecureConfig::pinned(ident(1).node_id());
    let listener = TunnelMode::quic_listen(loopback()).unwrap();
    let addr = match &listener {
        TunnelMode::Quic { endpoint, .. } => endpoint.local_addr().unwrap(),
        _ => unreachable!(),
    };
    let run = Run::start(
        TunnelMode::quic_connect(loopback(), addr).unwrap(),
        listener,
        p1,
        p2,
    );
    for _ in 0..6 {
        run.alice
            .send_text(run.bob.id(), "should not arrive")
            .unwrap();
        thread::sleep(Duration::from_millis(250));
        let _ = run.alice.try_recv().unwrap();
        assert_eq!(run.bob.try_recv().unwrap(), None);
    }
    run.finish();
}

#[test]
fn udp_junk_and_idle_squatters_do_not_block_the_quic_tunnel() {
    let (p1, p2) = pins();
    let listener = TunnelMode::quic_listen(loopback()).unwrap();
    let addr = match &listener {
        TunnelMode::Quic { endpoint, .. } => endpoint.local_addr().unwrap(),
        _ => unreachable!(),
    };
    // Junk first, and a few squatters that connect but never handshake.
    let sock = std::net::UdpSocket::bind(loopback()).unwrap();
    for i in 0..500u32 {
        let _ = sock.send_to(&vec![(i % 251) as u8; 1 + (i as usize % 1200)], addr);
    }
    let squatter_ep = eyabt_transport_quic::QuicEndpoint::bind(loopback(), false).unwrap();
    let squatters: Vec<_> = (0..3)
        .filter_map(|_| squatter_ep.connect(addr, Duration::from_secs(3)).ok())
        .collect();
    let run = Run::start(
        TunnelMode::quic_connect(loopback(), addr).unwrap(),
        listener,
        p1,
        p2,
    );
    run.deliver(&run.alice, &run.bob, "still works");
    drop(squatters);
    run.finish();
}

/// Two bridges meet at a real rendezvous server and then carry messages.
fn rendezvous_scenario(limits: eyabt_nat::Limits, force_relay: bool, want: eyabt_nat::Route) {
    let socket = std::net::UdpSocket::bind(loopback()).unwrap();
    let server = socket.local_addr().unwrap();
    let stop_server = Arc::new(AtomicBool::new(false));
    let flag = stop_server.clone();
    let server_thread = thread::spawn(move || {
        eyabt_nat::Rendezvous::new(&mut eyabt_cli::OsRng, limits)
            .serve(&socket, &eyabt_cli::SystemClock, &flag)
            .unwrap();
    });

    let meet = move |me: u8, other: u8| {
        TunnelMode::quic_rendezvous(
            loopback(),
            server,
            &ident(me),
            ident(other).node_id(),
            eyabt_nat::Options {
                timeout: Duration::from_secs(10),
                probe_for: Duration::from_secs(3),
                force_relay,
            },
        )
        .unwrap()
    };
    let second = thread::spawn(move || meet(2, 1));
    let (mode1, found1) = meet(1, 2);
    let (mode2, found2) = second.join().unwrap();
    assert_eq!((found1.route, found2.route), (want, want));
    if want == eyabt_nat::Route::Direct {
        assert_eq!(found1.public, found2.peer);
        assert_eq!(found2.public, found1.peer);
    } else {
        assert_eq!((found1.peer, found2.peer), (server, server));
    }

    let (p1, p2) = pins();
    let run = Run::start(mode1, mode2, p1, p2);
    run.deliver(&run.alice, &run.bob, "found each other");
    run.deliver(&run.bob, &run.alice, "no addresses typed");
    run.finish();
    stop_server.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
fn bridges_meet_at_a_rendezvous_server_and_punch_automatically() {
    rendezvous_scenario(
        eyabt_nat::Limits::default(),
        false,
        eyabt_nat::Route::Direct,
    );
}

#[test]
fn when_the_direct_path_is_unusable_the_tunnel_runs_through_the_relay() {
    let limits = eyabt_nat::Limits {
        relay: Some(eyabt_nat::RelayLimits::default()),
        ..eyabt_nat::Limits::default()
    };
    rendezvous_scenario(limits, true, eyabt_nat::Route::Relay);
}

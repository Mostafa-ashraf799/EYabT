// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Multi-hop: nodes that only reach each other through a chain or ring of relays.

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{BridgeRunner, NodeClient, TunnelMode};
use eyabt_core::Identity;
use eyabt_secure::SecureConfig;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn ident(n: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&[n; 32]))
}

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct Relays {
    stop: Arc<AtomicBool>,
    at: Vec<SocketAddr>,
}

impl Drop for Relays {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// `joins[i]` lists the relays that relay `i` connects to.
fn relays(joins: &[&[usize]], block: &[u8]) -> Relays {
    let stop = Arc::new(AtomicBool::new(false));
    let at: Vec<SocketAddr> = joins.iter().map(|_| free_addr()).collect();
    for (i, peers) in joins.iter().enumerate() {
        let config = BridgeConfig {
            enabled: true,
            relay_between_locals: true,
            blocked: block.iter().map(|n| ident(*n).node_id()).collect(),
            ..BridgeConfig::default()
        };
        let identity = ident(100 + i as u8);
        let mut runner = BridgeRunner::new(
            config,
            at[i],
            TunnelMode::Off,
            identity,
            SecureConfig::any_peer(),
        )
        .unwrap();
        for p in peers.iter() {
            runner.add_peer(at[*p], Some(ident(100 + *p as u8).node_id()));
        }
        let stop = stop.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if runner.tick() == 0 {
                    thread::sleep(Duration::from_millis(2));
                }
            }
        });
    }
    // Let the relays find each other.
    thread::sleep(Duration::from_millis(800));
    Relays { stop, at }
}

/// Send from `a` to `b` and count what arrives within the window.
fn exchange(a: &NodeClient, b: &NodeClient, text: &str, wait: Duration) -> (Vec<u8>, bool) {
    a.send_text(b.id(), text).unwrap();
    let (mut hops, mut delivered) = (Vec::new(), false);
    let start = Instant::now();
    let mut done_at = None;
    while start.elapsed() < wait {
        while let Some(m) = b.try_recv().unwrap() {
            assert_eq!(m.text, text);
            assert_eq!(m.source, a.id());
            hops.push(m.hop_limit);
        }
        a.try_recv().unwrap();
        delivered |= !a.take_delivered().is_empty();
        if delivered && done_at.is_none() {
            done_at = Some(Instant::now());
        }
        // A little longer, to catch copies arriving the long way round.
        if done_at.is_some_and(|t| t.elapsed() > Duration::from_millis(500)) {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    (hops, delivered)
}

#[test]
fn a_reaches_c_through_a_chain_of_three_relays() {
    let net = relays(&[&[], &[0], &[1]], &[]);
    let a = NodeClient::connect(ident(1), &net.at[0]).unwrap();
    let c = NodeClient::connect(ident(3), &net.at[2]).unwrap();
    let (hops, delivered) = exchange(&a, &c, "far", Duration::from_secs(10));
    assert_eq!(hops, vec![5], "once, after three relays");
    assert!(delivered, "the receipt comes back the same way");
}

#[test]
fn a_ring_delivers_once() {
    let net = relays(&[&[], &[0], &[1, 0], &[2]], &[]);
    let a = NodeClient::connect(ident(1), &net.at[0]).unwrap();
    let c = NodeClient::connect(ident(3), &net.at[3]).unwrap();
    let (hops, delivered) = exchange(&a, &c, "round", Duration::from_secs(10));
    assert_eq!(hops.len(), 1);
    assert!(delivered);
}

#[test]
fn a_relay_does_not_carry_a_blocked_node() {
    let net = relays(&[&[], &[0]], &[1]);
    let a = NodeClient::connect(ident(1), &net.at[0]).unwrap();
    let c = NodeClient::connect(ident(3), &net.at[1]).unwrap();
    let (hops, delivered) = exchange(&a, &c, "no", Duration::from_secs(3));
    assert!(hops.is_empty() && !delivered);
}

#[test]
fn a_quiet_mesh_stays_joined() {
    let net = relays(&[&[], &[0]], &[]);
    // Longer than the time a silent neighbour is kept.
    thread::sleep(Duration::from_secs(13));
    let a = NodeClient::connect(ident(1), &net.at[0]).unwrap();
    let c = NodeClient::connect(ident(3), &net.at[1]).unwrap();
    let (hops, delivered) = exchange(&a, &c, "later", Duration::from_secs(10));
    assert_eq!(hops.len(), 1);
    assert!(delivered);
}

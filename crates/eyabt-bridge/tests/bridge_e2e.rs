// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Two islands (A and B), one bridge each, joined by a tunnel.
//!
//! ```text
//!  a, a2 ── Bridge1 ══ tunnel ══ Bridge2 ── b
//! ```

use bytes::Bytes;
use eyabt_bridge::{Bridge, BridgeConfig, DropReason, Side};
use eyabt_core::ManualClock;
use eyabt_proto::{
    decode_header, encode, Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType,
    HEADER_LEN, HOP_LIMIT_OFFSET,
};
use eyabt_transport::{MemoryLink, Transport};
use std::sync::Arc;

const START: u64 = 1_000_000;

fn id(n: u8) -> NodeId {
    NodeId([n; 32])
}

struct Spec {
    src: u8,
    dst: Option<u8>,
    pid: u8,
    hop: u8,
    flags: Flags,
    expires: u64,
    payload: &'static [u8],
}

impl Spec {
    fn new(src: u8, dst: u8, pid: u8) -> Self {
        Self {
            src,
            dst: Some(dst),
            pid,
            hop: 8,
            flags: Flags::NONE,
            expires: START + 3600,
            payload: b"opaque-ciphertext",
        }
    }

    fn broadcast(src: u8, pid: u8) -> Self {
        Self {
            dst: None,
            ..Self::new(src, 0, pid)
        }
    }

    fn bytes(&self) -> Bytes {
        let frame = Frame {
            header: Header {
                payload_type: PayloadType::Message,
                flags: self.flags,
                hop_limit: self.hop,
                destination: match self.dst {
                    Some(d) => Destination::Node(id(d)),
                    None => Destination::Broadcast,
                },
                packet_id: PacketId([self.pid; 16]),
                source: id(self.src),
                created_at: START,
                expires_at: self.expires,
            },
            payload: Bytes::from_static(self.payload),
        };
        encode(&frame).unwrap()
    }
}

struct Net {
    clock: Arc<ManualClock>,
    a: MemoryLink,
    a2: MemoryLink,
    b: MemoryLink,
    /// Handles to the tunnel ends, to cut it or inject frames.
    t1: MemoryLink,
    t2: MemoryLink,
    bridge1: Bridge,
    bridge2: Bridge,
}

fn open() -> BridgeConfig {
    BridgeConfig {
        enabled: true,
        ..BridgeConfig::default()
    }
}

fn net(config: BridgeConfig) -> Net {
    let clock = Arc::new(ManualClock::new(START));
    let (a, a_br) = MemoryLink::pair();
    let (a2, a2_br) = MemoryLink::pair();
    let (b, b_br) = MemoryLink::pair();
    let (t1, t2) = MemoryLink::pair();
    let bridge1 = Bridge::new(
        config.clone(),
        clock.clone(),
        vec![Box::new(a_br), Box::new(a2_br)],
        Box::new(t1.clone()),
    );
    let bridge2 = Bridge::new(
        config,
        clock.clone(),
        vec![Box::new(b_br)],
        Box::new(t2.clone()),
    );
    Net {
        clock,
        a,
        a2,
        b,
        t1,
        t2,
        bridge1,
        bridge2,
    }
}

impl Net {
    fn step(&mut self) {
        for _ in 0..4 {
            self.bridge1.poll();
            self.bridge2.poll();
        }
    }
}

fn drain(link: &MemoryLink) -> Vec<Bytes> {
    let mut out = Vec::new();
    while let Ok(Some(f)) = link.try_recv() {
        out.push(f);
    }
    out
}

#[test]
fn a_reaches_b_across_the_tunnel_and_only_hop_limit_changes() {
    let mut n = net(open());
    let sent = Spec::new(10, 20, 1).bytes();
    n.a.send(sent.clone()).unwrap();
    n.step();

    let got = drain(&n.b);
    assert_eq!(got.len(), 1);
    let got = &got[0];
    assert_eq!(decode_header(got).unwrap().0.hop_limit, 6); // two bridges, two hops
    assert_eq!(&got[HEADER_LEN..], &sent[HEADER_LEN..], "payload untouched");

    let mut expected = sent.to_vec();
    expected[HOP_LIMIT_OFFSET] = 6;
    assert_eq!(got.as_ref(), expected.as_slice());
}

#[test]
fn reply_uses_learned_routes() {
    let mut n = net(open());
    n.a.send(Spec::new(10, 20, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);

    n.b.send(Spec::new(20, 10, 2).bytes()).unwrap();
    n.step();
    let got = drain(&n.a);
    assert_eq!(got.len(), 1);
    assert_eq!(decode_header(&got[0]).unwrap().0.hop_limit, 6);

    assert_eq!(n.bridge1.route_of(&id(10)), Some(Side::Local));
    assert_eq!(n.bridge1.route_of(&id(20)), Some(Side::Tunnel));
    assert_eq!(n.bridge2.route_of(&id(20)), Some(Side::Local));
    assert_eq!(n.bridge2.route_of(&id(10)), Some(Side::Tunnel));
}

#[test]
fn disabled_by_default_forwards_nothing() {
    assert!(!BridgeConfig::default().enabled);
    let mut n = net(BridgeConfig::default());
    n.a.send(Spec::new(10, 20, 1).bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::Disabled), 1);
    assert_eq!(n.bridge1.stats().forwarded_to_tunnel, 0);
}

#[test]
fn can_be_switched_off_at_runtime() {
    let mut n = net(open());
    n.a.send(Spec::new(10, 20, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);

    n.bridge1.set_enabled(false);
    n.a.send(Spec::new(10, 20, 2).bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::Disabled), 1);
}

#[test]
fn no_bridge_flag_keeps_frames_local() {
    let mut n = net(open());
    let mut spec = Spec::new(10, 20, 1);
    spec.flags = Flags::NO_BRIDGE;
    n.a.send(spec.bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::LocalOnly), 1);
}

#[test]
fn no_bridge_flag_is_also_refused_from_the_tunnel() {
    let mut n = net(open());
    let mut spec = Spec::new(30, 10, 1);
    spec.flags = Flags::NO_BRIDGE;
    n.t2.send(spec.bytes()).unwrap();
    n.step();
    assert!(drain(&n.a).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::LocalOnly), 1);
}

#[test]
fn broadcast_blocked_by_default() {
    let mut n = net(open());
    n.a.send(Spec::broadcast(10, 1).bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::BroadcastBlocked), 1);
}

#[test]
fn broadcast_crosses_when_allowed() {
    let mut n = net(BridgeConfig {
        allow_broadcast: true,
        ..open()
    });
    n.a.send(Spec::broadcast(10, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
}

#[test]
fn duplicate_packet_is_forwarded_once() {
    let mut n = net(open());
    let f = Spec::new(10, 20, 1).bytes();
    n.a.send(f.clone()).unwrap();
    n.a.send(f).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
    assert_eq!(n.bridge1.stats().dropped(DropReason::Duplicate), 1);
}

#[test]
fn hop_limit_zero_is_dropped() {
    let mut n = net(open());
    let mut spec = Spec::new(10, 20, 1);
    spec.hop = 0;
    n.a.send(spec.bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::HopLimit), 1);
}

#[test]
fn hop_limit_runs_out_across_two_bridges() {
    let mut n = net(open());
    let mut spec = Spec::new(10, 20, 1);
    spec.hop = 1; // bridge1 forwards (1 -> 0), bridge2 must refuse
    n.a.send(spec.bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().forwarded_to_tunnel, 1);
    assert_eq!(n.bridge2.stats().dropped(DropReason::HopLimit), 1);
}

#[test]
fn expired_frames_are_dropped() {
    let mut n = net(open());
    let mut spec = Spec::new(10, 20, 1);
    spec.expires = START + 50;
    n.clock.advance(100);
    n.a.send(spec.bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::Expired), 1);
}

#[test]
fn rate_limit_drops_excess_and_allows_retry_later() {
    let mut n = net(BridgeConfig {
        rate_burst: 2,
        rate_per_sec: 1,
        ..open()
    });
    for pid in 1..=3 {
        n.a.send(Spec::new(10, 20, pid).bytes()).unwrap();
    }
    n.step();
    assert_eq!(drain(&n.b).len(), 2);
    assert_eq!(n.bridge1.stats().dropped(DropReason::RateLimited), 1);

    // The rate-limited frame was not marked as seen, so a retry works.
    n.clock.advance(1);
    n.a.send(Spec::new(10, 20, 3).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
}

#[test]
fn local_destination_is_not_sent_into_the_tunnel() {
    let mut n = net(open());
    // a2 speaks first, so the bridge learns it is local.
    n.a2.send(Spec::new(11, 99, 1).bytes()).unwrap();
    n.step();
    assert_eq!(n.bridge1.stats().forwarded_to_tunnel, 1);

    n.a.send(Spec::new(10, 11, 2).bytes()).unwrap();
    n.step();
    assert_eq!(
        n.bridge1.stats().dropped(DropReason::DestinationOnSameSide),
        1
    );
    assert_eq!(n.bridge1.stats().forwarded_to_tunnel, 1);
}

#[test]
fn frames_are_not_echoed_back_into_the_tunnel() {
    let mut n = net(open());
    // Frame from the remote side teaches bridge1 that node 20 is across the tunnel.
    n.t2.send(Spec::new(20, 10, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.a).len(), 1);
    assert_eq!(n.bridge1.route_of(&id(20)), Some(Side::Tunnel));

    // A tunnel frame addressed to a node that is itself across the tunnel must stop here.
    n.t2.send(Spec::new(30, 20, 2).bytes()).unwrap();
    n.step();
    assert_eq!(
        n.bridge1.stats().dropped(DropReason::DestinationOnSameSide),
        1
    );
    assert!(drain(&n.t2).is_empty(), "nothing sent back into the tunnel");
}

#[test]
fn tunnel_cannot_steal_a_node_heard_locally() {
    let mut n = net(open());
    n.a.send(Spec::new(10, 99, 1).bytes()).unwrap();
    n.step();
    assert_eq!(n.bridge1.route_of(&id(10)), Some(Side::Local));

    // A hostile remote bridge claims to be node 10.
    n.t2.send(Spec::new(10, 20, 2).bytes()).unwrap();
    n.step();
    assert_eq!(n.bridge1.route_of(&id(10)), Some(Side::Local));

    // Traffic for node 10 coming from the tunnel still reaches the island.
    n.t2.send(Spec::new(30, 10, 3).bytes()).unwrap();
    n.step();
    assert!(!drain(&n.a).is_empty());
}

#[test]
fn unknown_destination_can_be_refused() {
    let mut n = net(BridgeConfig {
        forward_unknown_destinations: false,
        ..open()
    });
    n.a.send(Spec::new(10, 20, 1).bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::UnknownDestination), 1);
}

#[test]
fn tunnel_failure_drops_without_marking_seen_and_recovers() {
    let mut n = net(open());
    n.t1.set_connected(false);
    let f = Spec::new(10, 20, 1).bytes();
    n.a.send(f.clone()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::SendFailed), 1);
    assert!(n.bridge1.stats().recv_errors > 0);

    n.t1.set_connected(true);
    n.a.send(f).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
}

#[test]
fn dead_local_links_are_pruned_and_others_keep_working() {
    let mut n = net(open());
    assert_eq!(n.bridge1.local_count(), 2);

    // The neighbour behind `a2` goes away.
    n.a2.set_connected(false);
    n.step();
    assert_eq!(n.bridge1.local_count(), 1);

    n.a.send(Spec::new(10, 20, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
}

#[test]
fn a_new_local_link_can_join_later() {
    let mut n = net(open());
    let (late, late_br) = MemoryLink::pair();
    n.bridge1.add_local(Box::new(late_br));
    assert_eq!(n.bridge1.local_count(), 3);

    late.send(Spec::new(12, 20, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
}

#[test]
fn replacing_the_tunnel_keeps_working_and_keeps_routes() {
    let mut n = net(open());
    n.a.send(Spec::new(10, 20, 1).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
    assert!(n.bridge1.tunnel_is_open());

    // The old tunnel dies; both bridges get a fresh one.
    n.t1.set_connected(false);
    assert!(!n.bridge1.tunnel_is_open());
    let (new_t1, new_t2) = MemoryLink::pair();
    n.bridge1.replace_tunnel(Box::new(new_t1));
    n.bridge2.replace_tunnel(Box::new(new_t2));
    assert!(n.bridge1.tunnel_is_open());
    assert_eq!(n.bridge1.route_of(&id(10)), Some(Side::Local));

    n.a.send(Spec::new(10, 20, 2).bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1);
}

#[test]
fn malformed_frames_are_dropped() {
    let mut n = net(open());
    let good = Spec::new(10, 20, 1).bytes();
    let mut trailing = good.to_vec();
    trailing.push(0);
    n.a.send(Bytes::from_static(b"garbage!!")).unwrap();
    n.a.send(good.slice(..good.len() - 1)).unwrap();
    n.a.send(Bytes::from(trailing)).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::Malformed), 3);
}

#[test]
fn unknown_protocol_version_is_refused_not_guessed() {
    let mut n = net(open());
    let mut v = Spec::new(10, 20, 1).bytes().to_vec();
    v[0] = 2;
    n.a.send(Bytes::from(v)).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::Malformed), 1);
}

// ---- admission filter ---------------------------------------------------

/// Admits only payloads that start with 0xAA (a stand-in for "valid signature").
fn only_aa(_: &Header, payload: &[u8]) -> bool {
    payload.first() == Some(&0xAA)
}

#[test]
fn refused_frames_cannot_poison_dedup_or_hijack_routes() {
    let mut n = net(open());
    n.bridge1.set_admission(Box::new(only_aa));
    n.bridge2.set_admission(Box::new(only_aa));

    // Mallory (island A) races a forged copy of node 1's packet id, and also
    // pretends to be node 7, who really lives on island B.
    let forged = Spec {
        payload: b"\xBBforged",
        ..Spec::new(1, 7, 42)
    };
    let hijack = Spec {
        payload: b"\xBBhijack",
        ..Spec::new(7, 1, 43)
    };
    n.a2.send(forged.bytes()).unwrap();
    n.a2.send(hijack.bytes()).unwrap();
    n.step();
    assert!(drain(&n.b).is_empty());
    assert_eq!(n.bridge1.stats().dropped(DropReason::Unauthenticated), 2);
    assert_eq!(n.bridge1.route_of(&id(7)), None, "no hijacked route");
    assert_eq!(
        n.bridge1.route_of(&id(1)),
        None,
        "no route learned from a forgery"
    );

    // The genuine frame with the same packet id still goes through.
    let genuine = Spec {
        payload: b"\xAAgenuine",
        ..Spec::new(1, 7, 42)
    };
    n.a.send(genuine.bytes()).unwrap();
    n.step();
    assert_eq!(drain(&n.b).len(), 1, "dedup was not poisoned");
}

#[test]
fn the_verification_budget_bounds_the_work_a_flood_can_cause() {
    let config = BridgeConfig {
        verify_burst: 10,
        verify_per_sec: 0,
        ..open()
    };
    let mut n = net(config);
    n.bridge1.set_admission(Box::new(only_aa));
    for pid in 0..50u8 {
        let junk = Spec {
            payload: b"\xBBjunk",
            ..Spec::new(2, 7, pid)
        };
        n.a2.send(junk.bytes()).unwrap();
    }
    n.step();
    let stats = n.bridge1.stats();
    assert_eq!(stats.dropped(DropReason::Unauthenticated), 10);
    assert_eq!(stats.dropped(DropReason::VerifyBudget), 40);
    // The forwarding budget was never touched by the junk.
    assert_eq!(stats.dropped(DropReason::RateLimited), 0);
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Two islands (A and B), one bridge each, joined by a tunnel.
//!
//! ```text
//!  a, a2 ── Bridge1 ══ tunnel ══ Bridge2 ── b
//! ```

use bytes::Bytes;
use eyabt_bridge::{
    Bridge, BridgeConfig, DropReason, Outcome, Side, CHECK_IN_MAX_AGE_SECS, IDLE_LINK_SECS,
    SILENT_LINK_SECS,
};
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

// ---- Store and forward ----

/// A bridge that admits everything except payloads marked forged.
fn mailbox_net(config: BridgeConfig) -> Net {
    let mut n = net(config);
    for bridge in [&mut n.bridge1, &mut n.bridge2] {
        bridge.set_admission(Box::new(|_: &Header, payload: &[u8]| payload != b"forged"));
    }
    n
}

fn mail(src: u8, dst: u8, pid: u8) -> Spec {
    Spec {
        flags: Flags::STORE_AND_FORWARD,
        ..Spec::new(src, dst, pid)
    }
}

fn check_in(who: u8, pid: u8) -> Spec {
    Spec {
        flags: Flags::NO_BRIDGE | Flags::STORE_AND_FORWARD,
        expires: START + 60,
        ..Spec::broadcast(who, pid)
    }
}

fn drain_link(link: &MemoryLink) -> usize {
    let mut n = 0;
    while link.try_recv().unwrap().is_some() {
        n += 1;
    }
    n
}

fn no_unknown_forwarding() -> BridgeConfig {
    BridgeConfig {
        forward_unknown_destinations: false,
        ..open()
    }
}

#[test]
fn mail_is_held_until_the_recipient_checks_in() {
    let mut n = mailbox_net(no_unknown_forwarding());
    let out = n.bridge1.handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    assert_eq!(out, Outcome::Stored);
    assert_eq!(n.bridge1.mailbox_len(), 1);
    let out = n.bridge1.handle_frame(check_in(5, 2).bytes(), Side::Local);
    assert_eq!(out, Outcome::CheckedIn(1));
    assert_eq!(drain_link(&n.a), 1);
    assert_eq!(n.bridge1.mailbox_len(), 0);
}

#[test]
fn a_check_in_only_collects_your_own_mail() {
    let mut n = mailbox_net(no_unknown_forwarding());
    n.bridge1.handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    let out = n.bridge1.handle_frame(check_in(6, 2).bytes(), Side::Local);
    assert_eq!(out, Outcome::CheckedIn(0));
    assert_eq!(n.bridge1.mailbox_len(), 1);
}

#[test]
fn forged_stale_replayed_or_tunnelled_check_ins_get_nothing() {
    let mut n = mailbox_net(no_unknown_forwarding());
    n.bridge1.handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    let forged = Spec {
        payload: b"forged",
        ..check_in(5, 2)
    };
    assert_eq!(
        n.bridge1.handle_frame(forged.bytes(), Side::Local),
        Outcome::Dropped(DropReason::Unauthenticated)
    );
    assert_eq!(
        n.bridge1.handle_frame(check_in(5, 3).bytes(), Side::Tunnel),
        Outcome::Dropped(DropReason::LocalOnly)
    );
    let genuine = check_in(5, 4).bytes();
    assert_eq!(
        n.bridge1.handle_frame(genuine.clone(), Side::Local),
        Outcome::CheckedIn(1)
    );
    n.bridge1.handle_frame(mail(1, 5, 9).bytes(), Side::Local);
    assert_eq!(
        n.bridge1.handle_frame(genuine, Side::Local),
        Outcome::Dropped(DropReason::Duplicate)
    );
    n.clock.advance(CHECK_IN_MAX_AGE_SECS + 1);
    assert_eq!(
        n.bridge1.handle_frame(check_in(5, 5).bytes(), Side::Local),
        Outcome::Dropped(DropReason::Expired)
    );
    assert_eq!(n.bridge1.mailbox_len(), 1);
}

#[test]
fn nothing_is_stored_without_the_flag_or_without_authentication() {
    let mut n = mailbox_net(no_unknown_forwarding());
    n.bridge1
        .handle_frame(Spec::new(1, 5, 1).bytes(), Side::Local);
    assert_eq!(n.bridge1.mailbox_len(), 0);
    let mut unfiltered = net(no_unknown_forwarding());
    unfiltered
        .bridge1
        .handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    assert_eq!(unfiltered.bridge1.mailbox_len(), 0);
}

#[test]
fn a_full_mailbox_keeps_what_it_has_and_refuses_more() {
    let mut n = mailbox_net(BridgeConfig {
        mailbox_per_destination: 2,
        ..no_unknown_forwarding()
    });
    for pid in 1..=2 {
        let out = n.bridge1.handle_frame(mail(1, 5, pid).bytes(), Side::Local);
        assert_eq!(out, Outcome::Stored);
    }
    assert!(matches!(
        n.bridge1.handle_frame(mail(1, 5, 3).bytes(), Side::Local),
        Outcome::Dropped(_)
    ));
    assert_eq!(n.bridge1.mailbox_len(), 2);
    // Another recipient still has room.
    let out = n.bridge1.handle_frame(mail(1, 6, 4).bytes(), Side::Local);
    assert_eq!(out, Outcome::Stored);
}

#[test]
fn expired_mail_is_discarded() {
    let mut n = mailbox_net(no_unknown_forwarding());
    let short = Spec {
        expires: START + 10,
        ..mail(1, 5, 1)
    };
    n.bridge1.handle_frame(short.bytes(), Side::Local);
    n.clock.advance(11);
    let fresh_check_in = check_in(5, 2);
    assert_eq!(
        n.bridge1.handle_frame(fresh_check_in.bytes(), Side::Local),
        Outcome::CheckedIn(0)
    );
    assert_eq!(n.bridge1.mailbox_len(), 0);
}

#[test]
fn mail_waits_for_the_tunnel_to_come_back() {
    let mut n = mailbox_net(open());
    n.t1.set_connected(false);
    let out = n.bridge1.handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    assert_eq!(out, Outcome::Stored);
    let (t1, t2) = MemoryLink::pair();
    n.bridge1.replace_tunnel(Box::new(t1));
    n.bridge1.poll();
    assert!(t2.try_recv().unwrap().is_some());
    assert_eq!(n.bridge1.stats().delivered_late, 1);
    // Sent once only.
    n.bridge1.poll();
    assert!(t2.try_recv().unwrap().is_none());
}

#[test]
fn the_mailbox_survives_a_bridge_restart() {
    let mut old = mailbox_net(no_unknown_forwarding());
    old.bridge1.handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    let saved = old.bridge1.export_mailbox();

    let mut new = mailbox_net(no_unknown_forwarding());
    assert_eq!(new.bridge1.import_mailbox(&saved), Ok(1));
    let out = new
        .bridge1
        .handle_frame(check_in(5, 2).bytes(), Side::Local);
    assert_eq!(out, Outcome::CheckedIn(1));
    assert_eq!(drain_link(&new.a), 1);
}

#[test]
fn a_saved_mailbox_is_checked_again_on_load() {
    let mut old = mailbox_net(no_unknown_forwarding());
    old.bridge1.handle_frame(mail(1, 5, 1).bytes(), Side::Local);
    let saved = old.bridge1.export_mailbox();

    // Truncated or padded: nothing is imported.
    let mut new = mailbox_net(no_unknown_forwarding());
    for len in 0..saved.len() {
        assert!(new.bridge1.import_mailbox(&saved[..len]).is_err(), "{len}");
    }
    let mut padded = saved.clone();
    padded.push(0);
    assert!(new.bridge1.import_mailbox(&padded).is_err());
    assert_eq!(new.bridge1.mailbox_len(), 0);

    // A frame edited on disk into something the filter refuses is skipped.
    let mut edited = saved.clone();
    let at = edited.windows(6).position(|w| w == b"opaque").unwrap();
    edited.truncate(at - HEADER_LEN);
    let forged = Spec {
        payload: b"forged",
        ..mail(1, 5, 2)
    }
    .bytes();
    let len_at = edited.len() - 4;
    edited[len_at..].copy_from_slice(&(forged.len() as u32).to_be_bytes());
    edited.extend_from_slice(&forged);
    assert_eq!(new.bridge1.import_mailbox(&edited), Ok(0));

    // So is expired mail, and everything when nothing can authenticate it.
    new.clock.advance(4000);
    assert_eq!(new.bridge1.import_mailbox(&saved), Ok(0));
    let mut unfiltered = net(no_unknown_forwarding());
    assert_eq!(unfiltered.bridge1.import_mailbox(&saved), Ok(0));
}

#[test]
fn local_neighbours_are_relayed_only_when_asked_and_never_echoed() {
    for relay in [false, true] {
        let mut n = mailbox_net(BridgeConfig {
            relay_between_locals: relay,
            ..open()
        });
        // a2 speaks, so it is known to be local.
        n.a2.send(Spec::new(2, 9, 1).bytes()).unwrap();
        n.bridge1.poll();
        drain_link(&n.a);
        drain_link(&n.a2);
        n.a.send(Spec::new(1, 2, 2).bytes()).unwrap();
        n.bridge1.poll();
        assert_eq!(drain_link(&n.a2), usize::from(relay));
        assert_eq!(drain_link(&n.a), 0);
        // Known-local traffic stays off the tunnel.
        n.bridge2.poll();
        assert_eq!(drain_link(&n.b), 1, "only the first, unknown destination");
    }
}

// ---- Attacks by a neighbour on the same bridge ----

#[test]
fn a_flooding_neighbour_cannot_starve_the_others() {
    let mut n = mailbox_net(BridgeConfig {
        relay_between_locals: true,
        ..open()
    });
    for i in 0..600u32 {
        let spec = Spec {
            pid: (i % 250) as u8,
            payload: if i < 250 { b"a" } else { b"forged" },
            ..Spec::new(1, 9, 0)
        };
        n.a.send(spec.bytes()).unwrap();
    }
    n.bridge1.poll();
    drain_link(&n.a2);
    n.a2.send(Spec::new(2, 9, 251).bytes()).unwrap();
    n.bridge1.poll();
    n.bridge2.poll();
    let mut from_honest = 0;
    while let Some(f) = n.b.try_recv().unwrap() {
        if decode_header(&f).unwrap().0.source == id(2) {
            from_honest += 1;
        }
    }
    assert_eq!(from_honest, 1, "the honest neighbour was starved");
}

#[test]
fn waiting_mail_goes_only_to_the_link_that_asked() {
    let mut n = mailbox_net(BridgeConfig {
        relay_between_locals: true,
        ..no_unknown_forwarding()
    });
    n.a.send(mail(1, 5, 1).bytes()).unwrap();
    n.bridge1.poll();
    drain_link(&n.a2);
    n.a2.send(check_in(5, 2).bytes()).unwrap();
    n.bridge1.poll();
    assert_eq!(drain_link(&n.a2), 1);
    assert_eq!(drain_link(&n.a), 0, "a neighbour was handed someone's mail");
}

#[test]
fn silent_connections_do_not_keep_a_slot() {
    let mut n = mailbox_net(BridgeConfig {
        relay_between_locals: true,
        ..open()
    });
    assert_eq!(n.bridge1.local_count(), 2);
    // a2 proves itself; a only ever sends things that fail the check.
    n.a2.send(check_in(2, 1).bytes()).unwrap();
    let forged = Spec {
        payload: b"forged",
        ..Spec::new(1, 9, 2)
    };
    n.a.send(forged.bytes()).unwrap();
    n.bridge1.poll();
    n.clock.advance(SILENT_LINK_SECS + 1);
    n.bridge1.poll();
    assert_eq!(n.bridge1.local_count(), 1);
    // Proven links are kept longer, but not for ever.
    n.clock.advance(IDLE_LINK_SECS);
    n.bridge1.poll();
    assert_eq!(n.bridge1.local_count(), 0);
}

#[test]
fn a_captured_check_in_is_useless_on_another_persons_link() {
    let mut n = mailbox_net(BridgeConfig {
        relay_between_locals: true,
        ..no_unknown_forwarding()
    });
    n.a.send(mail(1, 5, 1).bytes()).unwrap();
    n.bridge1.poll();
    let (eve, eve_br) = MemoryLink::pair();
    n.bridge1.add_local_peer(Box::new(eve_br), id(6));
    eve.send(check_in(5, 2).bytes()).unwrap();
    n.bridge1.poll();
    assert_eq!(drain_link(&eve), 0);
    assert_eq!(n.bridge1.mailbox_len(), 1);
    let (owner, owner_br) = MemoryLink::pair();
    n.bridge1.add_local_peer(Box::new(owner_br), id(5));
    owner.send(check_in(5, 3).bytes()).unwrap();
    n.bridge1.poll();
    assert_eq!(drain_link(&owner), 1);
}

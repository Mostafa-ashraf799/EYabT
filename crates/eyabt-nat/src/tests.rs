// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use super::wire::{register_message, report_message, Message, COOKIE_LEN};
use super::*;
use eyabt_core::{Clock, Identity, Rng};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct Seq(u8);
impl Rng for Seq {
    fn fill_bytes(&mut self, d: &mut [u8]) {
        for b in d {
            self.0 = self.0.wrapping_add(11).max(1);
            *b = self.0;
        }
    }
}

struct Now;
impl Clock for Now {
    fn now_secs(&self) -> u64 {
        1_000_000
    }
}

fn id(n: u8) -> Identity {
    Identity::from_seed(&[n; 32])
}

fn addr(ip: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, ip], port))
}

fn server() -> Rendezvous {
    Rendezvous::new(&mut Seq(3), Limits::default())
}

fn cookie_for(s: &mut Rendezvous, from: SocketAddr, now: u64) -> [u8; COOKIE_LEN] {
    let out = s.handle(&Message::Hello { nonce: 1 }.encode(), from, now);
    match Message::decode(&out[0].1) {
        Some(Message::Cookie { cookie, .. }) => cookie,
        other => panic!("{other:?}"),
    }
}

fn register(who: &Identity, want: &Identity, cookie: [u8; COOKIE_LEN], nonce: u64) -> Vec<u8> {
    let public_key = who.public_key();
    let want = want.node_id().0;
    Message::Register {
        nonce,
        cookie,
        public_key,
        want,
        signature: who.sign(&register_message(nonce, &cookie, &public_key, &want)),
    }
    .encode()
}

fn decode(out: &[(SocketAddr, Vec<u8>)], to: SocketAddr) -> Message {
    let (_, bytes) = out.iter().find(|(a, _)| *a == to).expect("a reply");
    Message::decode(bytes).unwrap()
}

fn token_of(m: &Message) -> [u8; 16] {
    match m {
        Message::Peer { token, .. } => *token,
        other => panic!("{other:?}"),
    }
}

#[test]
fn addresses_are_exchanged_only_on_mutual_interest() {
    let mut s = server();
    let (a, b, m) = (id(1), id(2), id(3));
    let (aa, ba, ma) = (addr(1, 1111), addr(2, 2222), addr(3, 3333));
    let ca = cookie_for(&mut s, aa, 100);
    let out = s.handle(&register(&a, &b, ca, 7), aa, 100);
    assert!(matches!(decode(&out, aa), Message::Wait { .. }));
    // Mallory wants Alice, but Alice did not ask for Mallory.
    let cm = cookie_for(&mut s, ma, 100);
    let out = s.handle(&register(&m, &a, cm, 8), ma, 100);
    assert_eq!(out.len(), 1);
    assert!(matches!(decode(&out, ma), Message::Wait { .. }));
    // Bob wants Alice: both learn each other.
    let cb = cookie_for(&mut s, ba, 101);
    let out = s.handle(&register(&b, &a, cb, 9), ba, 101);
    assert_eq!(out.len(), 2);
    assert_eq!(
        decode(&out, ba),
        Message::Peer {
            nonce: 9,
            yours: ba,
            peer: aa,
            peer_id: a.node_id().0,
            token: token_of(&decode(&out, ba)),
        }
    );
    assert_eq!(
        decode(&out, aa),
        Message::Peer {
            nonce: 7,
            yours: aa,
            peer: ba,
            peer_id: b.node_id().0,
            token: token_of(&decode(&out, ba)),
        }
    );
}

#[test]
fn forged_registrations_are_ignored() {
    let mut s = server();
    let (a, b, m) = (id(1), id(2), id(3));
    let ma = addr(3, 3333);
    let cm = cookie_for(&mut s, ma, 100);
    // Mallory claims Alice's public key but signs with her own.
    let want = b.node_id().0;
    let forged = Message::Register {
        nonce: 1,
        cookie: cm,
        public_key: a.public_key(),
        want,
        signature: m.sign(&register_message(1, &cm, &a.public_key(), &want)),
    }
    .encode();
    assert!(s.handle(&forged, ma, 100).is_empty());
    // Asking for yourself makes no sense.
    assert!(s.handle(&register(&m, &m, cm, 2), ma, 100).is_empty());
    assert!(s.is_empty());
}

#[test]
fn a_cookie_binds_the_source_address_and_expires() {
    let mut s = server();
    let (a, b) = (id(1), id(2));
    let (real, spoofed) = (addr(1, 1111), addr(9, 1111));
    let c = cookie_for(&mut s, real, 100);
    let msg = register(&a, &b, c, 1);
    assert!(s.handle(&msg, spoofed, 100).is_empty(), "other address");
    assert!(s.handle(&msg, addr(1, 1112), 100).is_empty(), "other port");
    assert!(s.handle(&msg, real, 100 + 180).is_empty(), "expired");
    let mut bad = c;
    bad[COOKIE_LEN - 1] ^= 1;
    assert!(s.handle(&register(&a, &b, bad, 1), real, 100).is_empty());
    assert!(!s.handle(&msg, real, 100).is_empty(), "the genuine one");
}

#[test]
fn replies_are_never_larger_than_requests() {
    let mut s = server();
    let (a, b) = (id(1), id(2));
    let (aa, ba) = (addr(1, 1), addr(2, 2));
    let ca = cookie_for(&mut s, aa, 100);
    s.handle(&register(&a, &b, ca, 1), aa, 100);
    let cb = cookie_for(&mut s, ba, 100);
    let out = s.handle(&register(&b, &a, cb, 2), ba, 100);
    let total: usize = out.iter().map(|(_, m)| m.len()).sum();
    assert!(total < REQUEST_LEN, "{total}");
    // A short request gets nothing at all.
    let short = &Message::Hello { nonce: 1 }.encode()[..20];
    assert!(s.handle(short, aa, 100).is_empty());
}

#[test]
fn the_registry_is_bounded_and_entries_expire() {
    let limits = Limits {
        max_entries: 3,
        max_per_ip: 2,
        verifies_per_sec: 1_000,
        relay: None,
    };
    let mut s = Rendezvous::new(&mut Seq(3), limits);
    let target = id(99);
    let add = |s: &mut Rendezvous, n: u8, from: SocketAddr, now: u64| {
        let c = cookie_for(s, from, now);
        s.handle(&register(&id(n), &target, c, 1), from, now)
            .is_empty()
    };
    assert!(!add(&mut s, 1, addr(1, 1), 100));
    assert!(!add(&mut s, 2, addr(1, 2), 100));
    assert!(add(&mut s, 3, addr(1, 3), 100), "per-IP cap");
    assert!(!add(&mut s, 4, addr(2, 1), 100));
    assert!(add(&mut s, 5, addr(3, 1), 100), "total cap");
    assert_eq!(s.len(), 3);
    // After the TTL the old ones make room.
    assert!(!add(&mut s, 5, addr(3, 1), 100 + REGISTRATION_TTL_SECS + 1));
    assert_eq!(s.len(), 1);
}

#[test]
fn the_signature_budget_is_enforced() {
    let limits = Limits {
        verifies_per_sec: 2,
        ..Limits::default()
    };
    let mut s = Rendezvous::new(&mut Seq(3), limits);
    let from = addr(1, 1);
    let c = cookie_for(&mut s, from, 100);
    let msg = register(&id(1), &id(2), c, 1);
    assert!(!s.handle(&msg, from, 100).is_empty());
    assert!(!s.handle(&msg, from, 100).is_empty());
    assert!(s.handle(&msg, from, 100).is_empty(), "budget spent");
    assert!(!s.handle(&msg, from, 101).is_empty(), "next second");
}

#[test]
fn junk_never_panics_or_gets_an_answer() {
    let mut s = server();
    let mut rng = Seq(77);
    for i in 0..3_000usize {
        let mut data = vec![0u8; (i * 7) % 300];
        rng.fill_bytes(&mut data);
        assert!(s.handle(&data, addr(1, 1), 100).is_empty());
        // Right magic and length, random everything else.
        let mut framed = vec![0u8; REQUEST_LEN];
        rng.fill_bytes(&mut framed);
        framed[..5].copy_from_slice(b"EYNR\x01");
        framed[5] = 3;
        assert!(s.handle(&framed, addr(1, 1), 100).is_empty());
    }
}

struct Running {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn run_server() -> Running {
    run_server_with(None)
}

fn run_server_with(relay: Option<RelayLimits>) -> Running {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = thread::spawn(move || {
        relay_server(relay).serve(&socket, &Now, &flag).unwrap();
    });
    Running {
        addr,
        stop,
        handle: Some(handle),
    }
}

#[test]
fn two_clients_discover_each_other_over_real_udp() {
    let srv = run_server();
    let server_addr = srv.addr;
    let sa = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sb = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (aa, ba) = (sa.local_addr().unwrap(), sb.local_addr().unwrap());
    let other = thread::spawn(move || {
        // Bob shows up late.
        thread::sleep(Duration::from_millis(800));
        discover(
            &sb,
            server_addr,
            &id(2),
            id(1).node_id(),
            &mut Seq(5),
            Duration::from_secs(10),
        )
    });
    let a = discover(
        &sa,
        server_addr,
        &id(1),
        id(2).node_id(),
        &mut Seq(9),
        Duration::from_secs(10),
    )
    .unwrap();
    let b = other.join().unwrap().unwrap();
    assert_eq!((a.public, a.peer), (aa, ba));
    assert_eq!((b.public, b.peer), (ba, aa));
}

#[test]
fn discovery_reports_why_it_failed() {
    let srv = run_server();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let r = discover(
        &s,
        srv.addr,
        &id(1),
        id(2).node_id(),
        &mut Seq(1),
        Duration::from_millis(1_200),
    );
    assert!(matches!(r, Err(NatError::PeerAbsent)), "{r:?}");
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let r = discover(
        &s,
        silent.local_addr().unwrap(),
        &id(1),
        id(2).node_id(),
        &mut Seq(1),
        Duration::from_millis(700),
    );
    assert!(matches!(r, Err(NatError::ServerSilent)), "{r:?}");
}

fn report(
    who: &Identity,
    want: &Identity,
    cookie: [u8; COOKIE_LEN],
    nonce: u64,
    ok: bool,
) -> Vec<u8> {
    let public_key = who.public_key();
    let want = want.node_id().0;
    Message::Report {
        nonce,
        cookie,
        public_key,
        want,
        direct_ok: ok,
        signature: who.sign(&report_message(nonce, &cookie, &public_key, &want, ok)),
    }
    .encode()
}

fn relay_server(limits: Option<RelayLimits>) -> Rendezvous {
    Rendezvous::new(
        &mut Seq(3),
        Limits {
            relay: limits,
            ..Limits::default()
        },
    )
}

struct Pair {
    a: Identity,
    b: Identity,
    aa: SocketAddr,
    ba: SocketAddr,
}

/// Register both, then report. Returns the verdict sent to each.
fn verdict(s: &mut Rendezvous, p: &Pair, a_ok: bool, b_ok: bool) -> (u8, u8) {
    let ca = cookie_for(s, p.aa, 100);
    let cb = cookie_for(s, p.ba, 100);
    s.handle(&register(&p.a, &p.b, ca, 1), p.aa, 100);
    s.handle(&register(&p.b, &p.a, cb, 2), p.ba, 100);
    let first = s.handle(&report(&p.a, &p.b, ca, 1, a_ok), p.aa, 100);
    assert!(first.is_empty(), "no verdict until both answered");
    let out = s.handle(&report(&p.b, &p.a, cb, 2, b_ok), p.ba, 100);
    let route = |to| match decode(&out, to) {
        Message::Route { route, .. } => route,
        other => panic!("{other:?}"),
    };
    (route(p.aa), route(p.ba))
}

fn pair(n: u8) -> Pair {
    Pair {
        a: id(n),
        b: id(n + 1),
        aa: addr(n, 1000),
        ba: addr(n + 1, 2000),
    }
}

#[test]
fn both_sides_get_the_same_verdict() {
    let p = pair(1);
    let relay = Some(RelayLimits::default());
    assert_eq!(verdict(&mut relay_server(relay), &p, true, true), (1, 1));
    assert_eq!(verdict(&mut relay_server(relay), &p, true, false), (2, 2));
    assert_eq!(verdict(&mut relay_server(relay), &p, false, false), (2, 2));
    // Relay off (the default): nothing to fall back to.
    assert_eq!(verdict(&mut relay_server(None), &p, false, true), (3, 3));
}

#[test]
fn the_relay_forwards_only_between_the_agreed_pair() {
    let mut s = relay_server(Some(RelayLimits::default()));
    let p = pair(1);
    let data = vec![0xC3u8; 1200];
    assert!(s.handle(&data, p.aa, 100).is_empty(), "no pair yet");
    verdict(&mut s, &p, false, false);
    assert_eq!(s.handle(&data, p.aa, 101), vec![(p.ba, data.clone())]);
    assert_eq!(s.handle(&data, p.ba, 101), vec![(p.aa, data.clone())]);
    assert!(s.handle(&data, addr(9, 9), 101).is_empty(), "stranger");
    // A request-sized opaque datagram is relayed too, not swallowed.
    let same_size = vec![0x40u8; REQUEST_LEN];
    assert_eq!(s.handle(&same_size, p.aa, 101).len(), 1);
    // Silence ends the pair.
    assert!(s.handle(&data, p.aa, 101 + RELAY_IDLE_SECS + 1).is_empty());
}

#[test]
fn the_relay_is_bounded_in_rate_and_pairs() {
    let limits = RelayLimits {
        max_pairs: 1,
        bytes_per_sec: 3_000,
    };
    let mut s = relay_server(Some(limits));
    let p = pair(1);
    assert_eq!(verdict(&mut s, &p, false, false), (2, 2));
    let data = vec![1u8; 1_200];
    assert_eq!(s.handle(&data, p.aa, 101).len(), 1);
    assert_eq!(s.handle(&data, p.aa, 101).len(), 1);
    assert!(s.handle(&data, p.aa, 101).is_empty(), "over budget");
    assert_eq!(s.handle(&data, p.ba, 101).len(), 1, "own budget");
    assert_eq!(s.handle(&data, p.aa, 102).len(), 1, "next second");
    assert_eq!(verdict(&mut s, &pair(5), false, false), (3, 3), "full");
    assert_eq!(s.relayed_pairs(), 1);
}

#[test]
fn a_report_cannot_be_forged_or_changed() {
    let mut s = relay_server(Some(RelayLimits::default()));
    let p = pair(1);
    let ca = cookie_for(&mut s, p.aa, 100);
    let cb = cookie_for(&mut s, p.ba, 100);
    s.handle(&register(&p.a, &p.b, ca, 1), p.aa, 100);
    s.handle(&register(&p.b, &p.a, cb, 2), p.ba, 100);
    // Mallory, from her own address, cannot report for Alice.
    let ma = addr(9, 9);
    let cm = cookie_for(&mut s, ma, 100);
    assert!(s
        .handle(&report(&p.a, &p.b, cm, 1, false), ma, 100)
        .is_empty());
    // Flipping the flag breaks the signature.
    let mut tampered = report(&p.a, &p.b, ca, 1, true);
    let flag = 14 + COOKIE_LEN + 64;
    tampered[flag] ^= 1;
    assert!(s.handle(&tampered, p.aa, 100).is_empty());
    // The first genuine answer sticks.
    s.handle(&report(&p.a, &p.b, ca, 1, true), p.aa, 100);
    s.handle(&report(&p.a, &p.b, ca, 1, false), p.aa, 100);
    let out = s.handle(&report(&p.b, &p.a, cb, 2, true), p.ba, 100);
    assert!(matches!(
        decode(&out, p.aa),
        Message::Route { route: 1, .. }
    ));
    assert_eq!(s.relayed_pairs(), 0);
}

fn meet(
    server: SocketAddr,
    me: u8,
    other: u8,
    force_relay: bool,
) -> Result<(Discovery, UdpSocket), NatError> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let options = Options {
        timeout: Duration::from_secs(10),
        probe_for: Duration::from_secs(2),
        force_relay,
    };
    discover_with(
        &socket,
        server,
        &id(me),
        id(other).node_id(),
        &mut Seq(me),
        options,
    )
    .map(|d| (d, socket))
}

#[test]
fn relayed_datagrams_cross_a_real_server() {
    let srv = run_server_with(Some(RelayLimits::default()));
    let server = srv.addr;
    // Only one side cannot go direct; both must still end up on the relay.
    let other = thread::spawn(move || meet(server, 2, 1, false));
    let (a, sa) = meet(server, 1, 2, true).unwrap();
    let (b, sb) = other.join().unwrap().unwrap();
    assert_eq!((a.route, b.route), (Route::Relay, Route::Relay));
    assert_eq!((a.peer, b.peer), (server, server));
    sb.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sa.send_to(b"opaque tunnel bytes", server).unwrap();
    let mut buf = [0u8; 2_000];
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (n, from) = sb.recv_from(&mut buf).unwrap();
        if &buf[..n] == b"opaque tunnel bytes" {
            assert_eq!(from, server);
            break;
        }
        assert!(std::time::Instant::now() < end);
    }
}

#[test]
fn without_a_relay_a_failed_direct_path_is_reported() {
    let srv = run_server_with(None);
    let server = srv.addr;
    let other = thread::spawn(move || meet(server, 2, 1, false).map(|x| x.0));
    let a = meet(server, 1, 2, true).map(|x| x.0);
    assert!(matches!(a, Err(NatError::NoRoute)), "{a:?}");
    assert!(matches!(other.join().unwrap(), Err(NatError::NoRoute)));
}

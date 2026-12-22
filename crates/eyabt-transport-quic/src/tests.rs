// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use super::*;
use std::thread;
use std::time::Instant;

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn wait<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

struct Pair {
    server: QuicEndpoint,
    _client: QuicEndpoint,
    a: QuicLink, // client side
    b: QuicLink, // server side
}

fn pair() -> Pair {
    let server = QuicEndpoint::bind(loopback(), true).unwrap();
    let client = QuicEndpoint::bind(loopback(), false).unwrap();
    let addr = server.local_addr().unwrap();
    let a = client.connect(addr, Duration::from_secs(5)).unwrap();
    // The first frame announces the stream to the server.
    a.send(Bytes::from_static(b"hello")).unwrap();
    let (b, _) = wait("accept", || server.try_accept());
    assert_eq!(
        wait("first frame", || b.try_recv().unwrap()).as_ref(),
        b"hello"
    );
    Pair {
        server,
        _client: client,
        a,
        b,
    }
}

#[test]
fn frames_flow_both_ways_in_order_including_large_ones() {
    let p = pair();
    let big = Bytes::from((0..1_500_000).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
    p.a.send(Bytes::from_static(b"one")).unwrap();
    p.a.send(big.clone()).unwrap();
    p.a.send(Bytes::from_static(b"three")).unwrap();
    p.b.send(Bytes::from_static(b"reply")).unwrap();
    assert_eq!(wait("1", || p.b.try_recv().unwrap()).as_ref(), b"one");
    assert_eq!(wait("2", || p.b.try_recv().unwrap()), big);
    assert_eq!(wait("3", || p.b.try_recv().unwrap()).as_ref(), b"three");
    assert_eq!(wait("reply", || p.a.try_recv().unwrap()).as_ref(), b"reply");
    assert!(p.a.caps().reliable);
}

#[test]
fn size_limits_are_enforced() {
    let p = pair();
    assert!(matches!(
        p.a.send(Bytes::new()),
        Err(TransportError::TooLarge { .. })
    ));
    assert!(matches!(
        p.a.send(Bytes::from(vec![0u8; MAX_FRAME_LEN + 1])),
        Err(TransportError::TooLarge { .. })
    ));
    assert!(p.a.is_open(), "refusing a frame does not break the link");
    let max = Bytes::from(vec![9u8; MAX_FRAME_LEN]);
    p.a.send(max.clone()).unwrap();
    assert_eq!(wait("max", || p.b.try_recv().unwrap()), max);
}

#[test]
fn closing_one_side_closes_the_other_after_pending_frames() {
    let p = pair();
    p.a.send(Bytes::from_static(b"last words")).unwrap();
    wait("flush", || {
        (p.b.try_recv().ok().flatten()).filter(|f| f.as_ref() == b"last words")
    });
    drop(p.a);
    wait("close seen", || {
        matches!(p.b.try_recv(), Err(TransportError::Closed)).then_some(())
    });
    assert!(!p.b.is_open());
    assert_eq!(
        p.b.send(Bytes::from_static(b"x")),
        Err(TransportError::Closed)
    );
    drop(p.server);
}

#[test]
fn a_bad_length_prefix_closes_the_link() {
    // Talk to a server with a raw stream and send an impossible frame length.
    let server = QuicEndpoint::bind(loopback(), true).unwrap();
    let client = QuicEndpoint::bind(loopback(), false).unwrap();
    let addr = server.local_addr().unwrap();
    let endpoint = client.endpoint.clone();
    let _keep_alive = client.runtime.block_on(async move {
        let conn = endpoint
            .connect_with(client_config().unwrap(), addr, SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&0xFFFF_FFFFu32.to_be_bytes()).await.unwrap();
        (conn, send)
    });
    let (link, _) = wait("accept", || server.try_accept());
    wait("closed by bad length", || {
        matches!(link.try_recv(), Err(TransportError::Closed)).then_some(())
    });
    assert!(!link.is_open());
}

#[test]
fn a_pure_client_endpoint_refuses_incoming_connections() {
    let a = QuicEndpoint::bind(loopback(), false).unwrap();
    let b = QuicEndpoint::bind(loopback(), false).unwrap();
    let r = b.connect(a.local_addr().unwrap(), Duration::from_secs(2));
    assert!(r.is_err());
    assert!(a.try_accept().is_none());
    // Switching accepting on makes the same endpoint reachable.
    a.set_accepting(true);
    let link = b
        .connect(a.local_addr().unwrap(), Duration::from_secs(5))
        .unwrap();
    link.send(Bytes::from_static(b"hi")).unwrap();
    let (got, _) = wait("accept after enabling", || a.try_accept());
    assert_eq!(wait("frame", || got.try_recv().unwrap()).as_ref(), b"hi");
}

#[test]
fn udp_garbage_does_not_hurt_the_endpoint() {
    let server = QuicEndpoint::bind(loopback(), true).unwrap();
    let addr = server.local_addr().unwrap();
    let sock = std::net::UdpSocket::bind(loopback()).unwrap();
    let mut seed = 0x1234_5678_9ABC_DEF0u64;
    for i in 0..2_000usize {
        let len = 1 + i % 1_400;
        let data: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let _ = sock.send_to(&data, addr);
    }
    // Still works for a real client afterwards.
    let client = QuicEndpoint::bind(loopback(), false).unwrap();
    let link = client.connect(addr, Duration::from_secs(5)).unwrap();
    link.send(Bytes::from_static(b"alive")).unwrap();
    let (got, _) = wait("accept", || server.try_accept());
    assert_eq!(wait("frame", || got.try_recv().unwrap()).as_ref(), b"alive");
}

#[test]
fn punching_does_not_prevent_the_real_connection() {
    // "A" connects; "B" accepts and also punches toward A (as it would behind a NAT).
    let a = QuicEndpoint::bind(loopback(), false).unwrap();
    let b = QuicEndpoint::bind(loopback(), true).unwrap();
    let _punch = b.start_punching(a.local_addr().unwrap(), Duration::from_millis(200));
    thread::sleep(Duration::from_millis(500)); // punches are being refused by A
    let link = a
        .connect(b.local_addr().unwrap(), Duration::from_secs(5))
        .unwrap();
    link.send(Bytes::from_static(b"through the hole")).unwrap();
    let (got, _) = wait("accept", || b.try_accept());
    assert_eq!(
        wait("frame", || got.try_recv().unwrap()).as_ref(),
        b"through the hole"
    );
}

#[test]
fn a_slow_reader_gets_every_frame_without_loss() {
    let p = pair();
    for i in 0..30u8 {
        loop {
            match p.a.send(Bytes::from(vec![i; 200_000])) {
                Ok(()) => break,
                Err(TransportError::QueueFull) => thread::sleep(Duration::from_millis(2)),
                Err(e) => panic!("{e}"),
            }
        }
    }
    for i in 0..30u8 {
        let f = wait("frame", || p.b.try_recv().unwrap());
        assert!(f.iter().all(|b| *b == i) && f.len() == 200_000);
    }
}

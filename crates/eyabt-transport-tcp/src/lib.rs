// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! TCP adapter: carries whole EYabT frames over a TCP stream.
//!
//! Wire format on the stream: `u32` big-endian length, then that many frame bytes.
//! A reader thread per connection fills a bounded inbox, so `try_recv` never blocks.
//!
//! **This adapter does not encrypt.** Until session encryption lands (RULES.md,
//! stage 3), use it only on loopback or networks you trust.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod serial;
pub use serial::StreamLink;

use bytes::Bytes;
use eyabt_transport::{LinkCaps, Transport, TransportError};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

/// Largest frame accepted or sent (2 MiB: a maximal EYabT frame plus slack).
pub const MAX_FRAME_LEN: usize = 2 * 1024 * 1024;
const INBOX_CAPACITY: usize = 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

type Inbox = Arc<Mutex<VecDeque<Bytes>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock still guards valid data; keep going.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One TCP connection speaking EYabT frames.
pub struct TcpLink {
    writer: Mutex<TcpStream>,
    inbox: Inbox,
    closed: Arc<AtomicBool>,
    peer: Option<SocketAddr>,
}

impl TcpLink {
    /// Connect to `addr`, giving up after `timeout`.
    pub fn connect(addr: &SocketAddr, timeout: Duration) -> io::Result<Self> {
        Self::from_stream(TcpStream::connect_timeout(addr, timeout)?)
    }

    /// Connect to the first address that `addr` resolves to.
    pub fn connect_to(addr: impl ToSocketAddrs, timeout: Duration) -> io::Result<Self> {
        let addr = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address"))?;
        Self::connect(&addr, timeout)
    }

    /// Wrap an already connected stream (e.g. from `TcpListener::accept`).
    pub fn from_stream(stream: TcpStream) -> io::Result<Self> {
        // Accepted sockets can inherit a non-blocking listener's mode on some platforms.
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        let peer = stream.peer_addr().ok();
        let reader = stream.try_clone()?;
        let inbox: Inbox = Arc::default();
        let closed = Arc::new(AtomicBool::new(false));
        {
            let inbox = inbox.clone();
            let closed = closed.clone();
            thread::spawn(move || read_loop(reader, &inbox, &closed));
        }
        Ok(Self {
            writer: Mutex::new(stream),
            inbox,
            closed,
            peer,
        })
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = lock(&self.writer).shutdown(Shutdown::Both);
    }
}

impl Drop for TcpLink {
    fn drop(&mut self) {
        self.close();
    }
}

fn read_loop(mut stream: TcpStream, inbox: &Inbox, closed: &AtomicBool) {
    let mut len_buf = [0u8; 4];
    loop {
        if stream.read_exact(&mut len_buf).is_err() {
            break;
        }
        let Ok(len) = usize::try_from(u32::from_be_bytes(len_buf)) else {
            break;
        };
        // Zero-length or oversized frames are a protocol violation: drop the connection.
        if len == 0 || len > MAX_FRAME_LEN {
            break;
        }
        let mut buf = vec![0u8; len];
        if stream.read_exact(&mut buf).is_err() {
            break;
        }
        let mut pending = Some(Bytes::from(buf));
        // Backpressure: while the inbox is full we stop reading, so TCP slows the sender.
        loop {
            {
                let mut queue = lock(inbox);
                if queue.len() < INBOX_CAPACITY {
                    if let Some(frame) = pending.take() {
                        queue.push_back(frame);
                    }
                    break;
                }
            }
            if closed.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    closed.store(true, Ordering::SeqCst);
    let _ = stream.shutdown(Shutdown::Both);
}

impl Transport for TcpLink {
    fn caps(&self) -> LinkCaps {
        LinkCaps {
            mtu: MAX_FRAME_LEN,
            reliable: true,
        }
    }

    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(TransportError::Closed);
        }
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                mtu: MAX_FRAME_LEN,
            });
        }
        let Ok(len) = u32::try_from(frame.len()) else {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                mtu: MAX_FRAME_LEN,
            });
        };
        let mut out = Vec::with_capacity(4 + frame.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&frame);

        let result = lock(&self.writer).write_all(&out);
        if result.is_err() {
            // A failed or timed-out write may leave a half-written frame on the stream,
            // so the connection cannot be reused.
            self.close();
            return Err(TransportError::Closed);
        }
        Ok(())
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        if let Some(frame) = lock(&self.inbox).pop_front() {
            return Ok(Some(frame));
        }
        if self.closed.load(Ordering::SeqCst) {
            // Re-check: a frame may have landed just before the flag flipped.
            return match lock(&self.inbox).pop_front() {
                Some(frame) => Ok(Some(frame)),
                None => Err(TransportError::Closed),
            };
        }
        Ok(None)
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    fn pair() -> (TcpLink, TcpLink) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpLink::connect(&addr, Duration::from_secs(2)).unwrap();
        let (stream, _) = listener.accept().unwrap();
        (client, TcpLink::from_stream(stream).unwrap())
    }

    fn recv(link: &TcpLink) -> Result<Bytes, TransportError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match link.try_recv()? {
                Some(frame) => return Ok(frame),
                None if Instant::now() > deadline => panic!("timed out waiting for a frame"),
                None => thread::sleep(Duration::from_millis(2)),
            }
        }
    }

    fn wait_closed(link: &TcpLink) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while link.is_open() {
            assert!(Instant::now() < deadline, "link never closed");
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn frames_flow_both_ways_in_order() {
        let (a, b) = pair();
        for i in 0..5u8 {
            a.send(Bytes::from(vec![i; 10])).unwrap();
        }
        b.send(Bytes::from_static(b"reply")).unwrap();
        for i in 0..5u8 {
            assert_eq!(recv(&b).unwrap().as_ref(), vec![i; 10].as_slice());
        }
        assert_eq!(recv(&a).unwrap().as_ref(), b"reply");
    }

    #[test]
    fn large_frame_survives_intact() {
        let (a, b) = pair();
        let big: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
        a.send(Bytes::from(big.clone())).unwrap();
        assert_eq!(recv(&b).unwrap().as_ref(), big.as_slice());
    }

    #[test]
    fn rejects_empty_and_oversized_sends() {
        let (a, _b) = pair();
        assert!(matches!(
            a.send(Bytes::new()),
            Err(TransportError::TooLarge { .. })
        ));
        assert!(matches!(
            a.send(Bytes::from(vec![0u8; MAX_FRAME_LEN + 1])),
            Err(TransportError::TooLarge { .. })
        ));
        assert!(a.is_open());
    }

    #[test]
    fn peer_disconnect_is_reported_after_queued_frames() {
        let (a, b) = pair();
        a.send(Bytes::from_static(b"last words")).unwrap();
        drop(a);
        assert_eq!(recv(&b).unwrap().as_ref(), b"last words");
        wait_closed(&b);
        assert_eq!(b.try_recv().unwrap_err(), TransportError::Closed);
        assert_eq!(
            b.send(Bytes::from_static(b"x")).unwrap_err(),
            TransportError::Closed
        );
    }

    #[test]
    fn hostile_length_prefix_closes_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut raw = TcpStream::connect(addr).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let link = TcpLink::from_stream(stream).unwrap();

        raw.write_all(&u32::MAX.to_be_bytes()).unwrap();
        wait_closed(&link);
        assert_eq!(link.try_recv().unwrap_err(), TransportError::Closed);
    }

    #[test]
    fn zero_length_frame_closes_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut raw = TcpStream::connect(addr).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let link = TcpLink::from_stream(stream).unwrap();

        raw.write_all(&0u32.to_be_bytes()).unwrap();
        wait_closed(&link);
    }

    #[test]
    fn truncated_frame_then_disconnect_yields_no_partial_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut raw = TcpStream::connect(addr).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let link = TcpLink::from_stream(stream).unwrap();

        raw.write_all(&10u32.to_be_bytes()).unwrap();
        raw.write_all(b"abc").unwrap();
        drop(raw);
        wait_closed(&link);
        assert_eq!(link.try_recv().unwrap_err(), TransportError::Closed);
    }

    #[test]
    fn connect_to_a_dead_port_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(TcpLink::connect(&addr, Duration::from_millis(500)).is_err());
    }
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::{LinkCaps, Transport, TransportError};
use bytes::Bytes;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

const DEFAULT_MTU: usize = 2 * 1024 * 1024;
const QUEUE_CAPACITY: usize = 1024;

type Queue = Arc<Mutex<VecDeque<Bytes>>>;

/// One end of an in-memory link. Used by tests and the simulator.
///
/// Cloning gives another handle to the *same* end (shared queues), handy for
/// injecting frames or toggling the connection from a test.
#[derive(Debug, Clone)]
pub struct MemoryLink {
    inbox: Queue,
    outbox: Queue,
    connected: Arc<AtomicBool>,
    mtu: usize,
}

fn lock(q: &Queue) -> MutexGuard<'_, VecDeque<Bytes>> {
    // A poisoned queue is still a valid queue; keep going.
    q.lock().unwrap_or_else(|e| e.into_inner())
}

impl MemoryLink {
    /// Two connected ends with the default MTU.
    pub fn pair() -> (MemoryLink, MemoryLink) {
        Self::pair_with_mtu(DEFAULT_MTU)
    }

    pub fn pair_with_mtu(mtu: usize) -> (MemoryLink, MemoryLink) {
        let a_to_b: Queue = Arc::default();
        let b_to_a: Queue = Arc::default();
        let connected = Arc::new(AtomicBool::new(true));
        let a = MemoryLink {
            inbox: b_to_a.clone(),
            outbox: a_to_b.clone(),
            connected: connected.clone(),
            mtu,
        };
        let b = MemoryLink {
            inbox: a_to_b,
            outbox: b_to_a,
            connected,
            mtu,
        };
        (a, b)
    }

    /// Cut or restore the link (affects both ends).
    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::SeqCst);
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

impl Transport for MemoryLink {
    fn caps(&self) -> LinkCaps {
        LinkCaps {
            mtu: self.mtu,
            reliable: true,
        }
    }

    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        if !self.is_connected() {
            return Err(TransportError::Closed);
        }
        if frame.len() > self.mtu {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                mtu: self.mtu,
            });
        }
        let mut q = lock(&self.outbox);
        if q.len() >= QUEUE_CAPACITY {
            return Err(TransportError::QueueFull);
        }
        q.push_back(frame);
        Ok(())
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        if !self.is_connected() {
            return Err(TransportError::Closed);
        }
        Ok(lock(&self.inbox).pop_front())
    }

    fn is_open(&self) -> bool {
        self.is_connected()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivers_in_order_both_ways() {
        let (a, b) = MemoryLink::pair();
        a.send(Bytes::from_static(b"1")).unwrap();
        a.send(Bytes::from_static(b"2")).unwrap();
        b.send(Bytes::from_static(b"x")).unwrap();
        assert_eq!(b.try_recv().unwrap().unwrap(), Bytes::from_static(b"1"));
        assert_eq!(b.try_recv().unwrap().unwrap(), Bytes::from_static(b"2"));
        assert_eq!(b.try_recv().unwrap(), None);
        assert_eq!(a.try_recv().unwrap().unwrap(), Bytes::from_static(b"x"));
    }

    #[test]
    fn enforces_mtu() {
        let (a, _b) = MemoryLink::pair_with_mtu(4);
        assert_eq!(
            a.send(Bytes::from_static(b"12345")).unwrap_err(),
            TransportError::TooLarge { len: 5, mtu: 4 }
        );
        a.send(Bytes::from_static(b"1234")).unwrap();
    }

    #[test]
    fn disconnect_blocks_both_directions_and_restores() {
        let (a, b) = MemoryLink::pair();
        a.set_connected(false);
        assert_eq!(
            a.send(Bytes::from_static(b"x")).unwrap_err(),
            TransportError::Closed
        );
        assert_eq!(b.try_recv().unwrap_err(), TransportError::Closed);
        b.set_connected(true);
        a.send(Bytes::from_static(b"x")).unwrap();
        assert!(b.try_recv().unwrap().is_some());
    }

    #[test]
    fn full_queue_rejects() {
        let (a, _b) = MemoryLink::pair();
        for _ in 0..QUEUE_CAPACITY {
            a.send(Bytes::from_static(b"x")).unwrap();
        }
        assert_eq!(
            a.send(Bytes::from_static(b"x")).unwrap_err(),
            TransportError::QueueFull
        );
    }
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The unified Transport interface (TCP, QUIC, BLE, ... all look the same to the core).
//!
//! The interface is poll-based and synchronous on purpose: the core stays free of
//! any async runtime, and each adapter can run its own I/O however its platform needs.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod memory;

pub use memory::MemoryLink;

use bytes::Bytes;
use thiserror::Error;

/// What a link can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkCaps {
    /// Largest frame the link accepts, in bytes.
    pub mtu: usize,
    /// Whether the link delivers in order without loss.
    pub reliable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("link is closed or disconnected")]
    Closed,
    #[error("frame of {len} bytes exceeds the link MTU of {mtu}")]
    TooLarge { len: usize, mtu: usize },
    #[error("send queue is full")]
    QueueFull,
    /// The link is up but not usable yet (e.g. a secure handshake is still running).
    #[error("link is not ready yet")]
    NotReady,
}

/// A bidirectional link that carries whole frames.
pub trait Transport: Send {
    fn caps(&self) -> LinkCaps;

    /// Queue one frame for sending.
    fn send(&self, frame: Bytes) -> Result<(), TransportError>;

    /// Take the next received frame, if any. `Ok(None)` means nothing is waiting.
    fn try_recv(&self) -> Result<Option<Bytes>, TransportError>;

    /// Whether the link can still carry traffic. Frames already received may
    /// still be waiting in `try_recv` after this turns `false`.
    fn is_open(&self) -> bool {
        true
    }

    /// Whether `send` can succeed right now. Differs from `is_open` while a
    /// link is still setting itself up (e.g. a secure handshake).
    fn is_ready(&self) -> bool {
        self.is_open()
    }
}

/// A link that is permanently down. Used as a placeholder until a real one connects.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClosedLink;

impl Transport for ClosedLink {
    fn caps(&self) -> LinkCaps {
        LinkCaps {
            mtu: 0,
            reliable: false,
        }
    }

    fn send(&self, _frame: Bytes) -> Result<(), TransportError> {
        Err(TransportError::Closed)
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        Err(TransportError::Closed)
    }

    fn is_open(&self) -> bool {
        false
    }
}

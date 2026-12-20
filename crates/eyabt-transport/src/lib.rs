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
}

/// A bidirectional link that carries whole frames.
pub trait Transport: Send {
    fn caps(&self) -> LinkCaps;

    /// Queue one frame for sending.
    fn send(&self, frame: Bytes) -> Result<(), TransportError>;

    /// Take the next received frame, if any. `Ok(None)` means nothing is waiting.
    fn try_recv(&self) -> Result<Option<Bytes>, TransportError>;
}

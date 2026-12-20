// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use eyabt_proto::NodeId;
use thiserror::Error;

/// Why a secure link failed. Once a link fails it stays failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecureError {
    #[error("the underlying link closed")]
    LinkClosed,
    #[error("the handshake did not finish in time")]
    HandshakeTimeout,
    #[error("the Noise handshake failed")]
    Handshake,
    #[error("a record failed encryption or authentication")]
    Crypto,
    #[error("the peer's identity proof is invalid")]
    BadIdentityProof,
    #[error("peer {0} is not the peer we expected")]
    PeerNotAllowed(NodeId),
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("a message exceeds the maximum size")]
    TooLarge,
    #[error("the underlying link's MTU ({0}) is too small for secure records")]
    LinkTooSmall(usize),
}

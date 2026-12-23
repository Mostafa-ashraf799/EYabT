// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Secure link: wraps any [`eyabt_transport::Transport`] in a Noise session.
//!
//! * `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` handshake, then ChaCha20-Poly1305 records.
//!   The PSK is an ML-KEM-768 secret agreed in the handshake itself (hybrid
//!   post-quantum confidentiality).
//! * Each side proves its EYabT identity (Ed25519) by signing the final
//!   handshake hash, so the session is bound to the node IDs, not just to keys.
//! * Large frames are split into records; the link looks like a normal `Transport`.
//!
//! Requires an in-order, loss-free inner link (TCP, QUIC streams, in-memory).
//! Wire details: `protocol/SPEC.md`, "Secure link v1".

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod error;
mod link;

pub use error::SecureError;
pub use link::{PeerHandle, PeerPolicy, Role, SecureConfig, SecureLink, MAX_FRAME_LEN};

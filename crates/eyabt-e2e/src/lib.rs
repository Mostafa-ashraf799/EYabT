// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! End-to-end protection for frame payloads.
//!
//! The secure link protects one hop. This layer protects the whole path:
//!
//! * **Authenticity.** Every sealed payload carries the sender's Ed25519 key and a
//!   signature over the frame header and the body. The key must hash to the
//!   header's `source_id`, so nobody can send as someone else, and a relay or
//!   bridge cannot alter the header (except `hop_limit`) or the body unnoticed.
//! * **Confidentiality and forward secrecy** (unicast). Two nodes first exchange
//!   signed *Hello* frames carrying fresh ephemeral X25519 keys; a triple
//!   Diffie-Hellman gives a session with one hash chain per direction. Each
//!   message uses the next chain key (ChaCha20-Poly1305) and the chain moves
//!   on, so used keys no longer exist: leaking long-term keys later does not
//!   reveal old messages. Sessions are renewed every 10 minutes or 1000
//!   messages. Relays and bridges see only the header.
//! * **Replay protection.** The signed `packet_id`, `created_at` and `expires_at`
//!   are checked, and accepted packet IDs are remembered.
//!
//! Broadcast payloads are signed but not encrypted (there is no single recipient).
//!
//! Limits: the ratchet is one-directional per session (a stolen *current* chain
//! key exposes messages until the next renewal), and there is no post-quantum
//! component yet.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod directory;
mod seal;
mod session;

pub use directory::{KeyAnnouncement, PeerKeys};
pub use seal::{
    admit, verify_envelope, E2e, E2eError, HelloOutcome, Opened, HELLO_REPLY, HELLO_REQUEST,
    MAX_CLOCK_SKEW_SECS, OVERHEAD,
};

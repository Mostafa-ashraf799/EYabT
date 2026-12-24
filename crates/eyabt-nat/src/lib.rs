// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Rendezvous for EYabT bridges behind NATs.
//!
//! Both bridges ask a small public server "I am X and I want Y". When both have
//! asked for each other, each learns the other's public address, and they punch
//! through their NATs with [`discover`]'s socket.
//!
//! # Trust
//! The server is **not** trusted. It can refuse, lie about addresses, and see who
//! asks for whom (metadata). It cannot impersonate a bridge: the tunnel built
//! afterwards still authenticates the pinned peer identity end to end.
//!
//! * Registrations are signed, so nobody can register as you.
//! * Addresses are released only on mutual interest.
//! * A stateless cookie proves the source address before any signature check.
//! * Requests are padded so the server cannot amplify traffic.
//!
//! # Relay fallback
//! After learning each other's address, the bridges probe the direct path and
//! report to the server, which gives both the same verdict: direct, or (if the
//! operator enabled it) relay through the server. Relayed bytes are the bridges'
//! own encrypted tunnel; the server cannot read them.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod client;
pub mod lan;
mod server;
mod wire;

pub use client::{discover, discover_with, Discovery, NatError, Options, Route};
pub use server::{Limits, RelayLimits, Rendezvous, REGISTRATION_TTL_SECS, RELAY_IDLE_SECS};
pub use wire::REQUEST_LEN;

#[cfg(test)]
mod tests;

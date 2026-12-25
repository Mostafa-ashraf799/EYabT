// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! EYabT bridge: connects two distant islands of the network through a tunnel.
//!
//! A bridge sits between local links (radio / LAN) and one tunnel transport
//! (typically QUIC/TCP over the internet). It reads frame headers only, never
//! payloads, and is disabled until its owner turns it on. See
//! `docs/adr/0001-bridge.md`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod bridge;
mod config;
mod mailbox;
mod stats;
mod types;

pub use bridge::{
    Bridge, DamagedMailbox, FrameAdmission, CHECK_IN_MAX_AGE_SECS, IDLE_LINK_SECS, SILENT_LINK_SECS,
};
pub use config::BridgeConfig;
pub use stats::BridgeStats;
pub use types::{DropReason, Outcome, Side};

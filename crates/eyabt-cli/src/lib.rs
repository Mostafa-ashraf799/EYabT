// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Building blocks of the `eyabt-cli` tool: a demo node and a bridge runner.
//!
//! Everything here is platform glue (system clock, sockets, threads); the
//! protocol logic lives in the portable crates.
//!
//! The bridge-to-bridge tunnel is always encrypted and mutually authenticated
//! (`eyabt-secure`). Local neighbour links and demo-node payloads are still
//! plaintext, which is why non-loopback local addresses need an explicit opt-in.

#![forbid(unsafe_code)]

mod identity;
mod node;
mod runner;

pub use identity::{load_or_create, parse_node_id_hex, OsRng};
pub use node::{node_id_from_name, NodeClient, Received};
pub use runner::{ensure_loopback_or_allowed, BridgeRunner, TunnelMode};

use eyabt_core::Clock;
use std::time::{SystemTime, UNIX_EPOCH};

/// The real wall clock, for the platform layer only.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Building blocks of the `eyabt-cli` tool: a demo node and a bridge runner.
//!
//! Everything here is platform glue (system clock, sockets, threads); the
//! protocol logic lives in the portable crates.
//!
//! The bridge-to-bridge tunnel is always encrypted and mutually authenticated
//! (`eyabt-secure`), and node messages are signed and end-to-end encrypted
//! (`eyabt-e2e`). Local neighbour links carry those sealed frames but are not
//! themselves encrypted, so headers are visible there; that is why non-loopback
//! local addresses need an explicit opt-in.

#![forbid(unsafe_code)]

mod chat;
mod files;
mod identity;
mod node;
mod runner;

pub use chat::{printable, Chat, Reply, CHAT_HELP};
pub use eyabt_e2e::MessageId;
pub use identity::{load_or_create, parse_node_id_hex, OsRng};
pub use node::{NodeClient, Received};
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

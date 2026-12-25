// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! EYabT SDK: what an application builds on.
//!
//! Start with [`Eyabt`]; [`NodeClient`] is the messaging node underneath.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod app;
mod files;
mod gateway;
mod identity;
mod node;
mod trust;
mod wire;

pub use app::{
    split_page, Event, Eyabt, NetworkStatus, MAX_RESPONSE, STATUS_DENIED, STATUS_FAILED,
    STATUS_NO_SERVICE,
};
pub use eyabt_e2e::MessageId;
pub use eyabt_proto::NodeId;
pub use files::write_private;
pub use gateway::{GatewayPolicy, GATEWAY_SERVICE};
pub use identity::{change_passphrase, load_or_create, parse_node_id_hex, OsRng, MIN_PASSPHRASE};
pub use node::{Data, NodeClient, Received};
pub use trust::{
    accept_certificate, beside, load_blocked, read_certificate, revocation, rotate, set_block,
    Change,
};
pub use wire::Id;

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

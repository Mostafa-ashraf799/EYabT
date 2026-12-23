// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::types::{DropReason, Outcome, Side};
use std::collections::BTreeMap;

/// Counters only. Never contains frame content (RULES.md §2.7).
#[derive(Clone, Debug, Default)]
pub struct BridgeStats {
    pub forwarded_to_tunnel: u64,
    pub forwarded_to_local: u64,
    /// Receive errors on any link (e.g. the tunnel is down).
    pub recv_errors: u64,
    /// Frames held because the recipient could not be reached.
    pub stored: u64,
    /// Held frames handed on later.
    pub delivered_late: u64,
    dropped: BTreeMap<DropReason, u64>,
}

impl BridgeStats {
    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.dropped.get(&reason).copied().unwrap_or(0)
    }

    pub fn total_dropped(&self) -> u64 {
        self.dropped.values().sum()
    }

    pub(crate) fn record(&mut self, outcome: &Outcome) {
        match outcome {
            Outcome::Forwarded(Side::Tunnel) => self.forwarded_to_tunnel += 1,
            Outcome::Forwarded(Side::Local) => self.forwarded_to_local += 1,
            Outcome::Stored => self.stored += 1,
            Outcome::CheckedIn(n) => self.delivered_late += *n as u64,
            Outcome::Dropped(reason) => *self.dropped.entry(*reason).or_insert(0) += 1,
        }
    }
}

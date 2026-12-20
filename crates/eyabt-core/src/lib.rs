// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! EYabT portable core.
//!
//! Rules (see `RULES.md`): no OS APIs, no transport knowledge, time and
//! randomness are injected through traits, and no `unwrap`/`expect`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod dedup;
pub mod forward;
pub mod identity;
pub mod policy;
pub mod routing;
pub mod traits;

pub use dedup::DedupCache;
pub use forward::{check_forwardable, ForwardError};
pub use identity::{node_id_from_public_key, verify, Identity, IdentityError};
pub use policy::RateLimit;
pub use routing::RouteTable;
pub use traits::{Clock, ManualClock, Rng};

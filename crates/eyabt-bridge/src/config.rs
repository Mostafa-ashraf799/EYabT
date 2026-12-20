// SPDX-License-Identifier: LicenseRef-EYabT-1.0

/// Bridge settings. The defaults are the safe ones: **off**, no broadcast.
#[derive(Clone, Debug)]
pub struct BridgeConfig {
    /// Master switch. Off by default; the node owner must turn it on.
    pub enabled: bool,
    /// Carry broadcast frames across the tunnel (can flood the internet link).
    pub allow_broadcast: bool,
    /// Send frames for unknown destinations from the island into the tunnel.
    pub forward_unknown_destinations: bool,
    /// Burst size of the forwarding rate limit (frames).
    pub rate_burst: u64,
    /// Sustained forwarding rate (frames per second).
    pub rate_per_sec: u64,
    pub dedup_capacity: usize,
    pub dedup_ttl_secs: u64,
    pub route_capacity: usize,
    pub route_ttl_secs: u64,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_broadcast: false,
            forward_unknown_destinations: true,
            rate_burst: 200,
            rate_per_sec: 100,
            dedup_capacity: 65_536,
            dedup_ttl_secs: 600,
            route_capacity: 4_096,
            route_ttl_secs: 600,
        }
    }
}

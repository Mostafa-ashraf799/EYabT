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
    /// Signature checks allowed in a burst / per second when an admission
    /// filter is installed. Separate from the forwarding limit so a flood of
    /// forged frames can neither burn the CPU nor use up the real traffic's budget.
    pub verify_burst: u64,
    pub verify_per_sec: u64,
    pub dedup_capacity: usize,
    pub dedup_ttl_secs: u64,
    pub route_capacity: usize,
    pub route_ttl_secs: u64,
    /// Store-and-forward: how many frames / bytes to hold for unreachable
    /// nodes (0 frames disables), and the share one node may take.
    /// Also pass frames between local links. Needed when every neighbour has a
    /// link of its own (like TCP); not needed when the island shares a medium
    /// or runs its own mesh.
    pub relay_between_locals: bool,
    /// With `relay_between_locals`, each link is one neighbour: what one may
    /// send in a burst / per second, so it cannot use up everyone's budget.
    pub link_burst: u64,
    pub link_per_sec: u64,
    /// Nodes whose frames are never carried.
    pub blocked: std::collections::HashSet<eyabt_proto::NodeId>,
    pub mailbox_frames: usize,
    pub mailbox_bytes: usize,
    pub mailbox_per_destination: usize,
    pub mailbox_per_source: usize,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_broadcast: false,
            forward_unknown_destinations: true,
            rate_burst: 200,
            rate_per_sec: 100,
            verify_burst: 2_000,
            verify_per_sec: 1_000,
            dedup_capacity: 65_536,
            dedup_ttl_secs: 600,
            route_capacity: 4_096,
            route_ttl_secs: 600,
            relay_between_locals: false,
            link_burst: 100,
            link_per_sec: 40,
            blocked: std::collections::HashSet::new(),
            mailbox_frames: 1_000,
            mailbox_bytes: 8 * 1024 * 1024,
            mailbox_per_destination: 64,
            mailbox_per_source: 128,
        }
    }
}

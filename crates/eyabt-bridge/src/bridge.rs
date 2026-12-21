// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::config::BridgeConfig;
use crate::stats::BridgeStats;
use crate::types::{DropReason, Outcome, Side};
use bytes::Bytes;
use eyabt_core::{check_forwardable, Clock, DedupCache, ForwardError, RateLimit, RouteTable};
use eyabt_proto::{
    decode_header, decrement_hop_limit, Destination, Flags, Header, NodeId, HEADER_LEN,
};
use eyabt_transport::Transport;
use std::sync::Arc;

/// Frames read from one link per `poll` (keeps one noisy link from starving the rest).
const MAX_PER_LINK_PER_POLL: usize = 1024;

/// Decides whether a frame is authentic enough to be looked at further.
///
/// It sees the header and the payload bytes as they travel (so it can check
/// a signature) but never any key that could decrypt them. Frames it refuses
/// are dropped *before* they can touch the dedup cache or teach the bridge a
/// route, so forged frames cannot poison either.
pub trait FrameAdmission: Send + Sync {
    fn admit(&self, header: &Header, payload: &[u8]) -> bool;
}

impl<F> FrameAdmission for F
where
    F: Fn(&Header, &[u8]) -> bool + Send + Sync,
{
    fn admit(&self, header: &Header, payload: &[u8]) -> bool {
        self(header, payload)
    }
}

/// A bridge between a local island and a tunnel.
///
/// It reads headers only and edits `hop_limit` in place; payloads stay untouched.
pub struct Bridge {
    config: BridgeConfig,
    clock: Arc<dyn Clock>,
    locals: Vec<Box<dyn Transport>>,
    tunnel: Box<dyn Transport>,
    dedup: DedupCache,
    routes: RouteTable<Side>,
    limiter: RateLimit,
    verify_limiter: RateLimit,
    admission: Option<Box<dyn FrameAdmission>>,
    stats: BridgeStats,
}

impl Bridge {
    pub fn new(
        config: BridgeConfig,
        clock: Arc<dyn Clock>,
        locals: Vec<Box<dyn Transport>>,
        tunnel: Box<dyn Transport>,
    ) -> Self {
        let now = clock.now_secs();
        Self {
            dedup: DedupCache::new(config.dedup_capacity, config.dedup_ttl_secs),
            routes: RouteTable::new(config.route_capacity, config.route_ttl_secs),
            limiter: RateLimit::new(config.rate_burst, config.rate_per_sec, now),
            verify_limiter: RateLimit::new(config.verify_burst, config.verify_per_sec, now),
            admission: None,
            config,
            clock,
            locals,
            tunnel,
            stats: BridgeStats::default(),
        }
    }

    /// Only carry frames the filter admits (for example, ones with a valid
    /// sender signature). Without a filter the bridge trusts headers as sent.
    pub fn set_admission(&mut self, admission: Box<dyn FrameAdmission>) {
        self.admission = Some(admission);
    }

    /// Turn the bridge on or off. Takes effect on the next frame.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn stats(&self) -> &BridgeStats {
        &self.stats
    }

    /// Which side `node` was last heard on, if known and not expired.
    pub fn route_of(&self, node: &NodeId) -> Option<Side> {
        self.routes.lookup(node, self.clock.now_secs())
    }

    /// Attach another local link (e.g. a newly connected neighbour).
    pub fn add_local(&mut self, link: Box<dyn Transport>) {
        self.locals.push(link);
    }

    /// Number of local links currently attached.
    pub fn local_count(&self) -> usize {
        self.locals.len()
    }

    /// Whether the tunnel can currently carry traffic.
    pub fn tunnel_is_open(&self) -> bool {
        self.tunnel.is_open()
    }

    /// Whether the tunnel is fully set up (e.g. its secure handshake is done).
    pub fn tunnel_is_ready(&self) -> bool {
        self.tunnel.is_ready()
    }

    /// Swap in a new tunnel (e.g. after a reconnect). Learned routes and the
    /// de-duplication memory are kept.
    pub fn replace_tunnel(&mut self, tunnel: Box<dyn Transport>) {
        self.tunnel = tunnel;
    }

    /// Read everything waiting on all links and handle it. Returns how many
    /// frames were handled.
    pub fn poll(&mut self) -> usize {
        let inbound = self.receive_all();
        let count = inbound.len();
        for (frame, from) in inbound {
            self.handle_frame(frame, from);
        }
        count
    }

    /// Handle one frame that arrived from `from`.
    pub fn handle_frame(&mut self, frame: Bytes, from: Side) -> Outcome {
        let now = self.clock.now_secs();
        let outcome = self.process(frame, from, now);
        self.stats.record(&outcome);
        outcome
    }

    fn receive_all(&mut self) -> Vec<(Bytes, Side)> {
        let mut out = Vec::new();
        let mut errors = 0u64;
        let mut dead = Vec::new();
        for (index, link) in self.locals.iter().enumerate() {
            if !drain(link.as_ref(), Side::Local, &mut out, &mut errors) {
                dead.push(index);
            }
        }
        drain(self.tunnel.as_ref(), Side::Tunnel, &mut out, &mut errors);
        self.stats.recv_errors += errors;
        // A local link that reports an error is gone (its neighbour left): drop it.
        for index in dead.into_iter().rev() {
            self.locals.remove(index);
        }
        out
    }

    fn process(&mut self, frame: Bytes, from: Side, now: u64) -> Outcome {
        use DropReason as D;
        let drop = Outcome::Dropped;

        if !self.config.enabled {
            return drop(D::Disabled);
        }

        let Ok((header, payload_len)) = decode_header(&frame) else {
            return drop(D::Malformed);
        };
        if frame.len() != HEADER_LEN + payload_len {
            return drop(D::Malformed);
        }

        // Local-only frames never cross, in either direction.
        if header.flags.contains(Flags::NO_BRIDGE) {
            return drop(D::LocalOnly);
        }

        match check_forwardable(&header, now) {
            Ok(()) => {}
            Err(ForwardError::Expired) => return drop(D::Expired),
            Err(ForwardError::HopLimitExhausted) => return drop(D::HopLimit),
        }

        if matches!(header.destination, Destination::Broadcast) && !self.config.allow_broadcast {
            return drop(D::BroadcastBlocked);
        }

        if let Some(admission) = &self.admission {
            if !self.verify_limiter.try_acquire(now) {
                return drop(D::VerifyBudget);
            }
            if !admission.admit(&header, &frame[HEADER_LEN..]) {
                return drop(D::Unauthenticated);
            }
        }

        if self.dedup.contains(&header.packet_id, now) {
            return drop(D::Duplicate);
        }

        // Frames from the island teach us who is local. Tunnel-sourced entries
        // are learned only after a frame is actually forwarded (see below).
        if from == Side::Local {
            self.routes.learn(header.source, Side::Local, now);
        }

        let target = match header.destination {
            Destination::Broadcast => from.opposite(),
            Destination::Node(id) => match self.routes.lookup(&id, now) {
                Some(side) if side == from => return drop(D::DestinationOnSameSide),
                Some(side) => side,
                None => match from {
                    Side::Local if self.config.forward_unknown_destinations => Side::Tunnel,
                    Side::Local => return drop(D::UnknownDestination),
                    // The island resolves its own destinations.
                    Side::Tunnel => Side::Local,
                },
            },
        };

        if !self.limiter.try_acquire(now) {
            // Not recorded as seen, so the sender can retry later.
            return drop(D::RateLimited);
        }

        // One copy so `hop_limit` can be edited in place; the payload is not touched.
        let mut out = frame.to_vec();
        if decrement_hop_limit(&mut out).is_err() {
            return drop(D::HopLimit);
        }

        if !self.send_to(target, Bytes::from(out)) {
            // Not recorded as seen, so a retry after the link returns is allowed.
            return drop(D::SendFailed);
        }

        self.dedup.insert(header.packet_id, now);
        if from == Side::Tunnel {
            self.learn_from_tunnel(header.source, now);
        }
        Outcome::Forwarded(target)
    }

    /// A tunnel-sourced frame must not override a node we heard locally: a
    /// malicious remote bridge could otherwise claim our local nodes.
    fn learn_from_tunnel(&mut self, source: NodeId, now: u64) {
        if self.routes.lookup(&source, now) == Some(Side::Local) {
            return;
        }
        self.routes.learn(source, Side::Tunnel, now);
    }

    fn send_to(&self, target: Side, frame: Bytes) -> bool {
        match target {
            Side::Tunnel => self.tunnel.send(frame).is_ok(),
            Side::Local => {
                let mut delivered = false;
                for link in &self.locals {
                    if link.send(frame.clone()).is_ok() {
                        delivered = true;
                    }
                }
                delivered
            }
        }
    }
}

/// Read what is waiting on `link`. Returns `false` if the link reported an error.
fn drain(link: &dyn Transport, side: Side, out: &mut Vec<(Bytes, Side)>, errors: &mut u64) -> bool {
    for _ in 0..MAX_PER_LINK_PER_POLL {
        match link.try_recv() {
            Ok(Some(frame)) => out.push((frame, side)),
            Ok(None) => return true,
            Err(_) => {
                *errors += 1;
                return false;
            }
        }
    }
    true
}

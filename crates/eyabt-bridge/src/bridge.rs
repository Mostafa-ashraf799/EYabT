// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::config::BridgeConfig;
use crate::mailbox::{Caps, Mailbox, Stored};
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
/// A mail check-in must be this fresh, which limits replaying one.
pub const CHECK_IN_MAX_AGE_SECS: u64 = 60;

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
    mailbox: Mailbox,
}

impl Bridge {
    pub fn new(
        config: BridgeConfig,
        clock: Arc<dyn Clock>,
        locals: Vec<Box<dyn Transport>>,
        tunnel: Box<dyn Transport>,
    ) -> Self {
        let now = clock.now_secs();
        let mailbox = Mailbox::new(Caps {
            frames: config.mailbox_frames,
            bytes: config.mailbox_bytes,
            per_destination: config.mailbox_per_destination,
            per_source: config.mailbox_per_source,
        });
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
            mailbox,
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
        self.flush_to_tunnel();
        count
    }

    /// Frames currently waiting in the mailbox.
    pub fn mailbox_len(&self) -> usize {
        self.mailbox.entries.len()
    }

    /// Send mail that was waiting for the tunnel to come back.
    fn flush_to_tunnel(&mut self) {
        if !self.config.enabled || !self.tunnel.is_ready() {
            return;
        }
        let now = self.clock.now_secs();
        self.mailbox.purge(now);
        let mut done = Vec::new();
        for entry in self.mailbox.entries.iter_mut().filter(|e| e.tunnel_due) {
            if self.tunnel.send(entry.frame.clone()).is_err() {
                break;
            }
            entry.tunnel_due = false;
            self.stats.delivered_late += 1;
            // Delivered for good if we know the recipient is over there.
            if self.routes.lookup(&entry.destination, now) == Some(Side::Tunnel) {
                done.push((entry.source, entry.packet_id));
            }
        }
        self.mailbox
            .remove_where(|e| done.contains(&(e.source, e.packet_id)));
    }

    /// A node on the island says "I am here": hand over what was waiting.
    fn check_in(&mut self, header: &Header, payload: &[u8], now: u64) -> Outcome {
        let fresh = header.created_at.saturating_add(CHECK_IN_MAX_AGE_SECS) >= now
            && header.created_at <= now.saturating_add(CHECK_IN_MAX_AGE_SECS);
        // Without a filter nothing proves who is asking.
        let Some(admission) = &self.admission else {
            return Outcome::Dropped(DropReason::LocalOnly);
        };
        if !fresh {
            return Outcome::Dropped(DropReason::Expired);
        }
        if !self.verify_limiter.try_acquire(now) {
            return Outcome::Dropped(DropReason::VerifyBudget);
        }
        if !admission.admit(header, payload) {
            return Outcome::Dropped(DropReason::Unauthenticated);
        }
        if self.dedup.contains(&header.packet_id, now) {
            return Outcome::Dropped(DropReason::Duplicate);
        }
        self.dedup.insert(header.packet_id, now);
        self.routes.learn(header.source, Side::Local, now);
        self.mailbox.purge(now);
        let me = header.source;
        let mut delivered = Vec::new();
        for entry in self.mailbox.entries.iter().filter(|e| e.destination == me) {
            if !self.send_to(Side::Local, entry.frame.clone()) {
                break;
            }
            delivered.push((entry.source, entry.packet_id));
        }
        self.mailbox
            .remove_where(|e| delivered.contains(&(e.source, e.packet_id)));
        Outcome::CheckedIn(delivered.len())
    }

    /// Hold `frame` for later. Only authenticated unicast frames that ask for it.
    fn store(&mut self, header: &Header, frame: &[u8], tunnel_due: bool, now: u64) -> bool {
        let Destination::Node(destination) = header.destination else {
            return false;
        };
        if !header.flags.contains(Flags::STORE_AND_FORWARD) || self.admission.is_none() {
            return false;
        }
        let item = Stored {
            packet_id: header.packet_id,
            source: header.source,
            destination,
            expires_at: header.expires_at,
            frame: Bytes::copy_from_slice(frame),
            tunnel_due,
        };
        self.mailbox.put(item, now)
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

        // A signed, local-only, store-and-forward broadcast is a mail check-in.
        if from == Side::Local
            && header.flags.contains(Flags::NO_BRIDGE)
            && header.flags.contains(Flags::STORE_AND_FORWARD)
            && matches!(header.destination, Destination::Broadcast)
        {
            return self.check_in(&header, &frame[HEADER_LEN..], now);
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
            Destination::Broadcast => Some(from.opposite()),
            Destination::Node(id) => match self.routes.lookup(&id, now) {
                Some(side) if side == from => None,
                Some(side) => Some(side),
                None => match from {
                    Side::Local if self.config.forward_unknown_destinations => Some(Side::Tunnel),
                    Side::Local => None,
                    // The island resolves its own destinations.
                    Side::Tunnel => Some(Side::Local),
                },
            },
        };

        // One copy so `hop_limit` can be edited in place; the payload is not touched.
        let mut out = frame.to_vec();
        if decrement_hop_limit(&mut out).is_err() {
            return drop(D::HopLimit);
        }

        if !self.limiter.try_acquire(now) {
            // Not recorded as seen, so the sender can retry later.
            return drop(D::RateLimited);
        }

        let Some(target) = target else {
            // Nowhere to send it. The recipient may collect it here later.
            if self.store(&header, &out, false, now) {
                self.accept(&header, from, now);
                return Outcome::Stored;
            }
            let known = matches!(header.destination, Destination::Node(id)
                if self.routes.lookup(&id, now).is_some());
            return drop(if known {
                D::DestinationOnSameSide
            } else {
                D::UnknownDestination
            });
        };

        let known_remote = matches!(header.destination, Destination::Node(id)
            if self.routes.lookup(&id, now) == Some(Side::Tunnel));
        if !self.send_to(target, Bytes::from(out.clone())) {
            if self.store(&header, &out, target == Side::Tunnel, now) {
                self.accept(&header, from, now);
                return Outcome::Stored;
            }
            // Not recorded as seen, so a retry after the link returns is allowed.
            return drop(D::SendFailed);
        }
        // "Sent" to the island does not mean the recipient was there, and an
        // unknown recipient may be on either side: keep a copy to be collected.
        if !(target == Side::Tunnel && known_remote) {
            self.store(&header, &out, false, now);
        }
        self.accept(&header, from, now);
        Outcome::Forwarded(target)
    }

    /// Remember an accepted frame so it is not handled twice.
    fn accept(&mut self, header: &Header, from: Side, now: u64) {
        self.dedup.insert(header.packet_id, now);
        if from == Side::Tunnel {
            self.learn_from_tunnel(header.source, now);
        }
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

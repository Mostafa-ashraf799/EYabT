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
/// With separate neighbour links: how long one may stay before proving itself
/// with an authenticated frame, and how long a proven one may then stay quiet
/// (nodes check in every 30 seconds).
pub const SILENT_LINK_SECS: u64 = 10;
pub const IDLE_LINK_SECS: u64 = 120;
const MAILBOX_MAGIC: &[u8] = b"EYMB1";

/// The saved mailbox is not in the expected format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamagedMailbox;

/// (still has to cross the tunnel, frame)
fn parse_mailbox(data: &[u8]) -> Option<Vec<(bool, &[u8])>> {
    let data = data.strip_prefix(MAILBOX_MAGIC)?;
    let (count, mut data) = data.split_first_chunk::<4>()?;
    let mut out = Vec::new();
    for _ in 0..u32::from_be_bytes(*count) {
        let (&[due], rest) = data.split_first_chunk::<1>()?;
        let (len, rest) = rest.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
        if due > 1 || len > rest.len() {
            return None;
        }
        let (frame, rest) = rest.split_at(len);
        out.push((due == 1, frame));
        data = rest;
    }
    data.is_empty().then_some(out)
}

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

struct LinkState {
    limiter: RateLimit,
    /// Drop the link if nothing authentic arrives before this.
    expires_at: u64,
    /// Who the link itself proved to be, when it authenticates.
    peer: Option<NodeId>,
    /// We opened it, so it has no expiry.
    dialed: bool,
}

impl LinkState {
    fn new(config: &BridgeConfig, now: u64) -> Self {
        Self {
            limiter: RateLimit::new(config.link_burst, config.link_per_sec, now),
            expires_at: now + SILENT_LINK_SECS,
            peer: None,
            dialed: false,
        }
    }
}

const BROADCAST_BURST: u64 = 20;
const BROADCAST_PER_SEC: u64 = 5;

/// A bridge between a local island and a tunnel.
///
/// It reads headers only and edits `hop_limit` in place; payloads stay untouched.
pub struct Bridge {
    config: BridgeConfig,
    clock: Arc<dyn Clock>,
    locals: Vec<Box<dyn Transport>>,
    /// One per entry of `locals`.
    link_state: Vec<LinkState>,
    tunnel: Box<dyn Transport>,
    dedup: DedupCache,
    routes: RouteTable<Side>,
    limiter: RateLimit,
    verify_limiter: RateLimit,
    broadcast_limiter: RateLimit,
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
        let link_state = locals
            .iter()
            .map(|_| LinkState::new(&config, now))
            .collect();
        Self {
            link_state,
            dedup: DedupCache::new(config.dedup_capacity, config.dedup_ttl_secs),
            routes: RouteTable::new(config.route_capacity, config.route_ttl_secs),
            limiter: RateLimit::new(config.rate_burst, config.rate_per_sec, now),
            verify_limiter: RateLimit::new(config.verify_burst, config.verify_per_sec, now),
            broadcast_limiter: RateLimit::new(BROADCAST_BURST, BROADCAST_PER_SEC, now),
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
        self.link_state
            .push(LinkState::new(&self.config, self.clock.now_secs()));
    }

    /// Attach a local link that already proved it belongs to `peer`. Only that
    /// peer's mail can be collected through it.
    pub fn add_local_peer(&mut self, link: Box<dyn Transport>, peer: NodeId) {
        self.add_local(link);
        if let Some(state) = self.link_state.last_mut() {
            state.peer = Some(peer);
        }
    }

    /// Attach a link we chose to open to another relay. It is not dropped for
    /// being quiet: we are the ones who decide to keep it.
    pub fn add_dialed_peer(&mut self, link: Box<dyn Transport>, peer: NodeId) {
        self.add_local_peer(link, peer);
        if let Some(state) = self.link_state.last_mut() {
            state.expires_at = u64::MAX;
            state.dialed = true;
        }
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
        self.drop_idle_links();
        let (inbound, dead) = self.receive_all();
        let count = inbound.len();
        for (frame, from, origin) in inbound {
            self.handle_from(frame, from, origin);
        }
        // Removed only now, so `origin` indexes stayed valid above.
        for index in dead.into_iter().rev() {
            self.locals.remove(index);
            self.link_state.remove(index);
        }
        self.flush_to_tunnel();
        count
    }

    fn drop_idle_links(&mut self) {
        if !self.config.relay_between_locals {
            return;
        }
        let now = self.clock.now_secs();
        for index in (0..self.locals.len()).rev() {
            if self.link_state[index].expires_at < now {
                self.locals.remove(index);
                self.link_state.remove(index);
            }
        }
    }

    /// The link sent something authentic: let it stay.
    fn keep_link(&mut self, origin: Option<usize>, now: u64) {
        if let Some(link) = origin
            .and_then(|i| self.link_state.get_mut(i))
            .filter(|l| !l.dialed)
        {
            link.expires_at = now + IDLE_LINK_SECS;
        }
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
        let mut sent = 0u64;
        for entry in self.mailbox.entries.iter_mut().filter(|e| e.tunnel_due) {
            if self.tunnel.send(entry.frame.clone()).is_err() {
                break;
            }
            entry.tunnel_due = false;
            sent += 1;
            // Delivered for good if we know the recipient is over there.
            if self.routes.lookup(&entry.destination, now) == Some(Side::Tunnel) {
                done.push((entry.source, entry.packet_id));
            }
        }
        self.stats.delivered_late += sent;
        self.mailbox.version += sent;
        self.mailbox
            .remove_where(|e| done.contains(&(e.source, e.packet_id)));
    }

    /// Changes whenever the mailbox content does.
    pub fn mailbox_version(&self) -> u64 {
        self.mailbox.version
    }

    /// Serialize the mailbox. Bodies stay sealed, but it shows who is waiting
    /// for mail from whom, so keep it private.
    pub fn export_mailbox(&self) -> Vec<u8> {
        let mut out = MAILBOX_MAGIC.to_vec();
        out.extend_from_slice(&(self.mailbox.entries.len() as u32).to_be_bytes());
        for e in &self.mailbox.entries {
            out.push(u8::from(e.tunnel_due));
            out.extend_from_slice(&(e.frame.len() as u32).to_be_bytes());
            out.extend_from_slice(&e.frame);
        }
        out
    }

    /// Load what [`Bridge::export_mailbox`] wrote and return how many frames
    /// were kept. Each frame is checked again, as if it had just arrived, so set
    /// the admission filter first. A damaged file imports nothing.
    pub fn import_mailbox(&mut self, data: &[u8]) -> Result<usize, DamagedMailbox> {
        let items = parse_mailbox(data).ok_or(DamagedMailbox)?;
        let now = self.clock.now_secs();
        let before = self.mailbox.entries.len();
        for (tunnel_due, frame) in items {
            let Ok((header, payload_len)) = decode_header(frame) else {
                continue;
            };
            if frame.len() != HEADER_LEN + payload_len
                || header.expires_at < now
                || !self
                    .admission
                    .as_ref()
                    .is_some_and(|a| a.admit(&header, &frame[HEADER_LEN..]))
            {
                continue;
            }
            self.store(&header, frame, tunnel_due, now);
        }
        Ok(self.mailbox.entries.len() - before)
    }

    /// A node on the island says "I am here": hand over what was waiting.
    fn check_in(
        &mut self,
        header: &Header,
        payload: &[u8],
        origin: Option<usize>,
        now: u64,
    ) -> Outcome {
        if self.config.blocked.contains(&header.source) {
            return Outcome::Dropped(DropReason::Unauthenticated);
        }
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
        // A check-in captured elsewhere is useless on someone else's link.
        let link_peer = origin
            .and_then(|i| self.link_state.get(i))
            .and_then(|l| l.peer);
        if link_peer.is_some_and(|peer| peer != header.source) {
            return Outcome::Dropped(DropReason::Unauthenticated);
        }
        if !admission.admit(header, payload) {
            return Outcome::Dropped(DropReason::Unauthenticated);
        }
        if self.dedup.contains(&header.packet_id, now) {
            return Outcome::Dropped(DropReason::Duplicate);
        }
        self.dedup.insert(header.packet_id, now);
        self.keep_link(origin, now);
        self.routes.learn(header.source, Side::Local, now);
        self.mailbox.purge(now);
        let me = header.source;
        let mut delivered = Vec::new();
        for entry in self.mailbox.entries.iter().filter(|e| e.destination == me) {
            // Only to the link that asked, when we know which one that was.
            let sent = match origin.and_then(|i| self.locals.get(i)) {
                Some(link) => link.send(entry.frame.clone()).is_ok(),
                None => self.send_to(Side::Local, entry.frame.clone()),
            };
            if !sent {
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
        self.handle_from(frame, from, None)
    }

    /// `origin` is the local link the frame came in on, so it is not sent back.
    fn handle_from(&mut self, frame: Bytes, from: Side, origin: Option<usize>) -> Outcome {
        let now = self.clock.now_secs();
        let outcome = self.process(frame, from, origin, now);
        self.stats.record(&outcome);
        outcome
    }

    /// Waiting frames with their origin, and the local links that have died.
    #[allow(clippy::type_complexity)]
    fn receive_all(&mut self) -> (Vec<(Bytes, Side, Option<usize>)>, Vec<usize>) {
        let mut out = Vec::new();
        let mut errors = 0u64;
        let mut dead = Vec::new();
        for (index, link) in self.locals.iter().enumerate() {
            if !drain(
                link.as_ref(),
                Side::Local,
                Some(index),
                &mut out,
                &mut errors,
            ) {
                dead.push(index);
            }
        }
        drain(
            self.tunnel.as_ref(),
            Side::Tunnel,
            None,
            &mut out,
            &mut errors,
        );
        self.stats.recv_errors += errors;
        // A local link that reports an error is gone (its neighbour left): drop it.
        (out, dead)
    }

    fn process(&mut self, frame: Bytes, from: Side, origin: Option<usize>, now: u64) -> Outcome {
        use DropReason as D;
        let drop = Outcome::Dropped;

        if !self.config.enabled {
            return drop(D::Disabled);
        }

        // Before anything costs us time or shared budget.
        if let Some(link) = origin.and_then(|i| self.link_state.get_mut(i)) {
            if self.config.relay_between_locals && !link.limiter.try_acquire(now) {
                return drop(D::RateLimited);
            }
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
            return self.check_in(&header, &frame[HEADER_LEN..], origin, now);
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

        // Without `allow_broadcast` nothing broadcast crosses the tunnel, but
        // neighbours who reach each other only through us still hear it.
        let broadcast = matches!(header.destination, Destination::Broadcast);
        let stays_here = broadcast && !self.config.allow_broadcast;
        if stays_here && !(from == Side::Local && self.config.relay_between_locals) {
            return drop(D::BroadcastBlocked);
        }

        if self.config.blocked.contains(&header.source) {
            return drop(D::Unauthenticated);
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

        self.keep_link(origin, now);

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

        // One broadcast becomes many sends: keep them rare.
        if broadcast && !self.broadcast_limiter.try_acquire(now) {
            return drop(D::RateLimited);
        }

        if !self.limiter.try_acquire(now) {
            // Not recorded as seen, so the sender can retry later.
            return drop(D::RateLimited);
        }

        // Neighbours on their own links only hear each other through us.
        let relayed = self.config.relay_between_locals
            && from == Side::Local
            && match header.destination {
                Destination::Broadcast => true,
                Destination::Node(id) => self.routes.lookup(&id, now) != Some(Side::Tunnel),
            }
            && self.send_to_locals(&Bytes::from(out.clone()), origin);

        if stays_here {
            self.accept(&header, from, now);
            return if relayed {
                Outcome::Forwarded(Side::Local)
            } else {
                drop(D::BroadcastBlocked)
            };
        }

        let Some(target) = target else {
            if relayed {
                // The recipient may have left just now: keep a copy as well.
                self.store(&header, &out, false, now);
                self.accept(&header, from, now);
                return Outcome::Forwarded(Side::Local);
            }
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
            if relayed {
                self.accept(&header, from, now);
                return Outcome::Forwarded(Side::Local);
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
            Side::Local => self.send_to_locals(&frame, None),
        }
    }

    /// Send on every local link except `skip`. A unicast frame goes only to the
    /// link that proved it is the destination, when there is one. `true` if any
    /// link took it.
    fn send_to_locals(&self, frame: &Bytes, skip: Option<usize>) -> bool {
        let owner = match decode_header(frame).map(|(h, _)| h.destination) {
            Ok(Destination::Node(id)) if self.link_state.iter().any(|l| l.peer == Some(id)) => {
                Some(id)
            }
            _ => None,
        };
        let mut delivered = false;
        for (index, link) in self.locals.iter().enumerate() {
            let wanted =
                owner.is_none() || self.link_state.get(index).and_then(|l| l.peer) == owner;
            if Some(index) != skip && wanted && link.send(frame.clone()).is_ok() {
                delivered = true;
            }
        }
        delivered
    }
}

/// Read what is waiting on `link`. Returns `false` if the link reported an error.
fn drain(
    link: &dyn Transport,
    side: Side,
    origin: Option<usize>,
    out: &mut Vec<(Bytes, Side, Option<usize>)>,
    errors: &mut u64,
) -> bool {
    for _ in 0..MAX_PER_LINK_PER_POLL {
        match link.try_recv() {
            Ok(Some(frame)) => out.push((frame, side, origin)),
            Ok(None) => return true,
            Err(_) => {
                *errors += 1;
                return false;
            }
        }
    }
    true
}

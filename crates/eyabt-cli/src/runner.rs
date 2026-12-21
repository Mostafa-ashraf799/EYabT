// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::SystemClock;
use bytes::Bytes;
use eyabt_bridge::{Bridge, BridgeConfig};
use eyabt_core::Identity;
use eyabt_proto::NodeId;
use eyabt_secure::{PeerHandle, Role, SecureConfig, SecureLink};
use eyabt_transport::{ClosedLink, LinkCaps, Transport, TransportError};
use eyabt_transport_tcp::TcpLink;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many local neighbours one bridge accepts (bounds memory and threads).
const DEFAULT_MAX_LOCALS: usize = 64;
const RECONNECT_INTERVAL: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Unauthenticated tunnel connections kept at once, in total and per remote IP.
/// Each costs a few key exchanges at most and dies after the handshake timeout.
const MAX_PENDING: usize = 16;
const MAX_PENDING_PER_IP: usize = 4;
/// Local neighbour links per remote IP, so one machine cannot take every slot.
const MAX_LOCALS_PER_IP: usize = 8;

/// How the tunnel to the remote bridge is established.
pub enum TunnelMode {
    /// Wait for the remote bridge to connect to us.
    Listen(TcpListener),
    /// Connect out to the remote bridge, retrying when the link drops.
    Connect {
        addr: SocketAddr,
        last_attempt: Option<Instant>,
    },
}

impl TunnelMode {
    pub fn listen(addr: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self::Listen(listener))
    }

    pub fn connect(addr: SocketAddr) -> Self {
        Self::Connect {
            addr,
            last_attempt: None,
        }
    }
}

/// Refuse non-loopback addresses unless the operator explicitly accepts
/// plaintext. Used for the *local* side (neighbours and demo nodes), which is
/// not encrypted; the bridge-to-bridge tunnel always is.
pub fn ensure_loopback_or_allowed(addr: &SocketAddr, allow_insecure: bool) -> Result<(), String> {
    if addr.ip().is_loopback() || allow_insecure {
        Ok(())
    } else {
        Err(format!(
            "{addr} is not a loopback address and local links are NOT encrypted; \
             pass --insecure-plaintext to accept that risk"
        ))
    }
}

/// A link that counts itself against its remote IP and gives the slot back
/// when it is dropped (closed by either side, pruned by the bridge, ...).
struct Counted {
    inner: TcpLink,
    slot: Arc<AtomicUsize>,
}

impl Counted {
    fn new(inner: TcpLink, slot: Arc<AtomicUsize>) -> Self {
        slot.fetch_add(1, Ordering::SeqCst);
        Self { inner, slot }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.slot.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Transport for Counted {
    fn caps(&self) -> LinkCaps {
        self.inner.caps()
    }
    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        self.inner.send(frame)
    }
    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        self.inner.try_recv()
    }
    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
}

/// Runs one [`Bridge`] over real TCP: accepts local neighbours, keeps the
/// tunnel up, and forwards. Call [`BridgeRunner::tick`] in a loop.
pub struct BridgeRunner {
    bridge: Bridge,
    local_listener: TcpListener,
    tunnel_mode: TunnelMode,
    max_locals: usize,
    identity: Arc<Identity>,
    secure_config: SecureConfig,
    peer: Option<PeerHandle>,
    /// Incoming tunnel connections still proving who they are (listen mode).
    pending: Vec<(IpAddr, SecureLink)>,
    local_slots: HashMap<IpAddr, Arc<AtomicUsize>>,
}

impl BridgeRunner {
    pub fn new(
        config: BridgeConfig,
        local_addr: SocketAddr,
        tunnel_mode: TunnelMode,
        identity: Arc<Identity>,
        secure_config: SecureConfig,
    ) -> io::Result<Self> {
        let local_listener = TcpListener::bind(local_addr)?;
        local_listener.set_nonblocking(true)?;
        let mut bridge = Bridge::new(
            config,
            Arc::new(SystemClock),
            Vec::new(),
            Box::new(ClosedLink),
        );
        // Carry only frames whose sender signature checks out: this stops
        // spoofed sources, dedup poisoning and route hijacking at the door.
        bridge.set_admission(Box::new(eyabt_e2e::admit));
        Ok(Self {
            bridge,
            local_listener,
            tunnel_mode,
            max_locals: DEFAULT_MAX_LOCALS,
            identity,
            secure_config,
            peer: None,
            pending: Vec::new(),
            local_slots: HashMap::new(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_listener.local_addr()
    }

    /// The address the tunnel listens on, when in listen mode.
    pub fn tunnel_listen_addr(&self) -> Option<SocketAddr> {
        match &self.tunnel_mode {
            TunnelMode::Listen(l) => l.local_addr().ok(),
            TunnelMode::Connect { .. } => None,
        }
    }

    /// The authenticated identity of the remote bridge, once the tunnel's
    /// handshake has completed (`None` while connecting or after a drop).
    pub fn tunnel_peer(&self) -> Option<NodeId> {
        self.peer.as_ref().and_then(PeerHandle::get)
    }

    pub fn bridge(&self) -> &Bridge {
        &self.bridge
    }

    /// One round of work: accept neighbours, maintain the tunnel, forward frames.
    /// Returns how many frames were handled.
    pub fn tick(&mut self) -> usize {
        self.accept_locals();
        self.maintain_tunnel();
        self.bridge.poll()
    }

    fn accept_locals(&mut self) {
        // Forget IPs that no longer hold any slot, so this map stays small.
        self.local_slots
            .retain(|_, slot| slot.load(Ordering::SeqCst) > 0);
        while let Ok((stream, from)) = self.local_listener.accept() {
            if self.bridge.local_count() >= self.max_locals {
                continue; // dropping the stream closes it
            }
            let slot = self.local_slots.entry(from.ip()).or_default().clone();
            if slot.load(Ordering::SeqCst) >= MAX_LOCALS_PER_IP {
                continue;
            }
            if let Ok(link) = TcpLink::from_stream(stream) {
                self.bridge.add_local(Box::new(Counted::new(link, slot)));
            }
        }
    }

    fn new_secure(&self, link: TcpLink, role: Role) -> Option<SecureLink> {
        SecureLink::new(
            Box::new(link),
            role,
            self.identity.clone(),
            Arc::new(SystemClock),
            self.secure_config.clone(),
        )
        .ok()
    }

    fn install(&mut self, secure: SecureLink) {
        self.peer = Some(secure.peer_handle());
        let boxed: Box<dyn Transport> = Box::new(secure);
        self.bridge.replace_tunnel(boxed);
    }

    fn maintain_tunnel(&mut self) {
        if matches!(self.tunnel_mode, TunnelMode::Listen(_)) {
            self.maintain_listener();
        } else {
            self.maintain_connector();
        }
    }

    /// Listen mode. Incoming connections wait in a small bounded pool while
    /// they handshake. The first to *authenticate as an allowed peer* becomes
    /// the tunnel; squatters and garbage just time out. An authenticated
    /// tunnel is never displaced by a newcomer.
    fn maintain_listener(&mut self) {
        let mut accepted = Vec::new();
        if let TunnelMode::Listen(listener) = &self.tunnel_mode {
            while let Ok((stream, from)) = listener.accept() {
                accepted.push((stream, from.ip()));
            }
        }
        let ready = self.bridge.tunnel_is_ready();
        for (stream, ip) in accepted {
            let same_ip = self.pending.iter().filter(|(p, _)| *p == ip).count();
            if ready || self.pending.len() >= MAX_PENDING || same_ip >= MAX_PENDING_PER_IP {
                continue; // dropping the stream closes it
            }
            if let Ok(link) = TcpLink::from_stream(stream) {
                if let Some(secure) = self.new_secure(link, Role::Responder) {
                    self.pending.push((ip, secure));
                }
            }
        }

        // Drive handshakes forward without reading application data.
        let mut winner = None;
        self.pending.retain(|(_, link)| {
            link.advance_handshake();
            link.is_open()
        });
        if !self.bridge.tunnel_is_ready() {
            if let Some(i) = self.pending.iter().position(|(_, l)| l.is_ready()) {
                winner = Some(self.pending.swap_remove(i).1);
            }
        }
        if let Some(secure) = winner {
            self.pending.clear();
            self.install(secure);
        }
    }

    fn maintain_connector(&mut self) {
        let TunnelMode::Connect { addr, last_attempt } = &mut self.tunnel_mode else {
            return;
        };
        if self.bridge.tunnel_is_open() {
            return;
        }
        let due = last_attempt.is_none_or(|t| t.elapsed() >= RECONNECT_INTERVAL);
        if !due {
            return;
        }
        *last_attempt = Some(Instant::now());
        let target = *addr;
        if let Ok(link) = TcpLink::connect(&target, CONNECT_TIMEOUT) {
            if let Some(secure) = self.new_secure(link, Role::Initiator) {
                self.install(secure);
            }
        }
    }
}

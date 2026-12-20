// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::SystemClock;
use eyabt_bridge::{Bridge, BridgeConfig};
use eyabt_core::Identity;
use eyabt_proto::NodeId;
use eyabt_secure::{PeerHandle, Role, SecureConfig, SecureLink};
use eyabt_transport::{ClosedLink, Transport};
use eyabt_transport_tcp::TcpLink;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many local neighbours one bridge accepts (bounds memory and threads).
const DEFAULT_MAX_LOCALS: usize = 64;
const RECONNECT_INTERVAL: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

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
        let bridge = Bridge::new(
            config,
            Arc::new(SystemClock),
            Vec::new(),
            Box::new(ClosedLink),
        );
        Ok(Self {
            bridge,
            local_listener,
            tunnel_mode,
            max_locals: DEFAULT_MAX_LOCALS,
            identity,
            secure_config,
            peer: None,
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
        while let Ok((stream, _)) = self.local_listener.accept() {
            if self.bridge.local_count() >= self.max_locals {
                continue; // dropping the stream closes it
            }
            if let Ok(link) = TcpLink::from_stream(stream) {
                self.bridge.add_local(Box::new(link));
            }
        }
    }

    /// Wrap a fresh TCP connection in the encrypted, authenticated link.
    fn secure(&mut self, link: TcpLink, role: Role) {
        let secure = match SecureLink::new(
            Box::new(link),
            role,
            self.identity.clone(),
            Arc::new(SystemClock),
            self.secure_config.clone(),
        ) {
            Ok(secure) => secure,
            Err(_) => return,
        };
        self.peer = Some(secure.peer_handle());
        let boxed: Box<dyn Transport> = Box::new(secure);
        self.bridge.replace_tunnel(boxed);
    }

    fn maintain_tunnel(&mut self) {
        match &mut self.tunnel_mode {
            TunnelMode::Listen(listener) => {
                // Keep accepting until the tunnel is *ready* (authenticated),
                // not merely open: an idle or half-finished connection must not
                // be able to keep the real peer out. A new connection replaces
                // the unauthenticated one; an authenticated tunnel is never
                // displaced.
                if self.bridge.tunnel_is_ready() {
                    return;
                }
                if let Ok((stream, _)) = listener.accept() {
                    if let Ok(link) = TcpLink::from_stream(stream) {
                        self.secure(link, Role::Responder);
                    }
                }
            }
            TunnelMode::Connect { addr, last_attempt } => {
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
                    self.secure(link, Role::Initiator);
                }
            }
        }
    }
}

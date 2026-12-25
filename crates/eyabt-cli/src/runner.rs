// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::OsRng;
use crate::SystemClock;
use bytes::Bytes;
use eyabt_bridge::{Bridge, BridgeConfig};
use eyabt_core::Identity;
use eyabt_nat::lan::Responder;
use eyabt_nat::{discover_with, Discovery, NatError, Options, Route};
use eyabt_proto::NodeId;
use eyabt_sdk::write_private;
use eyabt_secure::{PeerHandle, Role, SecureConfig, SecureLink};
use eyabt_transport::{ClosedLink, LinkCaps, Transport, TransportError};
use eyabt_transport_quic::{PunchHandle, QuicEndpoint};
use eyabt_transport_tcp::{StreamLink, TcpLink};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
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

/// Neighbour connections still doing their handshake, in total and per IP.
const MAX_PENDING_LOCALS: usize = 16;
const MAX_PENDING_LOCALS_PER_IP: usize = 4;

/// How the tunnel to the remote bridge is established.
pub enum TunnelMode {
    /// Wait for the remote bridge to connect to us.
    Listen(TcpListener),
    /// Connect out to the remote bridge, retrying when the link drops.
    Connect {
        addr: SocketAddr,
        last_attempt: Option<Instant>,
    },
    /// QUIC (UDP). One socket both accepts and dials, which is what NAT
    /// hole punching needs. `remote` + `dial` = connect out (retrying);
    /// `remote` without `dial` = wait while punching a hole toward it.
    Quic {
        endpoint: QuicEndpoint,
        remote: Option<SocketAddr>,
        dial: bool,
        last_attempt: Option<Instant>,
        _punch: Option<PunchHandle>,
    },
}

impl TunnelMode {
    pub fn listen(addr: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self::Listen(listener))
    }

    /// QUIC: wait for the remote bridge on a UDP port.
    pub fn quic_listen(addr: SocketAddr) -> io::Result<Self> {
        Self::quic(addr, None, false, true)
    }

    /// QUIC: dial the remote bridge (it must be reachable, or punching).
    pub fn quic_connect(local: SocketAddr, remote: SocketAddr) -> io::Result<Self> {
        Self::quic(local, Some(remote), true, false)
    }

    /// QUIC NAT traversal, waiting side: send packets toward `remote` from our
    /// fixed UDP port so its NAT lets the other bridge's packets in, and accept
    /// the connection the other side dials. Only one side of a pair dials.
    pub fn quic_punch(local: SocketAddr, remote: SocketAddr) -> io::Result<Self> {
        Self::quic(local, Some(remote), false, true)
    }

    fn quic(
        local: SocketAddr,
        remote: Option<SocketAddr>,
        dial: bool,
        accepting: bool,
    ) -> io::Result<Self> {
        let endpoint = QuicEndpoint::bind(local, accepting)?;
        let punch = match (remote, dial) {
            (Some(r), false) => Some(endpoint.start_punching(r, Duration::from_millis(500))),
            _ => None,
        };
        Ok(Self::Quic {
            endpoint,
            remote,
            dial,
            last_attempt: None,
            _punch: punch,
        })
    }

    /// QUIC with automatic NAT traversal: learn the other bridge's public
    /// address from a rendezvous server, then punch. If the direct path does
    /// not work and the server offers a relay, both go through it. Blocks until
    /// the other bridge shows up. The bridge with the smaller node id dials;
    /// the other one punches and accepts.
    pub fn quic_rendezvous(
        local: SocketAddr,
        server: SocketAddr,
        identity: &Identity,
        peer: NodeId,
        options: Options,
    ) -> Result<(Self, Discovery), NatError> {
        let socket = UdpSocket::bind(local)?;
        let found = discover_with(&socket, server, identity, peer, &mut OsRng, options)?;
        let dial = identity.node_id().0 < peer.0;
        let endpoint = QuicEndpoint::from_socket(socket, !dial)?;
        // Through the relay these packets only keep the pair alive: go slowly.
        let every = match found.route {
            Route::Direct => Duration::from_millis(500),
            Route::Relay => Duration::from_secs(5),
        };
        let punch = (!dial).then(|| endpoint.start_punching(found.peer, every));
        let mode = Self::Quic {
            endpoint,
            remote: Some(found.peer),
            dial,
            last_attempt: None,
            _punch: punch,
        };
        Ok((mode, found))
    }

    pub fn connect(addr: SocketAddr) -> Self {
        Self::Connect {
            addr,
            last_attempt: None,
        }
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
    pending_locals: Vec<(IpAddr, SecureLink)>,
    serial: Vec<SerialSlot>,
    mailbox_file: Option<MailboxFile>,
    responder: Option<Responder>,
}

struct MailboxFile {
    path: PathBuf,
    saved_version: u64,
    last_save: Instant,
}

/// Longest a change waits before reaching the disk (and the most a crash loses).
const SAVE_EVERY: Duration = Duration::from_secs(1);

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
            pending_locals: Vec::new(),
            serial: Vec::new(),
            mailbox_file: None,
            responder: None,
        })
    }

    /// Keep waiting mail in `path` across restarts, loading what is there now.
    /// Returns how many frames were restored. A damaged file is an error.
    pub fn set_mailbox_file(&mut self, path: &Path) -> io::Result<usize> {
        let restored = match std::fs::read(path) {
            Ok(data) => self.bridge.import_mailbox(&data).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a valid mailbox file", path.display()),
                )
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        write_private(path, &self.bridge.export_mailbox())?;
        self.mailbox_file = Some(MailboxFile {
            path: path.to_path_buf(),
            saved_version: self.bridge.mailbox_version(),
            last_save: Instant::now(),
        });
        Ok(restored)
    }

    /// Write the mailbox now if it changed.
    pub fn save_mailbox(&mut self) -> io::Result<()> {
        let version = self.bridge.mailbox_version();
        if let Some(file) = &mut self.mailbox_file {
            if file.saved_version != version {
                file.last_save = Instant::now();
                write_private(&file.path, &self.bridge.export_mailbox())?;
                file.saved_version = version;
            }
        }
        Ok(())
    }

    /// Answer local-network queries received on UDP `listen`, so nodes can
    /// find this bridge. Returns the UDP address in use.
    pub fn set_discoverable(&mut self, listen: SocketAddr) -> io::Result<SocketAddr> {
        let responder = Responder::bind(listen, self.local_addr()?.port())?;
        let addr = responder.local_addr()?;
        self.responder = Some(responder);
        Ok(addr)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_listener.local_addr()
    }

    /// The address the tunnel listens on, when in listen mode.
    pub fn tunnel_listen_addr(&self) -> Option<SocketAddr> {
        match &self.tunnel_mode {
            TunnelMode::Listen(l) => l.local_addr().ok(),
            TunnelMode::Quic { endpoint, dial, .. } if !*dial => endpoint.local_addr().ok(),
            TunnelMode::Connect { .. } | TunnelMode::Quic { .. } => None,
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
        if let Some(responder) = &mut self.responder {
            responder.poll(&self.identity);
        }
        self.accept_locals();
        self.drive_serial();
        self.maintain_tunnel();
        let handled = self.bridge.poll();
        let due = self
            .mailbox_file
            .as_ref()
            .is_some_and(|f| f.last_save.elapsed() >= SAVE_EVERY);
        if due {
            // Keep carrying traffic if the disk fails; the next round retries.
            if let Err(e) = self.save_mailbox() {
                eprintln!("could not save the mailbox: {e}");
            }
        }
        handled
    }

    /// Also serve a neighbour on a serial device (e.g. Bluetooth RFCOMM).
    pub fn add_serial(&mut self, device: &Path) -> io::Result<()> {
        let identity = self.identity.clone();
        let link = serial_link(identity, device)?;
        self.serial.push(SerialSlot {
            device: device.to_path_buf(),
            state: SerialState::Handshake(Box::new(link)),
            retry_at: Instant::now(),
        });
        Ok(())
    }

    fn drive_serial(&mut self) {
        for slot in &mut self.serial {
            match std::mem::replace(&mut slot.state, SerialState::Down) {
                SerialState::Down => {
                    if Instant::now() >= slot.retry_at {
                        // Opening a port can block (the terminal layer may wait
                        // for old output), so it happens off the bridge thread.
                        let (tx, rx) = mpsc::channel();
                        let identity = self.identity.clone();
                        let device = slot.device.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send(serial_link(identity, &device).map(Box::new));
                        });
                        slot.state = SerialState::Opening(rx);
                    }
                }
                SerialState::Opening(rx) => match rx.try_recv() {
                    Ok(Ok(link)) => slot.state = SerialState::Handshake(link),
                    Err(mpsc::TryRecvError::Empty) => slot.state = SerialState::Opening(rx),
                    _ => slot.retry_at = Instant::now() + RECONNECT_INTERVAL,
                },
                SerialState::Handshake(link) => {
                    link.advance_handshake();
                    if let Some(peer) = link.peer().filter(|_| link.is_ready()) {
                        let open = Arc::new(AtomicBool::new(true));
                        let shared = Shared {
                            link: *link,
                            open: open.clone(),
                        };
                        self.bridge.add_local_peer(Box::new(shared), peer);
                        slot.state = SerialState::Up(open);
                    } else if link.failure().is_some() || !link.is_open() {
                        slot.retry_at = Instant::now() + RECONNECT_INTERVAL;
                    } else {
                        slot.state = SerialState::Handshake(link);
                    }
                }
                SerialState::Up(open) => {
                    // The bridge drops the link when it dies; then we reopen.
                    if Arc::strong_count(&open) > 1 {
                        slot.state = SerialState::Up(open);
                    } else {
                        slot.retry_at = Instant::now();
                    }
                }
            }
        }
    }

    fn accept_locals(&mut self) {
        // Forget IPs that no longer hold any slot, so this map stays small.
        self.local_slots
            .retain(|_, slot| slot.load(Ordering::SeqCst) > 0);
        while let Ok((stream, from)) = self.local_listener.accept() {
            let ip = from.ip();
            let same_ip = self.pending_locals.iter().filter(|(p, _)| *p == ip).count();
            if self.bridge.local_count() + self.pending_locals.len() >= self.max_locals
                || self.pending_locals.len() >= MAX_PENDING_LOCALS
                || same_ip >= MAX_PENDING_LOCALS_PER_IP
            {
                continue; // dropping the stream closes it
            }
            let slot = self.local_slots.entry(ip).or_default().clone();
            if slot.load(Ordering::SeqCst) >= MAX_LOCALS_PER_IP {
                continue;
            }
            let Ok(link) = TcpLink::from_stream(stream) else {
                continue;
            };
            // Any node may connect, but the link is encrypted and it must prove
            // which node it is.
            let secure = SecureLink::new(
                Box::new(Counted::new(link, slot)),
                Role::Responder,
                self.identity.clone(),
                Arc::new(SystemClock),
                SecureConfig::any_peer(),
            );
            if let Ok(secure) = secure {
                self.pending_locals.push((ip, secure));
            }
        }

        let mut index = 0;
        while index < self.pending_locals.len() {
            let link = &self.pending_locals[index].1;
            link.advance_handshake();
            if !link.is_open() {
                self.pending_locals.remove(index);
            } else if let Some(peer) = link.peer().filter(|_| link.is_ready()) {
                let (_, link) = self.pending_locals.remove(index);
                self.bridge.add_local_peer(Box::new(link), peer);
            } else {
                index += 1;
            }
        }
    }

    fn new_secure(&self, link: Box<dyn Transport>, role: Role) -> Option<SecureLink> {
        SecureLink::new(
            link,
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
        match &self.tunnel_mode {
            TunnelMode::Listen(_) => self.maintain_listener(),
            TunnelMode::Connect { .. } => self.maintain_connector(),
            TunnelMode::Quic { dial, .. } => {
                if *dial {
                    self.maintain_quic_dialer();
                } else {
                    self.maintain_listener();
                }
            }
        }
    }

    /// Listen mode. Incoming connections wait in a small bounded pool while
    /// they handshake. The first to *authenticate as an allowed peer* becomes
    /// the tunnel; squatters and garbage just time out. An authenticated
    /// tunnel is never displaced by a newcomer.
    fn maintain_listener(&mut self) {
        let mut accepted: Vec<(Box<dyn Transport>, IpAddr)> = Vec::new();
        match &self.tunnel_mode {
            TunnelMode::Listen(listener) => {
                while let Ok((stream, from)) = listener.accept() {
                    if let Ok(link) = TcpLink::from_stream(stream) {
                        accepted.push((Box::new(link), from.ip()));
                    }
                }
            }
            TunnelMode::Quic { endpoint, .. } => {
                while let Some((link, from)) = endpoint.try_accept() {
                    accepted.push((Box::new(link), from.ip()));
                }
            }
            TunnelMode::Connect { .. } => {}
        }
        let ready = self.bridge.tunnel_is_ready();
        for (link, ip) in accepted {
            let same_ip = self.pending.iter().filter(|(p, _)| *p == ip).count();
            if ready || self.pending.len() >= MAX_PENDING || same_ip >= MAX_PENDING_PER_IP {
                continue; // dropping the stream closes it
            }
            if let Some(secure) = self.new_secure(link, Role::Responder) {
                self.pending.push((ip, secure));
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
            if let Some(secure) = self.new_secure(Box::new(link), Role::Initiator) {
                self.install(secure);
            }
        }
    }

    fn maintain_quic_dialer(&mut self) {
        let TunnelMode::Quic {
            endpoint,
            remote: Some(target),
            last_attempt,
            ..
        } = &mut self.tunnel_mode
        else {
            return;
        };
        if self.bridge.tunnel_is_open() {
            return;
        }
        if !last_attempt.is_none_or(|t| t.elapsed() >= RECONNECT_INTERVAL) {
            return;
        }
        *last_attempt = Some(Instant::now());
        if let Ok(link) = endpoint.connect(*target, CONNECT_TIMEOUT) {
            if let Some(secure) = self.new_secure(Box::new(link), Role::Initiator) {
                self.install(secure);
            }
        }
    }
}

struct SerialSlot {
    device: PathBuf,
    state: SerialState,
    retry_at: Instant,
}

enum SerialState {
    Down,
    Opening(mpsc::Receiver<io::Result<Box<SecureLink>>>),
    Handshake(Box<SecureLink>),
    /// Shared with the link inside the bridge: one owner left means it is gone.
    Up(Arc<AtomicBool>),
}

struct Shared {
    link: SecureLink,
    open: Arc<AtomicBool>,
}

impl Transport for Shared {
    fn caps(&self) -> LinkCaps {
        self.link.caps()
    }
    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        self.link.send(frame)
    }
    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        self.link.try_recv()
    }
    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst) && self.link.is_open()
    }
    fn is_ready(&self) -> bool {
        self.link.is_ready()
    }
}

fn serial_link(identity: Arc<Identity>, device: &Path) -> io::Result<SecureLink> {
    SecureLink::new(
        Box::new(StreamLink::open_serial(device)?),
        Role::Responder,
        identity,
        Arc::new(SystemClock),
        SecureConfig::any_peer(),
    )
    .map_err(io::Error::other)
}

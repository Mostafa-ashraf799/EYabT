// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::error::SecureError;
use bytes::Bytes;
use eyabt_core::{node_id_from_public_key, verify, Clock, Identity};
use eyabt_proto::NodeId;
use eyabt_transport::{LinkCaps, Transport, TransportError};
use snow::{HandshakeState, TransportState};
use std::collections::VecDeque;
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard};

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Largest Noise message (protocol limit).
const MAX_NOISE_MSG: usize = 65_535;
const TAG_LEN: usize = 16;
/// Record overhead inside the encrypted plaintext: type byte + "last chunk" flag.
const DATA_HEADER_LEN: usize = 2;

const REC_AUTH: u8 = 1;
const REC_DATA: u8 = 2;
const AUTH_LEN: usize = 1 + 32 + 64;
const AUTH_DOMAIN: &[u8] = b"eyabt-link-auth-v1";

/// Largest frame the secure link carries (same as the TCP adapter).
pub const MAX_FRAME_LEN: usize = 2 * 1024 * 1024;
/// Completed frames buffered before we stop reading from the inner link.
const INBOX_CAPACITY: usize = 1024;
/// Total bytes of completed frames buffered. Without this cap a peer could
/// park `INBOX_CAPACITY * MAX_FRAME_LEN` (2 GiB) in memory.
const INBOX_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Which side of the handshake this end plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

impl Role {
    fn opposite(self) -> Role {
        match self {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        }
    }

    fn tag(self) -> u8 {
        match self {
            Role::Initiator => 0,
            Role::Responder => 1,
        }
    }
}

/// Which remote nodes this end accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPolicy {
    /// Any node that proves a valid identity. The peer is *authenticated* but
    /// not *authorized*: use only when you check `peer()` yourself.
    Any,
    /// Only this node.
    Only(NodeId),
}

#[derive(Clone, Debug)]
pub struct SecureConfig {
    pub peer_policy: PeerPolicy,
    /// Give up if the handshake and identity exchange take longer than this.
    pub handshake_timeout_secs: u64,
    /// Rekey after this many records in each direction. **Both ends must use
    /// the same value** (it is a protocol constant, 2^20 by default). 0 disables.
    pub rekey_interval: u64,
}

impl SecureConfig {
    /// Accept only `peer`.
    pub fn pinned(peer: NodeId) -> Self {
        Self::with_policy(PeerPolicy::Only(peer))
    }

    /// Accept any peer that proves an identity (see [`PeerPolicy::Any`]).
    pub fn any_peer() -> Self {
        Self::with_policy(PeerPolicy::Any)
    }

    fn with_policy(peer_policy: PeerPolicy) -> Self {
        Self {
            peer_policy,
            handshake_timeout_secs: 10,
            rekey_interval: 1 << 20,
        }
    }
}

/// A read-only view of who is on the other end, usable after the link has
/// been boxed into a `Box<dyn Transport>`.
#[derive(Clone, Debug, Default)]
pub struct PeerHandle(Arc<Mutex<Option<NodeId>>>);

impl PeerHandle {
    /// The authenticated peer, once the link is established.
    pub fn get(&self) -> Option<NodeId> {
        *lock(&self.0)
    }

    fn set(&self, peer: Option<NodeId>) {
        *lock(&self.0) = peer;
    }
}

enum Phase {
    Handshake(Box<HandshakeState>),
    /// Encrypted channel is up; waiting for the peer's identity proof.
    Auth {
        transport: Box<TransportState>,
        hash: Vec<u8>,
    },
    Established {
        transport: Box<TransportState>,
    },
    Failed,
}

struct State {
    phase: Phase,
    inbox: VecDeque<Bytes>,
    inbox_bytes: usize,
    reassembly: Vec<u8>,
    scratch: Vec<u8>,
    sent: u64,
    received: u64,
    failure: Option<SecureError>,
}

impl State {
    fn fail(&mut self, error: SecureError) {
        self.phase = Phase::Failed;
        self.failure.get_or_insert(error);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock still guards valid data; keep going.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A `Transport` that encrypts and authenticates everything it carries.
pub struct SecureLink {
    inner: Box<dyn Transport>,
    identity: Arc<Identity>,
    clock: Arc<dyn Clock>,
    role: Role,
    config: SecureConfig,
    peer: PeerHandle,
    started_at: u64,
    /// Max plaintext bytes of frame data per record.
    chunk_len: usize,
    state: Mutex<State>,
}

impl SecureLink {
    /// Start a secure session over `inner`. The initiator sends the first
    /// handshake message immediately; everything else advances when the link
    /// is polled (`try_recv`) or written to (`send`).
    pub fn new(
        inner: Box<dyn Transport>,
        role: Role,
        identity: Arc<Identity>,
        clock: Arc<dyn Clock>,
        config: SecureConfig,
    ) -> Result<Self, SecureError> {
        let mtu = inner.caps().mtu.min(MAX_NOISE_MSG);
        let chunk_len = mtu
            .checked_sub(TAG_LEN + DATA_HEADER_LEN)
            .filter(|n| *n > 0)
            .ok_or(SecureError::LinkTooSmall(mtu))?;

        let params = NOISE_PARAMS.parse().map_err(|_| SecureError::Handshake)?;
        let builder = snow::Builder::new(params);
        // A fresh Noise static key per link; the long-term identity is proven
        // separately (and bound to this session) by the AUTH record.
        let keypair = builder
            .generate_keypair()
            .map_err(|_| SecureError::Handshake)?;
        let private = zeroize::Zeroizing::new(keypair.private);
        let builder = builder.local_private_key(&private);
        let mut handshake = match role {
            Role::Initiator => builder.build_initiator(),
            Role::Responder => builder.build_responder(),
        }
        .map_err(|_| SecureError::Handshake)?;

        let mut scratch = vec![0u8; MAX_NOISE_MSG];
        if role == Role::Initiator {
            let n = handshake
                .write_message(&[], &mut scratch)
                .map_err(|_| SecureError::Handshake)?;
            inner
                .send(Bytes::copy_from_slice(&scratch[..n]))
                .map_err(|_| SecureError::LinkClosed)?;
        }

        let started_at = clock.now_secs();
        Ok(Self {
            inner,
            identity,
            clock,
            role,
            config,
            peer: PeerHandle::default(),
            started_at,
            chunk_len,
            state: Mutex::new(State {
                phase: Phase::Handshake(Box::new(handshake)),
                inbox: VecDeque::new(),
                inbox_bytes: 0,
                reassembly: Vec::new(),
                scratch,
                sent: 0,
                received: 0,
                failure: None,
            }),
        })
    }

    /// The authenticated peer, once the link is established.
    pub fn peer(&self) -> Option<NodeId> {
        self.peer.get()
    }

    /// A handle that keeps reporting the peer after this link is boxed away.
    pub fn peer_handle(&self) -> PeerHandle {
        self.peer.clone()
    }

    /// Why the link failed, if it did.
    pub fn failure(&self) -> Option<SecureError> {
        lock(&self.state).failure.clone()
    }

    /// Drive the handshake forward without reading any application data, so a
    /// caller that only wants to know "is it established yet?" cannot swallow
    /// the first frames of the session.
    pub fn advance_handshake(&self) {
        let mut guard = lock(&self.state);
        self.pump_until(&mut guard, true);
    }

    /// Whether the handshake and identity exchange are complete.
    pub fn is_established(&self) -> bool {
        matches!(lock(&self.state).phase, Phase::Established { .. })
    }

    // ---- driving the state machine -------------------------------------

    fn pump(&self, st: &mut State) {
        self.pump_until(st, false);
    }

    fn pump_until(&self, st: &mut State, stop_when_established: bool) {
        if st.failure.is_some() {
            return;
        }
        loop {
            if stop_when_established && matches!(st.phase, Phase::Established { .. }) {
                break;
            }
            if st.inbox.len() >= INBOX_CAPACITY || st.inbox_bytes >= INBOX_MAX_BYTES {
                break;
            }
            match self.inner.try_recv() {
                Ok(Some(message)) => {
                    if let Err(error) = self.on_message(st, &message) {
                        self.fail(st, error);
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    self.fail(st, SecureError::LinkClosed);
                    return;
                }
            }
        }
        if self.timed_out(st) {
            self.fail(st, SecureError::HandshakeTimeout);
        }
    }

    fn fail(&self, st: &mut State, error: SecureError) {
        st.fail(error);
        self.peer.set(None);
    }

    fn timed_out(&self, st: &State) -> bool {
        matches!(st.phase, Phase::Handshake(_) | Phase::Auth { .. })
            && self.clock.now_secs().saturating_sub(self.started_at)
                >= self.config.handshake_timeout_secs
    }

    fn on_message(&self, st: &mut State, message: &[u8]) -> Result<(), SecureError> {
        match mem::replace(&mut st.phase, Phase::Failed) {
            Phase::Handshake(hs) => self.on_handshake(st, hs, message),
            Phase::Auth { transport, hash } => self.on_auth(st, transport, hash, message),
            Phase::Established { transport } => self.on_data(st, transport, message),
            Phase::Failed => Err(st.failure.clone().unwrap_or(SecureError::Handshake)),
        }
    }

    fn on_handshake(
        &self,
        st: &mut State,
        mut hs: Box<HandshakeState>,
        message: &[u8],
    ) -> Result<(), SecureError> {
        let payload_len = hs
            .read_message(message, &mut st.scratch)
            .map_err(|_| SecureError::Handshake)?;
        if payload_len != 0 {
            return Err(SecureError::Protocol("handshake messages carry no payload"));
        }
        if !hs.is_handshake_finished() && hs.is_my_turn() {
            let n = hs
                .write_message(&[], &mut st.scratch)
                .map_err(|_| SecureError::Handshake)?;
            self.inner
                .send(Bytes::copy_from_slice(&st.scratch[..n]))
                .map_err(|_| SecureError::LinkClosed)?;
        }
        if hs.is_handshake_finished() {
            self.enter_transport(st, *hs)
        } else {
            st.phase = Phase::Handshake(hs);
            Ok(())
        }
    }

    fn enter_transport(&self, st: &mut State, hs: HandshakeState) -> Result<(), SecureError> {
        let hash = hs.get_handshake_hash().to_vec();
        let mut transport = Box::new(
            hs.into_transport_mode()
                .map_err(|_| SecureError::Handshake)?,
        );

        // The responder proves itself first. The initiator stays silent until it
        // has checked who answered, so an active attacker posing as the
        // responder learns nothing about the initiator's identity.
        if self.role == Role::Responder {
            self.send_auth(st, &mut transport, &hash)?;
        }
        st.phase = Phase::Auth { transport, hash };
        Ok(())
    }

    /// Prove who we are: sign the session's handshake hash with our identity key.
    fn send_auth(
        &self,
        st: &mut State,
        transport: &mut TransportState,
        hash: &[u8],
    ) -> Result<(), SecureError> {
        let signature = self.identity.sign(&auth_message(hash, self.role));
        let mut auth = Vec::with_capacity(AUTH_LEN);
        auth.push(REC_AUTH);
        auth.extend_from_slice(&self.identity.public_key());
        auth.extend_from_slice(&signature);
        self.seal(st_parts(st), transport, &auth)
    }

    fn on_auth(
        &self,
        st: &mut State,
        mut transport: Box<TransportState>,
        hash: Vec<u8>,
        message: &[u8],
    ) -> Result<(), SecureError> {
        let plain = self.open(st_parts(st), &mut transport, message)?;
        if plain.len() != AUTH_LEN || plain.first() != Some(&REC_AUTH) {
            return Err(SecureError::Protocol("expected an identity proof"));
        }
        let (Some(public_key), Some(signature)) = (
            read_array::<32>(&plain, 1),
            read_array::<64>(&plain, 1 + 32),
        ) else {
            return Err(SecureError::BadIdentityProof);
        };
        verify(
            &public_key,
            &auth_message(&hash, self.role.opposite()),
            &signature,
        )
        .map_err(|_| SecureError::BadIdentityProof)?;

        let peer = node_id_from_public_key(&public_key);
        if let PeerPolicy::Only(expected) = self.config.peer_policy {
            if expected != peer {
                return Err(SecureError::PeerNotAllowed(peer));
            }
        }
        if self.role == Role::Initiator {
            self.send_auth(st, &mut transport, &hash)?;
        }
        self.peer.set(Some(peer));
        st.phase = Phase::Established { transport };
        Ok(())
    }

    fn on_data(
        &self,
        st: &mut State,
        mut transport: Box<TransportState>,
        message: &[u8],
    ) -> Result<(), SecureError> {
        let plain = self.open(st_parts(st), &mut transport, message)?;
        let [REC_DATA, last, chunk @ ..] = plain.as_slice() else {
            return Err(SecureError::Protocol("expected a data record"));
        };
        if st.reassembly.len() + chunk.len() > MAX_FRAME_LEN {
            return Err(SecureError::TooLarge);
        }
        st.reassembly.extend_from_slice(chunk);
        match last {
            0 => {}
            1 => {
                if st.reassembly.is_empty() {
                    return Err(SecureError::Protocol("empty frame"));
                }
                let frame = mem::take(&mut st.reassembly);
                st.inbox_bytes += frame.len();
                st.inbox.push_back(Bytes::from(frame));
            }
            _ => return Err(SecureError::Protocol("bad chunk flag")),
        }
        st.phase = Phase::Established { transport };
        Ok(())
    }

    // ---- records ---------------------------------------------------------

    /// Encrypt `plaintext` as one record and send it.
    fn seal(
        &self,
        parts: Parts<'_>,
        transport: &mut TransportState,
        plaintext: &[u8],
    ) -> Result<(), SecureError> {
        let n = transport
            .write_message(plaintext, parts.scratch)
            .map_err(|_| SecureError::Crypto)?;
        self.inner
            .send(Bytes::copy_from_slice(&parts.scratch[..n]))
            .map_err(|_| SecureError::LinkClosed)?;
        *parts.sent += 1;
        if self.config.rekey_interval != 0
            && (*parts.sent).is_multiple_of(self.config.rekey_interval)
        {
            transport.rekey_outgoing();
        }
        Ok(())
    }

    /// Decrypt one record.
    fn open(
        &self,
        parts: Parts<'_>,
        transport: &mut TransportState,
        message: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, SecureError> {
        if message.len() > MAX_NOISE_MSG {
            return Err(SecureError::Crypto);
        }
        let n = transport
            .read_message(message, parts.scratch)
            .map_err(|_| SecureError::Crypto)?;
        *parts.received += 1;
        if self.config.rekey_interval != 0
            && (*parts.received).is_multiple_of(self.config.rekey_interval)
        {
            transport.rekey_incoming();
        }
        let plain = zeroize::Zeroizing::new(parts.scratch[..n].to_vec());
        parts.scratch[..n].fill(0);
        Ok(plain)
    }
}

/// Mutable pieces of [`State`] that records need, split out so the transport
/// state (borrowed separately) can be used at the same time.
struct Parts<'a> {
    scratch: &'a mut [u8],
    sent: &'a mut u64,
    received: &'a mut u64,
}

fn st_parts(st: &mut State) -> Parts<'_> {
    Parts {
        scratch: &mut st.scratch,
        sent: &mut st.sent,
        received: &mut st.received,
    }
}

/// What each side signs: a domain tag, the session's handshake hash and the
/// signer's role (so a proof cannot be reflected back at its author).
fn auth_message(hash: &[u8], role: Role) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUTH_DOMAIN.len() + hash.len() + 1);
    msg.extend_from_slice(AUTH_DOMAIN);
    msg.extend_from_slice(hash);
    msg.push(role.tag());
    msg
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes
        .get(offset..offset.checked_add(N)?)
        .and_then(|s| s.try_into().ok())
}

impl Transport for SecureLink {
    fn caps(&self) -> LinkCaps {
        LinkCaps {
            mtu: MAX_FRAME_LEN,
            reliable: true,
        }
    }

    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        let mut guard = lock(&self.state);
        let st = &mut *guard;
        self.pump(st);
        if st.failure.is_some() {
            return Err(TransportError::Closed);
        }
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                mtu: MAX_FRAME_LEN,
            });
        }
        // Take the phase out so records can borrow the rest of the state.
        let mut transport = match mem::replace(&mut st.phase, Phase::Failed) {
            Phase::Established { transport } => transport,
            other => {
                st.phase = other;
                return Err(TransportError::NotReady);
            }
        };
        let mut result = Ok(());
        let mut chunks = frame.chunks(self.chunk_len).peekable();
        let mut plain =
            zeroize::Zeroizing::new(Vec::with_capacity(DATA_HEADER_LEN + self.chunk_len));
        while let Some(chunk) = chunks.next() {
            plain.clear();
            plain.push(REC_DATA);
            plain.push(u8::from(chunks.peek().is_none()));
            plain.extend_from_slice(chunk);
            if let Err(e) = self.seal(st_parts(st), &mut transport, &plain) {
                result = Err(e);
                break;
            }
        }
        match result {
            Ok(()) => {
                st.phase = Phase::Established { transport };
                Ok(())
            }
            Err(e) => {
                // A record may be half sent: the stream cannot be resynchronised.
                self.fail(st, e);
                Err(TransportError::Closed)
            }
        }
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        let mut guard = lock(&self.state);
        let st = &mut *guard;
        self.pump(st);
        if let Some(frame) = st.inbox.pop_front() {
            st.inbox_bytes = st.inbox_bytes.saturating_sub(frame.len());
            return Ok(Some(frame));
        }
        if st.failure.is_some() {
            return Err(TransportError::Closed);
        }
        Ok(None)
    }

    fn is_open(&self) -> bool {
        let guard = lock(&self.state);
        guard.failure.is_none() && !self.timed_out(&guard) && self.inner.is_open()
    }

    fn is_ready(&self) -> bool {
        let guard = lock(&self.state);
        matches!(guard.phase, Phase::Established { .. })
            && guard.failure.is_none()
            && self.inner.is_open()
    }
}

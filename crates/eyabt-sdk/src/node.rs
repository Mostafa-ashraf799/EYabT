// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! A demo node: real identity, signed and end-to-end encrypted messages.
//!
//! Two nodes first run a small `Hello` exchange (`Control` frames carrying signed
//! keys and fresh ephemeral keys) that sets up a forward-secret session. Until a
//! session exists, outgoing text waits in a small bounded queue; sessions are
//! renewed automatically while sending.
//!
//! **Offline delivery:** once two nodes have a session they swap prekey bundles.
//! Later, if a peer does not answer within a few seconds, the text is sealed to
//! its bundle and a bridge holds it until the peer checks in.
//!
//! **Receipts:** every text carries an ID and the recipient confirms it. A text
//! sent on a session that gets no receipt is sent once more as offline mail; the
//! recipient shows it only once.

use crate::files::write_private;
use crate::{OsRng, SystemClock};
use bytes::Bytes;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use eyabt_core::{Clock, Identity, Rng};
use eyabt_e2e::{E2e, E2eError, MailState, MessageId, MAX_MAIL_LIFETIME_SECS};
use eyabt_proto::{
    decode, encode, Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType,
};
use eyabt_secure::{Role, SecureConfig, SecureLink};
use eyabt_transport::Transport;
use eyabt_transport_tcp::{StreamLink, TcpLink};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const DEFAULT_HOP_LIMIT: u8 = 8;
const MESSAGE_LIFETIME_SECS: u64 = 3600;
const HELLO_RETRY: Duration = Duration::from_millis(500);
/// Bounds on what an unknown peer (or an attacker) can make us hold.
const MAX_QUEUED_PER_PEER: usize = 32;
const MAX_QUEUED_PEERS: usize = 64;
/// No session after this long: seal to the peer's prekey instead, if we have it.
const OFFLINE_AFTER: Duration = Duration::from_secs(3);
const CHECK_IN_EVERY: Duration = Duration::from_secs(30);
/// Marks a sealed message that carries a prekey bundle rather than text.
const BUNDLE_MAGIC: &[u8] = b"\0EYPK1";
/// Plaintext prefixes of a text (`magic || id || text`) and of its receipt.
const TEXT_MAGIC: &[u8] = b"\0EYTX1";
const RECEIPT_MAGIC: &[u8] = b"\0EYRC1";
/// No receipt this long after a session send: send it again as offline mail.
const RESEND_AFTER: Duration = Duration::from_secs(4);
const MAX_UNCONFIRMED: usize = 256;
/// Marks application data (files, streams, services) for the SDK.
const DATA_MAGIC: &[u8] = b"\0EYAP1";
/// Unread application data kept before we stop taking frames off the link.
const MAX_DATA_INBOX: usize = 256;

/// A message received and verified by a [`NodeClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// Proven sender: the signing key hashes to this ID.
    pub source: NodeId,
    pub hop_limit: u8,
    pub text: String,
    /// The body was encrypted end to end.
    pub encrypted: bool,
}

#[derive(Default)]
struct Pending {
    queues: HashMap<NodeId, VecDeque<(MessageId, String, Instant)>>,
    last_hello: HashMap<NodeId, Instant>,
}

/// Sent on a session, waiting for its receipt.
struct Unconfirmed {
    id: MessageId,
    to: NodeId,
    text: String,
    sent: Instant,
}

/// Application data from a verified sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    pub source: NodeId,
    /// Sent to us on an end-to-end session; `false` for a signed broadcast.
    pub private: bool,
    pub bytes: Vec<u8>,
}

/// A demo node that talks to a bridge (or another node) over TCP.
pub struct NodeClient {
    identity: Arc<Identity>,
    e2e: E2e,
    /// Encrypted and authenticated to the bridge.
    link: SecureLink,
    counter: AtomicU64,
    pending: Mutex<Pending>,
    rejected: AtomicU64,
    mail: Mutex<MailState>,
    /// Where `mail` is saved; `None` keeps it in memory only.
    state_path: Option<PathBuf>,
    last_check_in: Mutex<Instant>,
    mailed: AtomicU64,
    unconfirmed: Mutex<VecDeque<Unconfirmed>>,
    delivered: Mutex<Vec<(NodeId, MessageId)>>,
    data: Mutex<Vec<Data>>,
    blocked: Mutex<BTreeSet<NodeId>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl NodeClient {
    pub fn connect(identity: Arc<Identity>, addr: &SocketAddr) -> io::Result<Self> {
        Self::open(identity, addr, None, None)
    }

    /// Like [`NodeClient::connect`], keeping prekeys and contacts in
    /// `state_file` so offline mail works across restarts. The file holds
    /// secrets; it is created with owner-only permissions.
    pub fn connect_with_state(
        identity: Arc<Identity>,
        addr: &SocketAddr,
        state_file: &Path,
    ) -> io::Result<Self> {
        Self::open(identity, addr, Some(state_file.to_path_buf()), None)
    }

    /// [`NodeClient::connect_with_state`], refusing any bridge but `bridge`.
    /// Without a pin the link is encrypted, but whoever answers at `addr` is
    /// accepted.
    pub fn connect_pinned(
        identity: Arc<Identity>,
        addr: &SocketAddr,
        state_file: &Path,
        bridge: NodeId,
    ) -> io::Result<Self> {
        Self::open(identity, addr, Some(state_file.to_path_buf()), Some(bridge))
    }

    /// The identity the bridge proved.
    pub fn bridge_id(&self) -> Option<NodeId> {
        self.link.peer()
    }

    /// Connect over a serial device such as a Bluetooth RFCOMM port.
    pub fn connect_serial(
        identity: Arc<Identity>,
        device: &Path,
        state_file: &Path,
        bridge: Option<NodeId>,
    ) -> io::Result<Self> {
        let port = StreamLink::open_serial(device)?;
        // Make the other side drop whatever session the last user left.
        port.send_reset().map_err(io::Error::other)?;
        std::thread::sleep(Duration::from_millis(500));
        let link = secure_over(identity.clone(), Box::new(port), bridge)?;
        Self::with_link(identity, link, Some(state_file.to_path_buf()))
    }

    fn open(
        identity: Arc<Identity>,
        addr: &SocketAddr,
        state_path: Option<PathBuf>,
        bridge: Option<NodeId>,
    ) -> io::Result<Self> {
        let tcp = TcpLink::connect(addr, Duration::from_secs(3))?;
        let link = secure_over(identity.clone(), Box::new(tcp), bridge)?;
        Self::with_link(identity, link, state_path)
    }

    fn with_link(
        identity: Arc<Identity>,
        link: SecureLink,
        state_path: Option<PathBuf>,
    ) -> io::Result<Self> {
        let now = SystemClock.now_secs();
        let mail = match &state_path {
            Some(path) => load_state(path, now, &identity)?,
            None => MailState::new(),
        };
        let node = Self {
            e2e: E2e::new(identity.clone(), Arc::new(SystemClock)),
            identity,
            link,
            counter: AtomicU64::new(0),
            pending: Mutex::new(Pending::default()),
            rejected: AtomicU64::new(0),
            mail: Mutex::new(mail),
            state_path,
            last_check_in: Mutex::new(Instant::now()),
            mailed: AtomicU64::new(0),
            unconfirmed: Mutex::new(VecDeque::new()),
            delivered: Mutex::new(Vec::new()),
            data: Mutex::new(Vec::new()),
            blocked: Mutex::new(BTreeSet::new()),
        };
        node.check_in()?;
        Ok(node)
    }

    /// Ignore everything from these nodes and send them nothing.
    pub fn set_blocked(&self, blocked: BTreeSet<NodeId>) {
        lock(&self.pending)
            .queues
            .retain(|to, _| !blocked.contains(to));
        *lock(&self.blocked) = blocked;
    }

    fn is_blocked(&self, node: &NodeId) -> bool {
        lock(&self.blocked).contains(node)
    }

    /// Messages sealed as offline mail so far.
    pub fn mailed(&self) -> u64 {
        self.mailed.load(Ordering::SeqCst)
    }

    /// Whether we hold a current prekey for `peer`, so we can write while it is away.
    pub fn can_mail(&self, peer: &NodeId) -> bool {
        lock(&self.mail)
            .mail_deadline(peer, SystemClock.now_secs())
            .is_some()
    }

    /// Peers we can write to while they are away.
    pub fn contacts(&self) -> Vec<NodeId> {
        lock(&self.mail).contacts(SystemClock.now_secs()).collect()
    }

    /// Protect `peer` from being crowded out by strangers. Sending to someone
    /// does this already.
    pub fn befriend(&self, peer: NodeId) -> io::Result<()> {
        let mut mail = lock(&self.mail);
        if mail.befriend(peer) {
            self.save(&mail)?;
        }
        Ok(())
    }

    /// Ask the bridge for mail that was waiting for us.
    pub fn check_in(&self) -> io::Result<()> {
        *lock(&self.last_check_in) = Instant::now();
        let now = SystemClock.now_secs();
        // Long-running nodes rotate prekeys and drop expired secrets here.
        {
            let mut mail = lock(&self.mail);
            if mail.maintain(now, &mut OsRng) {
                self.save(&mail)?;
            }
        }
        let header = Header {
            flags: Flags::NO_BRIDGE | Flags::STORE_AND_FORWARD,
            destination: Destination::Broadcast,
            expires_at: now + 60,
            ..self.header(PayloadType::Message, self.id())
        };
        let payload = self
            .e2e
            .seal(&header, b"")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.transmit(&Frame { header, payload })
    }

    /// Seal `text` to the peer's prekey right away, without waiting for a session.
    pub fn send_offline(&self, to: NodeId, text: &str) -> io::Result<MessageId> {
        self.refuse_blocked(&to)?;
        if !self.can_mail(&to) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no prekey for this peer yet: talk to it once while it is online",
            ));
        }
        let id = self.new_message(to)?;
        self.mail_text(to, id, text)?;
        Ok(id)
    }

    /// Recipients' confirmations that arrived since the last call.
    pub fn take_delivered(&self) -> Vec<(NodeId, MessageId)> {
        std::mem::take(&mut *lock(&self.delivered))
    }

    fn refuse_blocked(&self, to: &NodeId) -> io::Result<()> {
        if self.is_blocked(to) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "this node is on your block list",
            ));
        }
        Ok(())
    }

    fn new_message(&self, to: NodeId) -> io::Result<MessageId> {
        let id = self.next_packet_id().0;
        let mut mail = lock(&self.mail);
        mail.befriend(to);
        mail.await_receipt(id, to, SystemClock.now_secs() + MAX_MAIL_LIFETIME_SECS);
        self.save(&mail)?;
        Ok(id)
    }

    fn mail_text(&self, to: NodeId, id: MessageId, text: &str) -> io::Result<()> {
        self.mail_body(to, &tagged(TEXT_MAGIC, id, text.as_bytes()))?;
        self.mailed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn mail_body(&self, to: NodeId, body: &[u8]) -> io::Result<()> {
        let now = SystemClock.now_secs();
        let (header, payload) = {
            let mail = lock(&self.mail);
            let deadline = mail
                .mail_deadline(&to, now)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no prekey"))?;
            let header = Header {
                flags: Flags::STORE_AND_FORWARD,
                expires_at: deadline,
                ..self.header(PayloadType::Message, to)
            };
            let payload = mail
                .seal(&self.identity, &header, body, &mut OsRng)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            (header, payload)
        };
        self.transmit(&Frame { header, payload })
    }

    fn save(&self, mail: &MailState) -> io::Result<()> {
        match &self.state_path {
            Some(path) => write_private(path, &seal_state(&self.identity, &mail.to_bytes())?),
            None => Ok(()),
        }
    }

    pub fn id(&self) -> NodeId {
        self.identity.node_id()
    }

    /// Frames that failed verification (bad signature, replay, tampering, ...).
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::SeqCst)
    }

    /// Send `text` to `to`. If we do not have their keys yet, ask for them and
    /// hold the text until they answer.
    pub fn send_text(&self, to: NodeId, text: &str) -> io::Result<MessageId> {
        self.refuse_blocked(&to)?;
        if to == self.id() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot send to ourselves",
            ));
        }
        if self.e2e.has_session(&to) {
            // Renew the session in the background when it is old or heavily used;
            // this message still goes out on the current one.
            if self.e2e.needs_rekey(&to) {
                self.maybe_hello(to)?;
            }
            let id = self.new_message(to)?;
            self.send_on_session(to, id, text.to_string())?;
            return Ok(id);
        }
        let id = self.new_message(to)?;
        {
            let mut p = lock(&self.pending);
            if !p.queues.contains_key(&to) && p.queues.len() >= MAX_QUEUED_PEERS {
                return Err(io::Error::other("too many peers waiting for keys"));
            }
            let q = p.queues.entry(to).or_default();
            if q.len() >= MAX_QUEUED_PER_PEER {
                q.pop_front(); // keep the newest
            }
            q.push_back((id, text.to_string(), Instant::now()));
        }
        self.maybe_hello(to)?;
        Ok(id)
    }

    /// Whether `send_data` can reach `to` now; if not, asks for their keys.
    pub fn open_session(&self, to: NodeId) -> io::Result<bool> {
        if to == self.id() || self.is_blocked(&to) {
            return Ok(false);
        }
        let ready = self.e2e.has_session(&to);
        if !ready || self.e2e.needs_rekey(&to) {
            self.maybe_hello(to)?;
        }
        Ok(ready)
    }

    /// Send application data end-to-end encrypted. Needs a session
    /// ([`NodeClient::open_session`]); delivery is not confirmed.
    pub fn send_data(&self, to: NodeId, bytes: &[u8]) -> io::Result<()> {
        self.refuse_blocked(&to)?;
        self.send_sealed(to, &[DATA_MAGIC, bytes].concat())
    }

    /// Signed (not secret) application data for everyone behind our bridge.
    pub fn broadcast_data(&self, bytes: &[u8]) -> io::Result<()> {
        let header = Header {
            destination: Destination::Broadcast,
            expires_at: SystemClock.now_secs() + 60,
            ..self.header(PayloadType::Message, self.id())
        };
        let payload = self
            .e2e
            .seal(&header, &[DATA_MAGIC, bytes].concat())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.transmit(&Frame { header, payload })
    }

    /// Application data collected by [`NodeClient::try_recv`].
    pub fn take_data(&self) -> Vec<Data> {
        std::mem::take(&mut *lock(&self.data))
    }

    /// Next verified text message, if any. Anything that fails verification is
    /// dropped and counted in [`NodeClient::rejected`].
    pub fn try_recv(&self) -> io::Result<Option<Received>> {
        self.retry_hellos()?;
        self.mail_the_overdue()?;
        self.mail_the_unconfirmed()?;
        if lock(&self.last_check_in).elapsed() >= CHECK_IN_EVERY {
            self.check_in()?;
        }
        loop {
            // Backpressure: leave frames on the link until the data is read.
            if lock(&self.data).len() >= MAX_DATA_INBOX {
                return Ok(None);
            }
            let bytes = match self.link.try_recv() {
                Ok(Some(b)) => b,
                Ok(None) => return Ok(None),
                Err(e) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
            };
            let Ok(frame) = decode(bytes) else { continue };
            // Links are shared: what is addressed to someone else is not ours.
            if matches!(frame.header.destination, Destination::Node(to) if to != self.id()) {
                continue;
            }
            // A frame claiming a blocked source is dropped whether or not it
            // really is from them.
            if self.is_blocked(&frame.header.source) {
                continue;
            }
            match frame.header.payload_type {
                PayloadType::Control => self.on_hello(&frame)?,
                PayloadType::Message => {
                    if let Some(received) = self.on_message(&frame)? {
                        return Ok(Some(received));
                    }
                }
                _ => {}
            }
        }
    }

    fn on_message(&self, frame: &Frame) -> io::Result<Option<Received>> {
        let is_mail = MailState::is_mail(&frame.payload);
        let result = if is_mail {
            let mut mail = lock(&self.mail);
            let result = mail.open(
                self.id(),
                &frame.header,
                &frame.payload,
                SystemClock.now_secs(),
            );
            if result.is_ok() {
                // Before delivering: a restart must not accept it again.
                self.save(&mail)?;
            }
            result
        } else {
            self.e2e.open(&frame.header, &frame.payload)
        };
        let opened = match result {
            Ok(opened) => opened,
            // A bridge may hand us a copy of mail we already have.
            Err(E2eError::Replay) if is_mail => return Ok(None),
            Err(_) => {
                self.rejected.fetch_add(1, Ordering::SeqCst);
                return Ok(None);
            }
        };
        if let Some(bundle) = opened.plaintext.strip_prefix(BUNDLE_MAGIC) {
            let mut mail = lock(&self.mail);
            if opened.encrypted
                && mail
                    .remember(opened.sender, bundle, SystemClock.now_secs())
                    .is_ok()
            {
                self.save(&mail)?;
            }
            return Ok(None);
        }
        if let Some(bytes) = opened.plaintext.strip_prefix(DATA_MAGIC) {
            if !is_mail {
                lock(&self.data).push(Data {
                    source: opened.sender,
                    private: opened.encrypted,
                    bytes: bytes.to_vec(),
                });
            }
            return Ok(None);
        }
        let mut text = &opened.plaintext[..];
        if let Some(rest) = text.strip_prefix(RECEIPT_MAGIC) {
            if let Ok(id) = MessageId::try_from(rest) {
                self.on_receipt(opened.sender, id)?;
            }
            return Ok(None);
        }
        if let Some(rest) = text.strip_prefix(TEXT_MAGIC) {
            let Some((id, rest)) = rest.split_first_chunk::<16>() else {
                return Ok(None);
            };
            let first = {
                let mut mail = lock(&self.mail);
                let first = mail.first_time(opened.sender, *id, SystemClock.now_secs());
                self.save(&mail)?;
                first
            };
            // Confirm repeats too: the earlier receipt may not have arrived.
            let receipt = tagged(RECEIPT_MAGIC, *id, b"");
            if is_mail && self.can_mail(&opened.sender) {
                self.mail_body(opened.sender, &receipt)?;
            } else if self.e2e.has_session(&opened.sender) {
                self.send_sealed(opened.sender, &receipt)?;
            }
            if !first {
                return Ok(None);
            }
            text = rest;
        }
        Ok(Some(Received {
            source: opened.sender,
            hop_limit: frame.header.hop_limit,
            text: String::from_utf8_lossy(text).into_owned(),
            encrypted: opened.encrypted,
        }))
    }

    fn on_receipt(&self, from: NodeId, id: MessageId) -> io::Result<()> {
        // Release `mail` before locking `unconfirmed`: the resend path takes them
        // in the other order.
        let ours = {
            let mut mail = lock(&self.mail);
            let ours = mail.take_receipt(&id, from);
            if ours {
                self.save(&mail)?;
            }
            ours
        };
        if ours {
            lock(&self.unconfirmed).retain(|u| u.id != id);
            lock(&self.delivered).push((from, id));
        }
        Ok(())
    }

    /// A session send that was never confirmed goes out again, once, as mail.
    fn mail_the_unconfirmed(&self) -> io::Result<()> {
        let due: Vec<Unconfirmed> = {
            let mut waiting = lock(&self.unconfirmed);
            let mut due = Vec::new();
            let mut i = 0;
            while i < waiting.len() {
                if waiting[i].sent.elapsed() >= RESEND_AFTER && self.can_mail(&waiting[i].to) {
                    due.extend(waiting.remove(i));
                } else {
                    i += 1;
                }
            }
            due
        };
        for u in due {
            self.mail_text(u.to, u.id, &u.text)?;
        }
        Ok(())
    }

    fn send_on_session(&self, to: NodeId, id: MessageId, text: String) -> io::Result<()> {
        self.send_sealed(to, &tagged(TEXT_MAGIC, id, text.as_bytes()))?;
        let mut waiting = lock(&self.unconfirmed);
        if waiting.len() >= MAX_UNCONFIRMED {
            waiting.pop_front();
        }
        waiting.push_back(Unconfirmed {
            id,
            to,
            text,
            sent: Instant::now(),
        });
        Ok(())
    }

    /// Texts that waited too long for a session go out as mail.
    fn mail_the_overdue(&self) -> io::Result<()> {
        let overdue: Vec<NodeId> = lock(&self.pending)
            .queues
            .iter()
            .filter(|(_, q)| {
                q.front()
                    .is_some_and(|(_, _, at)| at.elapsed() >= OFFLINE_AFTER)
            })
            .map(|(to, _)| *to)
            .collect();
        for to in overdue {
            if !self.can_mail(&to) {
                continue;
            }
            let queued = lock(&self.pending).queues.remove(&to);
            for (id, text, _) in queued.into_iter().flatten() {
                self.mail_text(to, id, &text)?;
            }
        }
        Ok(())
    }

    pub fn is_open(&self) -> bool {
        self.link.is_open()
    }

    // ---- key exchange --------------------------------------------------

    fn on_hello(&self, frame: &Frame) -> io::Result<()> {
        let source = frame.header.source;
        let reply_header = self.header(PayloadType::Control, source);
        let outcome =
            self.e2e
                .handle_hello(&frame.header, &frame.payload, &reply_header, &mut OsRng);
        let Ok(outcome) = outcome else {
            self.rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        };
        if let Some(reply) = outcome.reply {
            self.transmit(&Frame {
                header: reply_header,
                payload: Bytes::from(reply),
            })?;
        }
        // We may now have a session: send whatever was waiting for one.
        if self.e2e.has_session(&outcome.peer) {
            let queued = lock(&self.pending).queues.remove(&outcome.peer);
            // Our prekey first, so the peer can confirm even if we leave.
            self.send_bundle(outcome.peer)?;
            for (id, text, _) in queued.into_iter().flatten() {
                self.send_on_session(outcome.peer, id, text)?;
            }
        }
        Ok(())
    }

    fn maybe_hello(&self, to: NodeId) -> io::Result<()> {
        let due = {
            let mut p = lock(&self.pending);
            let due = p
                .last_hello
                .get(&to)
                .is_none_or(|t| t.elapsed() >= HELLO_RETRY);
            if due {
                p.last_hello.insert(to, Instant::now());
            }
            due
        };
        if due {
            self.send_hello(to)
        } else {
            Ok(())
        }
    }

    fn retry_hellos(&self) -> io::Result<()> {
        let waiting: Vec<NodeId> = lock(&self.pending).queues.keys().copied().collect();
        for to in waiting {
            self.maybe_hello(to)?;
        }
        Ok(())
    }

    fn send_hello(&self, to: NodeId) -> io::Result<()> {
        let header = self.header(PayloadType::Control, to);
        let payload = self
            .e2e
            .request_hello(&header, &mut OsRng)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.transmit(&Frame {
            header,
            payload: Bytes::from(payload),
        })
    }

    // ---- messages ------------------------------------------------------

    fn send_sealed(&self, to: NodeId, body: &[u8]) -> io::Result<()> {
        let header = self.header(PayloadType::Message, to);
        let payload = self
            .e2e
            .seal(&header, body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.transmit(&Frame { header, payload })
    }

    fn send_bundle(&self, to: NodeId) -> io::Result<()> {
        let Some(bundle) = lock(&self.mail).bundle(&self.identity) else {
            return Ok(());
        };
        let mut body = BUNDLE_MAGIC.to_vec();
        body.extend_from_slice(&bundle);
        self.send_sealed(to, &body)
    }

    fn transmit(&self, frame: &Frame) -> io::Result<()> {
        let bytes = encode(frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.link
            .send(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn header(&self, payload_type: PayloadType, to: NodeId) -> Header {
        let now = SystemClock.now_secs();
        Header {
            payload_type,
            flags: Flags::NONE,
            hop_limit: DEFAULT_HOP_LIMIT,
            destination: Destination::Node(to),
            packet_id: self.next_packet_id(),
            source: self.id(),
            created_at: now,
            expires_at: now + MESSAGE_LIFETIME_SECS,
        }
    }

    /// Unique (not secret) packet IDs: hash of our id, a counter and the time.
    fn next_packet_id(&self) -> PacketId {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut h = Sha256::new();
        h.update(self.id().0);
        h.update(n.to_be_bytes());
        h.update(nanos.to_be_bytes());
        let digest = h.finalize();
        let mut id = [0u8; PacketId::LEN];
        id.copy_from_slice(&digest[..PacketId::LEN]);
        PacketId(id)
    }
}

/// Finish the handshake with a bridge before returning.
fn secure_over(
    identity: Arc<Identity>,
    transport: Box<dyn Transport>,
    bridge: Option<NodeId>,
) -> io::Result<SecureLink> {
    let config = bridge.map_or_else(SecureConfig::any_peer, SecureConfig::pinned);
    let link = SecureLink::new(
        transport,
        Role::Initiator,
        identity,
        Arc::new(SystemClock),
        config,
    )
    .map_err(io::Error::other)?;
    let start = Instant::now();
    loop {
        link.advance_handshake();
        if link.is_ready() {
            return Ok(link);
        }
        if let Some(why) = link.failure() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("secure link to the bridge failed: {why}"),
            ));
        }
        if start.elapsed() >= Duration::from_secs(5) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the bridge did not finish the handshake",
            ));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The state file holds prekey secrets, so it is encrypted under a key derived
/// from the identity: it is as safe as the identity file.
const STATE_MAGIC: &[u8] = b"EYST1";
const STATE_KEY: &[u8] = b"eyabt-mail-state-v1";

fn seal_state(identity: &Identity, plain: &[u8]) -> io::Result<Vec<u8>> {
    let key = identity.derive_key(STATE_KEY);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let sealed = ChaCha20Poly1305::new((&*key).into())
        .encrypt((&nonce).into(), plain)
        .map_err(|_| io::Error::other("cannot encrypt the state file"))?;
    Ok([STATE_MAGIC, &nonce, &sealed].concat())
}

/// `None` if it is not ours or was changed. Files from before encryption are
/// read as they are.
fn open_state(identity: &Identity, bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let Some(rest) = bytes.strip_prefix(STATE_MAGIC) else {
        return Some(Zeroizing::new(bytes.to_vec()));
    };
    let (nonce, sealed) = rest.split_first_chunk::<12>()?;
    let key = identity.derive_key(STATE_KEY);
    ChaCha20Poly1305::new((&*key).into())
        .decrypt(nonce.into(), sealed)
        .ok()
        .map(Zeroizing::new)
}

fn load_state(path: &Path, now: u64, identity: &Identity) -> io::Result<MailState> {
    let invalid = |why: String| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a valid mail state file: {why}", path.display()),
        )
    };
    match std::fs::read(path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            // A damaged file is an error, never silently replaced.
            let plain = open_state(identity, &bytes)
                .ok_or_else(|| invalid("damaged, or from another identity".into()))?;
            MailState::from_bytes(&plain, now).map_err(|e| invalid(e.to_string()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(MailState::new()),
        Err(e) => Err(e),
    }
}

fn tagged(magic: &[u8], id: MessageId, rest: &[u8]) -> Vec<u8> {
    [magic, &id[..], rest].concat()
}

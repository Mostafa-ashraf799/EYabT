// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! A demo node: real identity, signed and end-to-end encrypted messages.
//!
//! Two nodes first run a small `Hello` exchange (`Control` frames carrying signed
//! keys and fresh ephemeral keys) that sets up a forward-secret session. Until a
//! session exists, outgoing text waits in a small bounded queue; sessions are
//! renewed automatically while sending.

use crate::{OsRng, SystemClock};
use bytes::Bytes;
use eyabt_core::{Clock, Identity};
use eyabt_e2e::E2e;
use eyabt_proto::{
    decode, encode, Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType,
};
use eyabt_transport::Transport;
use eyabt_transport_tcp::TcpLink;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_HOP_LIMIT: u8 = 8;
const MESSAGE_LIFETIME_SECS: u64 = 3600;
const HELLO_RETRY: Duration = Duration::from_millis(500);
/// Bounds on what an unknown peer (or an attacker) can make us hold.
const MAX_QUEUED_PER_PEER: usize = 32;
const MAX_QUEUED_PEERS: usize = 64;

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
    queues: HashMap<NodeId, VecDeque<String>>,
    last_hello: HashMap<NodeId, Instant>,
}

/// A demo node that talks to a bridge (or another node) over TCP.
pub struct NodeClient {
    identity: Arc<Identity>,
    e2e: E2e,
    link: TcpLink,
    counter: AtomicU64,
    pending: Mutex<Pending>,
    rejected: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl NodeClient {
    pub fn connect(identity: Arc<Identity>, addr: &SocketAddr) -> io::Result<Self> {
        Ok(Self {
            e2e: E2e::new(identity.clone(), Arc::new(SystemClock)),
            identity,
            link: TcpLink::connect(addr, Duration::from_secs(3))?,
            counter: AtomicU64::new(0),
            pending: Mutex::new(Pending::default()),
            rejected: AtomicU64::new(0),
        })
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
    pub fn send_text(&self, to: NodeId, text: &str) -> io::Result<()> {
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
            return self.send_sealed(to, text);
        }
        {
            let mut p = lock(&self.pending);
            if !p.queues.contains_key(&to) && p.queues.len() >= MAX_QUEUED_PEERS {
                return Err(io::Error::other("too many peers waiting for keys"));
            }
            let q = p.queues.entry(to).or_default();
            if q.len() >= MAX_QUEUED_PER_PEER {
                q.pop_front(); // keep the newest
            }
            q.push_back(text.to_string());
        }
        self.maybe_hello(to)
    }

    /// Next verified text message, if any. Anything that fails verification is
    /// dropped and counted in [`NodeClient::rejected`].
    pub fn try_recv(&self) -> io::Result<Option<Received>> {
        self.retry_hellos()?;
        loop {
            let bytes = match self.link.try_recv() {
                Ok(Some(b)) => b,
                Ok(None) => return Ok(None),
                Err(e) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
            };
            let Ok(frame) = decode(bytes) else { continue };
            match frame.header.payload_type {
                PayloadType::Control => self.on_hello(&frame)?,
                PayloadType::Message => match self.e2e.open(&frame.header, &frame.payload) {
                    Ok(opened) => {
                        return Ok(Some(Received {
                            source: opened.sender,
                            hop_limit: frame.header.hop_limit,
                            text: String::from_utf8_lossy(&opened.plaintext).into_owned(),
                            encrypted: opened.encrypted,
                        }))
                    }
                    Err(_) => {
                        self.rejected.fetch_add(1, Ordering::SeqCst);
                    }
                },
                _ => {}
            }
        }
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
            for text in queued.into_iter().flatten() {
                self.send_sealed(outcome.peer, &text)?;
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

    fn send_sealed(&self, to: NodeId, text: &str) -> io::Result<()> {
        let header = self.header(PayloadType::Message, to);
        let payload = self
            .e2e
            .seal(&header, text.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.transmit(&Frame { header, payload })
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

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::SystemClock;
use bytes::Bytes;
use eyabt_core::Clock;
use eyabt_proto::{
    decode, encode, Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType,
};
use eyabt_transport::Transport;
use eyabt_transport_tcp::TcpLink;
use sha2::{Digest, Sha256};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_HOP_LIMIT: u8 = 8;
const MESSAGE_LIFETIME_SECS: u64 = 3600;

/// A stable demo Node ID from a human name. **Not** the real identity scheme
/// (that is `eyabt_core::Identity`, a hash of a public key); demo only.
pub fn node_id_from_name(name: &str) -> NodeId {
    let mut h = Sha256::new();
    h.update(b"eyabt-demo-node:");
    h.update(name.as_bytes());
    NodeId(h.finalize().into())
}

/// A message received by a [`NodeClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub source: NodeId,
    pub hop_limit: u8,
    pub text: String,
}

/// A demo node that talks to a bridge (or another node) over TCP.
pub struct NodeClient {
    id: NodeId,
    link: TcpLink,
    counter: AtomicU64,
}

impl NodeClient {
    pub fn connect(name: &str, addr: &SocketAddr) -> io::Result<Self> {
        Ok(Self {
            id: node_id_from_name(name),
            link: TcpLink::connect(addr, Duration::from_secs(3))?,
            counter: AtomicU64::new(0),
        })
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Send `text` to the node called `to`.
    pub fn send_text(&self, to: &str, text: &str) -> io::Result<()> {
        let frame = self.build(Destination::Node(node_id_from_name(to)), text);
        let bytes = encode(&frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.link
            .send(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    /// Next received text message, if any. Frames that are not valid UTF-8
    /// messages are skipped.
    pub fn try_recv(&self) -> io::Result<Option<Received>> {
        loop {
            let bytes = match self.link.try_recv() {
                Ok(Some(b)) => b,
                Ok(None) => return Ok(None),
                Err(e) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
            };
            let Ok(frame) = decode(bytes) else { continue };
            return Ok(Some(Received {
                source: frame.header.source,
                hop_limit: frame.header.hop_limit,
                text: String::from_utf8_lossy(&frame.payload).into_owned(),
            }));
        }
    }

    pub fn is_open(&self) -> bool {
        self.link.is_open()
    }

    fn build(&self, destination: Destination, text: &str) -> Frame {
        let now = SystemClock.now_secs();
        Frame {
            header: Header {
                payload_type: PayloadType::Message,
                flags: Flags::NONE,
                hop_limit: DEFAULT_HOP_LIMIT,
                destination,
                packet_id: self.next_packet_id(),
                source: self.id,
                created_at: now,
                expires_at: now + MESSAGE_LIFETIME_SECS,
            },
            payload: Bytes::copy_from_slice(text.as_bytes()),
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
        h.update(self.id.0);
        h.update(n.to_be_bytes());
        h.update(nanos.to_be_bytes());
        let digest = h.finalize();
        let mut id = [0u8; PacketId::LEN];
        id.copy_from_slice(&digest[..PacketId::LEN]);
        PacketId(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_map_to_stable_distinct_ids() {
        assert_eq!(node_id_from_name("a"), node_id_from_name("a"));
        assert_ne!(node_id_from_name("a"), node_id_from_name("b"));
    }
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Finding a bridge on the local network over UDP broadcast.
//!
//! A node broadcasts a query with a fresh nonce; a bridge that chose to be
//! discoverable answers with its TCP port, signed with its identity. The node
//! takes the IP address from the packet.
//!
//! # What the signature proves
//! That the bridge with that ID exists and saw this query. It does **not** prove
//! that the sender's IP address belongs to it: someone on the same network can
//! forward the answer from their own address. Local links are plaintext anyway;
//! messages stay signed and sealed end to end.

use eyabt_core::{node_id_from_public_key, verify, Identity};
use eyabt_proto::NodeId;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// UDP port bridges listen on for queries.
pub const DISCOVERY_PORT: u16 = 7401;
const MAGIC: &[u8] = b"EYLD1";
const DOMAIN: &[u8] = b"eyabt-lan-v1";
const QUERY: u8 = 1;
const ANSWER: u8 = 2;
/// Queries are padded to more than an answer, so spoofed ones amplify nothing.
pub const QUERY_LEN: usize = 160;
/// magic(5) type(1) nonce(16) port(2) public key(32) signature(64)
pub const ANSWER_LEN: usize = 5 + 1 + 16 + 2 + 32 + 64;
/// Answers one socket sends per second.
const ANSWERS_PER_SEC: u32 = 20;
const MAX_FOUND: usize = 16;

pub fn query(nonce: &[u8; 16]) -> [u8; QUERY_LEN] {
    let mut out = [0u8; QUERY_LEN];
    out[..5].copy_from_slice(MAGIC);
    out[5] = QUERY;
    out[6..22].copy_from_slice(nonce);
    out
}

fn query_nonce(data: &[u8]) -> Option<[u8; 16]> {
    if data.len() != QUERY_LEN || data[..5] != *MAGIC || data[5] != QUERY {
        return None;
    }
    data[6..22].try_into().ok()
}

fn signed(body: &[u8]) -> Vec<u8> {
    [DOMAIN, body].concat()
}

/// The signed answer to `data`, if it is a query.
pub fn answer(identity: &Identity, port: u16, data: &[u8]) -> Option<Vec<u8>> {
    let nonce = query_nonce(data)?;
    let mut out = Vec::with_capacity(ANSWER_LEN);
    out.extend_from_slice(MAGIC);
    out.push(ANSWER);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&identity.public_key());
    let signature = identity.sign(&signed(&out));
    out.extend_from_slice(&signature);
    Some(out)
}

/// Check an answer to our query `nonce`: who sent it, and their TCP port.
pub fn read_answer(nonce: &[u8; 16], data: &[u8]) -> Option<(NodeId, u16)> {
    if data.len() != ANSWER_LEN || data[..5] != *MAGIC || data[5] != ANSWER {
        return None;
    }
    let (body, signature) = data.split_at(ANSWER_LEN - 64);
    if body[6..22] != nonce[..] {
        return None;
    }
    let port = u16::from_be_bytes(body[22..24].try_into().ok()?);
    let key: [u8; 32] = body[24..56].try_into().ok()?;
    verify(&key, &signed(body), signature.try_into().ok()?).ok()?;
    (port != 0).then(|| (node_id_from_public_key(&key), port))
}

/// The bridge's side: answers queries without ever blocking.
pub struct Responder {
    socket: UdpSocket,
    port: u16,
    window: Instant,
    sent: u32,
}

impl Responder {
    /// Listen on `listen` and tell askers to connect to TCP `port`.
    pub fn bind(listen: SocketAddr, port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind(listen)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            port,
            window: Instant::now(),
            sent: 0,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Handle what is waiting (a bounded amount per call).
    pub fn poll(&mut self, identity: &Identity) {
        let mut buf = [0u8; QUERY_LEN + 1];
        for _ in 0..32 {
            let Ok((len, from)) = self.socket.recv_from(&mut buf) else {
                return;
            };
            if self.window.elapsed() >= Duration::from_secs(1) {
                self.window = Instant::now();
                self.sent = 0;
            }
            if self.sent >= ANSWERS_PER_SEC {
                continue;
            }
            if let Some(reply) = answer(identity, self.port, &buf[..len]) {
                self.sent += 1;
                // A lost answer is asked for again.
                let _ = self.socket.send_to(&reply, from);
            }
        }
    }
}

/// A bridge that answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub id: NodeId,
    /// Where to connect: the answer's source IP and the advertised port.
    pub addr: SocketAddr,
}

/// Ask `target` (normally the broadcast address) who is there, for `wait`.
/// With `wanted`, only that bridge counts, and its first answer ends the search.
pub fn find(
    target: SocketAddr,
    nonce: [u8; 16],
    wanted: Option<NodeId>,
    wait: Duration,
) -> io::Result<Vec<Found>> {
    let bind: SocketAddr = if target.ip().is_loopback() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_broadcast(true)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let question = query(&nonce);
    let start = Instant::now();
    let mut asked: Option<Instant> = None;
    let mut found: Vec<Found> = Vec::new();
    let mut buf = [0u8; ANSWER_LEN + 1];
    while start.elapsed() < wait && found.len() < MAX_FOUND {
        if asked.is_none_or(|t| t.elapsed() >= Duration::from_millis(300)) {
            socket.send_to(&question, target)?;
            asked = Some(Instant::now());
        }
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let Some((id, port)) = read_answer(&nonce, &buf[..len]) else {
            continue;
        };
        if wanted.is_some_and(|w| w != id) {
            continue;
        }
        let item = Found {
            id,
            addr: SocketAddr::new(from.ip(), port),
        };
        if !found.contains(&item) {
            found.push(item);
        }
        if wanted.is_some() {
            break;
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn ident(n: u8) -> Identity {
        Identity::from_seed(&[n; 32])
    }

    #[test]
    fn only_a_genuine_answer_to_our_question_is_accepted() {
        let nonce = [7; 16];
        let reply = answer(&ident(1), 7001, &query(&nonce)).unwrap();
        assert_eq!(reply.len(), ANSWER_LEN);
        assert!(reply.len() < QUERY_LEN);
        assert_eq!(
            read_answer(&nonce, &reply),
            Some((ident(1).node_id(), 7001))
        );
        assert_eq!(read_answer(&[8; 16], &reply), None);
        for i in 0..reply.len() {
            let mut bad = reply.clone();
            bad[i] ^= 1;
            assert_eq!(read_answer(&nonce, &bad), None, "byte {i}");
        }
        assert_eq!(read_answer(&nonce, &reply[..ANSWER_LEN - 1]), None);
    }

    #[test]
    fn short_queries_and_answers_are_not_answered() {
        let q = query(&[1; 16]);
        assert!(answer(&ident(1), 1, &q[..100]).is_none());
        let reply = answer(&ident(1), 1, &q).unwrap();
        assert!(answer(&ident(1), 1, &reply).is_none());
    }

    #[test]
    fn a_bridge_is_found_and_others_are_ignored_when_one_is_wanted() {
        let mut responder = Responder::bind(SocketAddr::from(([127, 0, 0, 1], 0)), 7001).unwrap();
        let target = responder.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    responder.poll(&ident(1));
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let wait = Duration::from_millis(600);
        let found = find(target, [1; 16], Some(ident(1).node_id()), wait).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].addr, SocketAddr::from(([127, 0, 0, 1], 7001)));
        assert_eq!(find(target, [2; 16], None, wait).unwrap(), found);
        let other = find(target, [3; 16], Some(ident(2).node_id()), wait).unwrap();
        assert!(other.is_empty());
        stop.store(true, Ordering::SeqCst);
        thread.join().unwrap();
    }
}

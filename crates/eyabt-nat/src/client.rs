// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The bridge side. It uses the very socket the tunnel will use afterwards,
//! because a NAT mapping belongs to one local port.

use crate::wire::{register_message, Message, COOKIE_LEN, REQUEST_LEN};
use eyabt_core::{Identity, Rng};
use eyabt_proto::NodeId;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const RESEND_EVERY: Duration = Duration::from_millis(500);
/// Once registered, refresh less often (well inside the server's TTL).
const REFRESH_EVERY: Duration = Duration::from_secs(2);
/// Server cookies expire after one to two minutes; get a new one before that.
const COOKIE_MAX_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum NatError {
    #[error("rendezvous server did not answer")]
    ServerSilent,
    #[error("the other bridge did not show up at the rendezvous server")]
    PeerAbsent,
    #[error("rendezvous socket: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discovery {
    /// Our address as the server sees it.
    pub public: SocketAddr,
    /// The other bridge's address as the server sees it.
    pub peer: SocketAddr,
}

/// Register at `server` and wait (up to `timeout`) for `want` to do the same.
pub fn discover(
    socket: &UdpSocket,
    server: SocketAddr,
    identity: &Identity,
    want: NodeId,
    rng: &mut dyn Rng,
    timeout: Duration,
) -> Result<Discovery, NatError> {
    let mut n = [0u8; 8];
    rng.fill_bytes(&mut n);
    let nonce = u64::from_be_bytes(n);
    let public_key = identity.public_key();

    let deadline = Instant::now() + timeout;
    let mut cookie: Option<([u8; COOKIE_LEN], Instant)> = None;
    let mut server_answered = false;
    let mut registered = false;
    let mut next_send = Instant::now();
    let mut buf = [0u8; REQUEST_LEN + 1];
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;

    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            let fresh = cookie.filter(|(_, at)| at.elapsed() < COOKIE_MAX_AGE);
            let request = match fresh {
                None => Message::Hello { nonce },
                Some((cookie, _)) => Message::Register {
                    nonce,
                    cookie,
                    public_key,
                    want: want.0,
                    signature: identity.sign(&register_message(
                        nonce,
                        &cookie,
                        &public_key,
                        &want.0,
                    )),
                },
            };
            // A lost or refused datagram is retried; it is not fatal.
            let _ = socket.send_to(&request.encode(), server);
            next_send = Instant::now()
                + if registered {
                    REFRESH_EVERY
                } else {
                    RESEND_EVERY
                };
        }
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        // Only the server, and only answers to this run.
        if from != server {
            continue;
        }
        match Message::decode(&buf[..len]) {
            Some(Message::Cookie {
                nonce: n,
                cookie: c,
            }) if n == nonce => {
                server_answered = true;
                if cookie.map(|(old, _)| old) != Some(c) {
                    next_send = Instant::now();
                }
                cookie = Some((c, Instant::now()));
            }
            Some(Message::Wait { nonce: n, .. }) if n == nonce => registered = true,
            Some(Message::Peer {
                nonce: n,
                yours,
                peer,
                peer_id,
            }) if n == nonce && peer_id == want.0 => {
                socket.set_read_timeout(None)?;
                return Ok(Discovery {
                    public: yours,
                    peer,
                });
            }
            _ => {}
        }
    }
    socket.set_read_timeout(None)?;
    Err(if server_answered {
        NatError::PeerAbsent
    } else {
        NatError::ServerSilent
    })
}

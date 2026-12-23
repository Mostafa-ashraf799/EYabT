// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The bridge side. It uses the very socket the tunnel will use afterwards,
//! because a NAT mapping belongs to one local port.

use crate::wire::{
    register_message, report_message, Message, COOKIE_LEN, REQUEST_LEN, ROUTE_DIRECT, ROUTE_RELAY,
    TOKEN_LEN,
};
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
    #[error("the direct path failed and the rendezvous server offers no relay")]
    NoRoute,
    #[error("rendezvous socket: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Direct,
    /// Through the rendezvous server.
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discovery {
    /// Our address as the server sees it.
    pub public: SocketAddr,
    /// Where to send the tunnel: the other bridge, or the server when relayed.
    pub peer: SocketAddr,
    pub route: Route,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// How long to wait for the other bridge and a verdict.
    pub timeout: Duration,
    /// How long to try the direct path before giving up on it.
    pub probe_for: Duration,
    /// Skip the direct path and ask for the relay.
    pub force_relay: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            probe_for: Duration::from_secs(5),
            force_relay: false,
        }
    }
}

/// [`discover_with`] using the default options and the given `timeout`.
pub fn discover(
    socket: &UdpSocket,
    server: SocketAddr,
    identity: &Identity,
    want: NodeId,
    rng: &mut dyn Rng,
    timeout: Duration,
) -> Result<Discovery, NatError> {
    let options = Options {
        timeout,
        ..Options::default()
    };
    discover_with(socket, server, identity, want, rng, options)
}

struct Match {
    public: SocketAddr,
    peer: SocketAddr,
    token: [u8; TOKEN_LEN],
    probe_until: Instant,
    /// `Some` once we know what to report.
    direct_ok: Option<bool>,
}

/// Register at `server`, wait for `want` to do the same, test the direct path,
/// and agree with the other bridge (through the server) on how to connect.
pub fn discover_with(
    socket: &UdpSocket,
    server: SocketAddr,
    identity: &Identity,
    want: NodeId,
    rng: &mut dyn Rng,
    options: Options,
) -> Result<Discovery, NatError> {
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    let result = run(socket, server, identity, want, rng, options);
    socket.set_read_timeout(None)?;
    result
}

fn run(
    socket: &UdpSocket,
    server: SocketAddr,
    identity: &Identity,
    want: NodeId,
    rng: &mut dyn Rng,
    options: Options,
) -> Result<Discovery, NatError> {
    let mut n = [0u8; 8];
    rng.fill_bytes(&mut n);
    let nonce = u64::from_be_bytes(n);
    let public_key = identity.public_key();

    let mut deadline = Instant::now() + options.timeout;
    let mut cookie: Option<([u8; COOKIE_LEN], Instant)> = None;
    let mut server_answered = false;
    let mut registered = false;
    let mut matched: Option<Match> = None;
    let mut next_send = Instant::now();
    let mut next_probe = Instant::now();
    let mut buf = [0u8; REQUEST_LEN + 1];

    while Instant::now() < deadline {
        if let Some(m) = matched.as_mut() {
            if m.direct_ok.is_none() {
                if Instant::now() >= m.probe_until {
                    m.direct_ok = Some(false);
                    next_send = Instant::now();
                } else if Instant::now() >= next_probe {
                    let probe = Message::Probe {
                        nonce,
                        token: m.token,
                    };
                    let _ = socket.send_to(&probe.encode(), m.peer);
                    next_probe = Instant::now() + Duration::from_millis(200);
                }
            }
        }
        if Instant::now() >= next_send {
            let fresh = cookie.filter(|(_, at)| at.elapsed() < COOKIE_MAX_AGE);
            let report = matched.as_ref().and_then(|m| m.direct_ok);
            let request = match fresh {
                None => Some(Message::Hello { nonce }),
                Some((cookie, _)) => match (&matched, report) {
                    (None, _) => Some(Message::Register {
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
                    }),
                    (Some(_), Some(direct_ok)) => Some(Message::Report {
                        nonce,
                        cookie,
                        public_key,
                        want: want.0,
                        direct_ok,
                        signature: identity.sign(&report_message(
                            nonce,
                            &cookie,
                            &public_key,
                            &want.0,
                            direct_ok,
                        )),
                    }),
                    // Still probing: nothing to tell the server yet.
                    (Some(_), None) => None,
                },
            };
            // A lost or refused datagram is retried; it is not fatal.
            if let Some(request) = request {
                let _ = socket.send_to(&request.encode(), server);
            }
            next_send = Instant::now()
                + if registered && matched.is_none() {
                    REFRESH_EVERY
                } else {
                    RESEND_EVERY
                };
        }
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let Some(message) = Message::decode(&buf[..len]) else {
            continue;
        };
        // Probes come from the other bridge and prove themselves with the token.
        if let Some(m) = matched.as_mut() {
            match &message {
                Message::Probe { token, .. } if *token == m.token => {
                    let ack = Message::ProbeAck {
                        nonce,
                        token: m.token,
                    };
                    let _ = socket.send_to(&ack.encode(), from);
                    // Its NAT may have given it another port than the server saw.
                    if m.direct_ok.is_none() && from != m.peer {
                        m.peer = from;
                        next_probe = Instant::now();
                    }
                    continue;
                }
                Message::ProbeAck { token, .. } if *token == m.token => {
                    if m.direct_ok.is_none() && !options.force_relay {
                        m.peer = from;
                        m.direct_ok = Some(true);
                        next_send = Instant::now();
                    }
                    continue;
                }
                _ => {}
            }
        }
        // Everything else only from the server, and only answers to this run.
        if from != server {
            continue;
        }
        match message {
            Message::Cookie {
                nonce: n,
                cookie: c,
            } if n == nonce => {
                server_answered = true;
                if cookie.map(|(old, _)| old) != Some(c) {
                    next_send = Instant::now();
                }
                cookie = Some((c, Instant::now()));
            }
            Message::Wait { nonce: n, .. } if n == nonce => registered = true,
            Message::Peer {
                nonce: n,
                yours,
                peer,
                peer_id,
                token,
            } if n == nonce && peer_id == want.0 => {
                // A new token means the other bridge restarted: start over.
                if matched.as_ref().is_none_or(|m| m.token != token) {
                    let now = Instant::now();
                    matched = Some(Match {
                        public: yours,
                        peer,
                        token,
                        probe_until: now + options.probe_for,
                        direct_ok: options.force_relay.then_some(false),
                    });
                    // Leave room for probing even if the peer arrived late.
                    deadline = deadline.max(now + options.probe_for + Duration::from_secs(5));
                    next_probe = now;
                    next_send = now;
                }
            }
            Message::Route { nonce: n, route } if n == nonce => {
                let Some(m) = matched.as_ref() else { continue };
                return match route {
                    ROUTE_DIRECT => Ok(Discovery {
                        public: m.public,
                        peer: m.peer,
                        route: Route::Direct,
                    }),
                    ROUTE_RELAY => Ok(Discovery {
                        public: m.public,
                        peer: server,
                        route: Route::Relay,
                    }),
                    _ => Err(NatError::NoRoute),
                };
            }
            _ => {}
        }
    }
    Err(if !server_answered {
        NatError::ServerSilent
    } else {
        NatError::PeerAbsent
    })
}

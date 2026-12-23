// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Rendezvous datagram format. Fixed layouts, big-endian, no optional fields.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(crate) const MAGIC: &[u8; 4] = b"EYNR";
pub(crate) const VERSION: u8 = 1;
/// Requests are padded to this size. Everything the server sends for one request
/// is smaller, so it can never be used to amplify traffic.
pub const REQUEST_LEN: usize = 256;
pub(crate) const HEADER_LEN: usize = 4 + 1 + 1 + 8;
pub(crate) const COOKIE_LEN: usize = 24;
const ADDR_LEN: usize = 1 + 16 + 2;

pub(crate) const HELLO: u8 = 1;
pub(crate) const COOKIE: u8 = 2;
pub(crate) const REGISTER: u8 = 3;
pub(crate) const WAIT: u8 = 4;
pub(crate) const PEER: u8 = 5;
/// Bridge to bridge: "can you hear me?" and "yes".
pub(crate) const PROBE: u8 = 6;
pub(crate) const PROBE_ACK: u8 = 7;
/// Bridge to server: did the direct path work? Server to bridge: what to use.
pub(crate) const REPORT: u8 = 8;
pub(crate) const ROUTE: u8 = 9;
pub(crate) const TOKEN_LEN: usize = 16;

pub(crate) const ROUTE_DIRECT: u8 = 1;
pub(crate) const ROUTE_RELAY: u8 = 2;
pub(crate) const ROUTE_NONE: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Message {
    Hello {
        nonce: u64,
    },
    Cookie {
        nonce: u64,
        cookie: [u8; COOKIE_LEN],
    },
    Register {
        nonce: u64,
        cookie: [u8; COOKIE_LEN],
        public_key: [u8; 32],
        want: [u8; 32],
        signature: [u8; 64],
    },
    Wait {
        nonce: u64,
        yours: SocketAddr,
    },
    Peer {
        nonce: u64,
        yours: SocketAddr,
        peer: SocketAddr,
        peer_id: [u8; 32],
        /// Shared by this pair only; authenticates their probes.
        token: [u8; TOKEN_LEN],
    },
    Probe {
        nonce: u64,
        token: [u8; TOKEN_LEN],
    },
    ProbeAck {
        nonce: u64,
        token: [u8; TOKEN_LEN],
    },
    Report {
        nonce: u64,
        cookie: [u8; COOKIE_LEN],
        public_key: [u8; 32],
        want: [u8; 32],
        direct_ok: bool,
        signature: [u8; 64],
    },
    Route {
        nonce: u64,
        route: u8,
    },
}

fn put_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&[0; 12]);
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

/// Splits `N` bytes off the front of `rest`.
fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

fn take_addr(rest: &mut &[u8]) -> Option<SocketAddr> {
    let [family] = take::<1>(rest)?;
    let raw = take::<16>(rest)?;
    let port = u16::from_be_bytes(take::<2>(rest)?);
    let ip = match family {
        4 => IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
        6 => IpAddr::V6(Ipv6Addr::from(raw)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

impl Message {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let (kind, nonce) = match self {
            Self::Hello { nonce } => (HELLO, nonce),
            Self::Cookie { nonce, .. } => (COOKIE, nonce),
            Self::Register { nonce, .. } => (REGISTER, nonce),
            Self::Wait { nonce, .. } => (WAIT, nonce),
            Self::Peer { nonce, .. } => (PEER, nonce),
            Self::Probe { nonce, .. } => (PROBE, nonce),
            Self::ProbeAck { nonce, .. } => (PROBE_ACK, nonce),
            Self::Report { nonce, .. } => (REPORT, nonce),
            Self::Route { nonce, .. } => (ROUTE, nonce),
        };
        let mut out = Vec::with_capacity(REQUEST_LEN);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(kind);
        out.extend_from_slice(&nonce.to_be_bytes());
        match self {
            Self::Hello { .. } => out.resize(REQUEST_LEN, 0),
            Self::Cookie { cookie, .. } => out.extend_from_slice(cookie),
            Self::Register {
                cookie,
                public_key,
                want,
                signature,
                ..
            } => {
                out.extend_from_slice(cookie);
                out.extend_from_slice(public_key);
                out.extend_from_slice(want);
                out.extend_from_slice(signature);
                out.resize(REQUEST_LEN, 0);
            }
            Self::Wait { yours, .. } => put_addr(&mut out, *yours),
            Self::Peer {
                yours,
                peer,
                peer_id,
                token,
                ..
            } => {
                put_addr(&mut out, *yours);
                put_addr(&mut out, *peer);
                out.extend_from_slice(peer_id);
                out.extend_from_slice(token);
            }
            Self::Probe { token, .. } | Self::ProbeAck { token, .. } => {
                out.extend_from_slice(token)
            }
            Self::Report {
                cookie,
                public_key,
                want,
                direct_ok,
                signature,
                ..
            } => {
                out.extend_from_slice(cookie);
                out.extend_from_slice(public_key);
                out.extend_from_slice(want);
                out.push(u8::from(*direct_ok));
                out.extend_from_slice(signature);
                out.resize(REQUEST_LEN, 0);
            }
            Self::Route { route, .. } => out.push(*route),
        }
        out
    }

    /// Strict: wrong magic, version, length or padding gives `None`.
    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        let mut rest = data;
        if &take::<4>(&mut rest)? != MAGIC {
            return None;
        }
        let [version, kind] = take::<2>(&mut rest)?;
        if version != VERSION {
            return None;
        }
        let nonce = u64::from_be_bytes(take::<8>(&mut rest)?);
        let body_len = match kind {
            HELLO | REGISTER | REPORT => REQUEST_LEN - HEADER_LEN,
            PROBE | PROBE_ACK => TOKEN_LEN,
            ROUTE => 1,
            COOKIE => COOKIE_LEN,
            WAIT => ADDR_LEN,
            PEER => 2 * ADDR_LEN + 32 + TOKEN_LEN,
            _ => return None,
        };
        if rest.len() != body_len {
            return None;
        }
        let zero = |b: &[u8]| b.iter().all(|x| *x == 0);
        Some(match kind {
            HELLO => {
                if !zero(rest) {
                    return None;
                }
                Self::Hello { nonce }
            }
            COOKIE => Self::Cookie {
                nonce,
                cookie: take(&mut rest)?,
            },
            REGISTER => {
                let msg = Self::Register {
                    nonce,
                    cookie: take(&mut rest)?,
                    public_key: take(&mut rest)?,
                    want: take(&mut rest)?,
                    signature: take(&mut rest)?,
                };
                if !zero(rest) {
                    return None;
                }
                msg
            }
            WAIT => Self::Wait {
                nonce,
                yours: take_addr(&mut rest)?,
            },
            PEER => Self::Peer {
                nonce,
                yours: take_addr(&mut rest)?,
                peer: take_addr(&mut rest)?,
                peer_id: take(&mut rest)?,
                token: take(&mut rest)?,
            },
            PROBE => Self::Probe {
                nonce,
                token: take(&mut rest)?,
            },
            PROBE_ACK => Self::ProbeAck {
                nonce,
                token: take(&mut rest)?,
            },
            REPORT => {
                let cookie = take(&mut rest)?;
                let public_key = take(&mut rest)?;
                let want = take(&mut rest)?;
                let [ok] = take::<1>(&mut rest)?;
                let signature = take(&mut rest)?;
                if ok > 1 || !zero(rest) {
                    return None;
                }
                Self::Report {
                    nonce,
                    cookie,
                    public_key,
                    want,
                    direct_ok: ok == 1,
                    signature,
                }
            }
            _ => Self::Route {
                nonce,
                route: take::<1>(&mut rest)?[0],
            },
        })
    }
}

/// What a registration signs.
pub(crate) fn register_message(
    nonce: u64,
    cookie: &[u8; COOKIE_LEN],
    public_key: &[u8; 32],
    want: &[u8; 32],
) -> Vec<u8> {
    let mut m = b"eyabt-rendezvous-register-v1".to_vec();
    m.extend_from_slice(&nonce.to_be_bytes());
    m.extend_from_slice(cookie);
    m.extend_from_slice(public_key);
    m.extend_from_slice(want);
    m
}

/// What a path report signs.
pub(crate) fn report_message(
    nonce: u64,
    cookie: &[u8; COOKIE_LEN],
    public_key: &[u8; 32],
    want: &[u8; 32],
    direct_ok: bool,
) -> Vec<u8> {
    let mut m = b"eyabt-rendezvous-report-v1".to_vec();
    m.extend_from_slice(&nonce.to_be_bytes());
    m.extend_from_slice(cookie);
    m.extend_from_slice(public_key);
    m.extend_from_slice(want);
    m.push(u8::from(direct_ok));
    m
}

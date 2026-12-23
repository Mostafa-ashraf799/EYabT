// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The rendezvous server: a small state machine plus a UDP loop around it.

use crate::wire::{
    register_message, report_message, Message, COOKIE_LEN, REQUEST_LEN, ROUTE_DIRECT, ROUTE_NONE,
    ROUTE_RELAY, TOKEN_LEN,
};
use eyabt_core::{node_id_from_public_key, verify, Clock, Rng};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A cookie is valid for the current and the previous window of this length.
const COOKIE_WINDOW_SECS: u64 = 60;
/// A registration is forgotten this long after it was last refreshed.
pub const REGISTRATION_TTL_SECS: u64 = 90;
/// A relayed pair that stays silent this long is forgotten.
pub const RELAY_IDLE_SECS: u64 = 60;
/// Largest datagram the server will read (and relay).
const MAX_DATAGRAM: usize = 65_535;

/// Relaying costs the operator bandwidth, so it is off unless configured.
#[derive(Debug, Clone, Copy)]
pub struct RelayLimits {
    pub max_pairs: usize,
    /// Per direction of each pair; datagrams over the budget are dropped.
    pub bytes_per_sec: u64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_pairs: 100,
            bytes_per_sec: 1_000_000,
        }
    }
}

struct Forward {
    to: SocketAddr,
    /// Node id of the side that sends from this address.
    owner: [u8; 32],
    seen: u64,
    second: u64,
    used: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_per_ip: usize,
    /// Signature checks per second, across all clients.
    pub verifies_per_sec: u32,
    /// `None`: never relay.
    pub relay: Option<RelayLimits>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_per_ip: 16,
            verifies_per_sec: 2_000,
            relay: None,
        }
    }
}

struct Entry {
    addr: SocketAddr,
    nonce: u64,
    seen: u64,
    /// The bridge's answer to "does the direct path work?".
    direct_ok: Option<bool>,
}

/// (who registered, whom they want)
type Key = ([u8; 32], [u8; 32]);

pub struct Rendezvous {
    secret: [u8; 32],
    limits: Limits,
    entries: HashMap<Key, Entry>,
    /// Source address to where its datagrams go (two entries per relayed pair).
    forwards: HashMap<SocketAddr, Forward>,
    budget_second: u64,
    budget_used: u32,
}

impl Rendezvous {
    pub fn new(rng: &mut dyn Rng, limits: Limits) -> Self {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        Self {
            secret,
            limits,
            entries: HashMap::new(),
            forwards: HashMap::new(),
            budget_second: 0,
            budget_used: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of pairs currently being relayed.
    pub fn relayed_pairs(&self) -> usize {
        self.forwards.len() / 2
    }

    fn mac(&self, addr: SocketAddr, window: u64) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).ok()?;
        mac.update(b"eyabt-rendezvous-cookie-v1");
        mac.update(&window.to_be_bytes());
        match addr.ip() {
            IpAddr::V4(v4) => mac.update(&v4.octets()),
            IpAddr::V6(v6) => mac.update(&v6.octets()),
        }
        mac.update(&addr.port().to_be_bytes());
        Some(mac)
    }

    /// `window(8) || HMAC(secret, window, address)[..16]`
    fn cookie(&self, addr: SocketAddr, window: u64) -> Option<[u8; COOKIE_LEN]> {
        let tag = self.mac(addr, window)?.finalize().into_bytes();
        let mut c = [0u8; COOKIE_LEN];
        c[..8].copy_from_slice(&window.to_be_bytes());
        c[8..].copy_from_slice(&tag[..16]);
        Some(c)
    }

    fn cookie_ok(&self, addr: SocketAddr, now: u64, cookie: &[u8; COOKIE_LEN]) -> bool {
        let mut w = [0u8; 8];
        w.copy_from_slice(&cookie[..8]);
        let window = u64::from_be_bytes(w);
        let current = now / COOKIE_WINDOW_SECS;
        if window > current || current - window > 1 {
            return false;
        }
        // verify_truncated_left compares in constant time.
        self.mac(addr, window)
            .is_some_and(|m| m.verify_truncated_left(&cookie[8..]).is_ok())
    }

    fn may_verify(&mut self, now: u64) -> bool {
        if now != self.budget_second {
            self.budget_second = now;
            self.budget_used = 0;
        }
        self.budget_used = self.budget_used.saturating_add(1);
        self.budget_used <= self.limits.verifies_per_sec
    }

    /// Handle one datagram; returns what to send, and where.
    pub fn handle(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        now: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let request = (data.len() == REQUEST_LEN)
            .then(|| Message::decode(data))
            .flatten();
        match request {
            Some(Message::Hello { nonce }) => self
                .cookie(from, now / COOKIE_WINDOW_SECS)
                .map(|cookie| vec![(from, Message::Cookie { nonce, cookie }.encode())])
                .unwrap_or_default(),
            Some(Message::Register {
                nonce,
                cookie,
                public_key,
                want,
                signature,
            }) => {
                // Cheap check first: spoofed sources never reach the signature.
                if !self.cookie_ok(from, now, &cookie) || !self.may_verify(now) {
                    return Vec::new();
                }
                let signed = register_message(nonce, &cookie, &public_key, &want);
                if verify(&public_key, &signed, &signature).is_err() {
                    return Vec::new();
                }
                let me = node_id_from_public_key(&public_key).0;
                if me == want {
                    return Vec::new();
                }
                self.register((me, want), from, nonce, now)
            }
            Some(Message::Report {
                nonce,
                cookie,
                public_key,
                want,
                direct_ok,
                signature,
            }) => {
                if !self.cookie_ok(from, now, &cookie) || !self.may_verify(now) {
                    return Vec::new();
                }
                let signed = report_message(nonce, &cookie, &public_key, &want, direct_ok);
                if verify(&public_key, &signed, &signature).is_err() {
                    return Vec::new();
                }
                let me = node_id_from_public_key(&public_key).0;
                self.report((me, want), from, nonce, direct_ok, now)
            }
            _ => self.forward(data, from, now),
        }
    }

    /// Pass an opaque datagram to the other side of a relayed pair. The server
    /// cannot read it: the bridges' QUIC and Noise sessions are end to end.
    fn forward(&mut self, data: &[u8], from: SocketAddr, now: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let Some(limits) = self.limits.relay else {
            return Vec::new();
        };
        let Some(f) = self.forwards.get_mut(&from) else {
            return Vec::new();
        };
        if now.saturating_sub(f.seen) > RELAY_IDLE_SECS {
            return Vec::new();
        }
        f.seen = now;
        if f.second != now {
            f.second = now;
            f.used = 0;
        }
        let used = f.used.saturating_add(data.len() as u64);
        if used > limits.bytes_per_sec {
            return Vec::new();
        }
        f.used = used;
        vec![(f.to, data.to_vec())]
    }

    fn report(
        &mut self,
        key: Key,
        from: SocketAddr,
        nonce: u64,
        direct_ok: bool,
        now: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let (me, want) = key;
        match self.entries.get_mut(&key) {
            // The first answer of a run counts, so both sides get one decision.
            Some(e) if e.nonce == nonce && e.addr == from => {
                e.direct_ok.get_or_insert(direct_ok);
                e.seen = now;
            }
            _ => return Vec::new(),
        }
        let (Some(mine), Some(theirs)) = (self.entries.get(&key), self.entries.get(&(want, me)))
        else {
            return Vec::new();
        };
        let (Some(a), Some(b)) = (mine.direct_ok, theirs.direct_ok) else {
            return Vec::new();
        };
        let (mine_addr, mine_nonce) = (mine.addr, mine.nonce);
        let (their_addr, their_nonce) = (theirs.addr, theirs.nonce);
        let route = if a && b {
            ROUTE_DIRECT
        } else if self.open_relay((mine_addr, me), (their_addr, want), now) {
            ROUTE_RELAY
        } else {
            ROUTE_NONE
        };
        let msg = |nonce| Message::Route { nonce, route }.encode();
        vec![(mine_addr, msg(mine_nonce)), (their_addr, msg(their_nonce))]
    }

    fn open_relay(
        &mut self,
        a: (SocketAddr, [u8; 32]),
        b: (SocketAddr, [u8; 32]),
        now: u64,
    ) -> bool {
        let Some(limits) = self.limits.relay else {
            return false;
        };
        // Drop idle pairs, and any older pair these two nodes had between them.
        self.forwards
            .retain(|_, f| now.saturating_sub(f.seen) <= RELAY_IDLE_SECS);
        let stale: Vec<SocketAddr> = self
            .forwards
            .iter()
            .filter(|(_, f)| {
                (f.owner == a.1 || f.owner == b.1)
                    && self
                        .forwards
                        .get(&f.to)
                        .is_some_and(|g| g.owner == a.1 || g.owner == b.1)
            })
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            self.forwards.remove(&k);
        }
        // Never take over an address that is relaying for someone else.
        if self.forwards.contains_key(&a.0)
            || self.forwards.contains_key(&b.0)
            || a.0 == b.0
            || self.forwards.len() / 2 >= limits.max_pairs
        {
            return false;
        }
        for ((from, owner), (to, _)) in [(a, b), (b, a)] {
            self.forwards.insert(
                from,
                Forward {
                    to,
                    owner,
                    seen: now,
                    second: now,
                    used: 0,
                },
            );
        }
        true
    }

    fn match_token(&self, a: ([u8; 32], u64), b: ([u8; 32], u64)) -> [u8; TOKEN_LEN] {
        let (x, y) = if a.0 < b.0 { (a, b) } else { (b, a) };
        let mut token = [0u8; TOKEN_LEN];
        if let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.secret) {
            mac.update(b"eyabt-rendezvous-match-v1");
            for (id, nonce) in [x, y] {
                mac.update(&id);
                mac.update(&nonce.to_be_bytes());
            }
            token.copy_from_slice(&mac.finalize().into_bytes()[..TOKEN_LEN]);
        }
        token
    }

    fn register(
        &mut self,
        key: Key,
        from: SocketAddr,
        nonce: u64,
        now: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        self.entries
            .retain(|_, e| now.saturating_sub(e.seen) <= REGISTRATION_TTL_SECS);
        if !self.entries.contains_key(&key) {
            let same_ip = self
                .entries
                .values()
                .filter(|e| e.addr.ip() == from.ip())
                .count();
            if self.entries.len() >= self.limits.max_entries || same_ip >= self.limits.max_per_ip {
                return Vec::new();
            }
        }
        // A repeat of the same run keeps its report; a new run starts over.
        let direct_ok = self
            .entries
            .get(&key)
            .filter(|e| e.nonce == nonce && e.addr == from)
            .and_then(|e| e.direct_ok);
        self.entries.insert(
            key,
            Entry {
                addr: from,
                nonce,
                seen: now,
                direct_ok,
            },
        );
        // Addresses are released only when both sides asked for each other.
        let (me, want) = key;
        let Some(other) = self.entries.get(&(want, me)) else {
            return vec![(from, Message::Wait { nonce, yours: from }.encode())];
        };
        let token = self.match_token((me, nonce), (want, other.nonce));
        let mine = Message::Peer {
            token,
            nonce,
            yours: from,
            peer: other.addr,
            peer_id: want,
        };
        let theirs = Message::Peer {
            token,
            nonce: other.nonce,
            yours: other.addr,
            peer: from,
            peer_id: me,
        };
        vec![(from, mine.encode()), (other.addr, theirs.encode())]
    }

    /// Serve until `stop` is set.
    pub fn serve(
        &mut self,
        socket: &UdpSocket,
        clock: &dyn Clock,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while !stop.load(Ordering::SeqCst) {
            // Errors here are per-datagram (timeouts, ICMP reports): keep serving.
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            for (to, reply) in self.handle(&buf[..n], from, clock.now_secs()) {
                let _ = socket.send_to(&reply, to);
            }
        }
        Ok(())
    }
}

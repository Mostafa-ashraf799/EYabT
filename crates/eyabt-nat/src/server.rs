// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The rendezvous server: a small state machine plus a UDP loop around it.

use crate::wire::{register_message, Message, COOKIE_LEN, REQUEST_LEN};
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

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_per_ip: usize,
    /// Signature checks per second, across all clients.
    pub verifies_per_sec: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_per_ip: 16,
            verifies_per_sec: 2_000,
        }
    }
}

struct Entry {
    addr: SocketAddr,
    nonce: u64,
    seen: u64,
}

/// (who registered, whom they want)
type Key = ([u8; 32], [u8; 32]);

pub struct Rendezvous {
    secret: [u8; 32],
    limits: Limits,
    entries: HashMap<Key, Entry>,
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
        if data.len() != REQUEST_LEN {
            return Vec::new();
        }
        match Message::decode(data) {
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
            _ => Vec::new(),
        }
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
        self.entries.insert(
            key,
            Entry {
                addr: from,
                nonce,
                seen: now,
            },
        );
        // Addresses are released only when both sides asked for each other.
        let (me, want) = key;
        let Some(other) = self.entries.get(&(want, me)) else {
            return vec![(from, Message::Wait { nonce, yours: from }.encode())];
        };
        let mine = Message::Peer {
            nonce,
            yours: from,
            peer: other.addr,
            peer_id: want,
        };
        let theirs = Message::Peer {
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
        let mut buf = [0u8; REQUEST_LEN + 1];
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

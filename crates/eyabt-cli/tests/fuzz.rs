// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Everything that reads bytes from outside, fed mutated and random input.
//! Nothing may panic, and nothing damaged may be accepted.
//!
//! Deterministic. For a long run: `EYABT_FUZZ_ITERS=1000000 cargo test --release --test fuzz`

use bytes::Bytes;
use eyabt_bridge::{Bridge, BridgeConfig, Side};
use eyabt_core::{Identity, ManualClock, Rng};
use eyabt_e2e::{admit, E2e, MailState};
use eyabt_nat::lan;
use eyabt_proto::{decode, encode, Destination, Flags, Frame, Header, PacketId, PayloadType};
use eyabt_transport::MemoryLink;
use std::sync::Arc;

const NOW: u64 = 1_000_000;

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    /// A damaged copy of `seed`, or noise.
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        if self.below(10) == 0 {
            out = (0..self.below(2_000)).map(|_| self.next() as u8).collect();
            return out;
        }
        for _ in 0..=self.below(4) {
            match self.below(6) {
                0 if !out.is_empty() => {
                    let i = self.below(out.len());
                    out[i] ^= 1 << self.below(8);
                }
                1 if !out.is_empty() => out.truncate(self.below(out.len())),
                2 => out.extend((0..self.below(64)).map(|_| self.next() as u8)),
                // Extreme values, which is what length fields trip over.
                3 if out.len() >= 4 => {
                    let i = self.below(out.len() - 3);
                    let v = [0u32, 1, 0x7fff_ffff, u32::MAX][self.below(4)];
                    out[i..i + 4].copy_from_slice(&v.to_be_bytes());
                }
                // Headers are at the front: hit them often.
                4 if !out.is_empty() => {
                    let i = self.below(out.len().min(110));
                    out[i] = self.next() as u8;
                }
                _ if out.len() > 2 => {
                    let i = self.below(out.len() - 1);
                    out.remove(i);
                }
                _ => out.push(0),
            }
        }
        out
    }
}

impl Rng for Xorshift {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.iter_mut().for_each(|b| *b = self.next() as u8);
    }
}

fn iterations() -> usize {
    std::env::var("EYABT_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3_000)
}

#[test]
fn nothing_from_outside_can_panic_or_slip_through() {
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let (alice, bob) = (
        Arc::new(Identity::from_seed(&[1; 32])),
        Arc::new(Identity::from_seed(&[2; 32])),
    );
    let clock = Arc::new(ManualClock::new(NOW));
    let bob_e2e = E2e::new(bob.clone(), clock.clone());
    let alice_e2e = E2e::new(alice.clone(), clock.clone());

    let mut bob_mail = MailState::new();
    bob_mail.maintain(NOW, &mut rng);
    let mut alice_mail = MailState::new();
    let bundle = bob_mail.bundle(&bob).unwrap();
    alice_mail.remember(bob.node_id(), &bundle, NOW).unwrap();
    alice_mail.await_receipt([4; 16], bob.node_id(), NOW + 100);

    let header = |kind, pid| Header {
        payload_type: kind,
        flags: Flags::STORE_AND_FORWARD,
        hop_limit: 8,
        destination: Destination::Node(bob.node_id()),
        packet_id: PacketId([pid; 16]),
        source: alice.node_id(),
        created_at: NOW,
        expires_at: NOW + 3600,
    };
    let mail_header = header(PayloadType::Message, 1);
    let mail = alice_mail
        .seal(&alice, &mail_header, b"hello", &mut rng)
        .unwrap();
    let hello_header = header(PayloadType::Control, 2);
    let hello = Bytes::from(alice_e2e.request_hello(&hello_header, &mut rng).unwrap());

    let frames: Vec<Vec<u8>> = [(mail_header, mail.clone()), (hello_header, hello)]
        .into_iter()
        .map(|(header, payload)| encode(&Frame { header, payload }).unwrap().to_vec())
        .collect();
    let state = alice_mail.to_bytes().to_vec();
    let nonce = [3; 16];
    let query = lan::query(&nonce);
    let answer = lan::answer(&alice, 7001, &query).unwrap();

    let config = BridgeConfig {
        enabled: true,
        relay_between_locals: true,
        ..BridgeConfig::default()
    };
    let (_near, far) = MemoryLink::pair();
    let (tunnel, _other) = MemoryLink::pair();
    let mut bridge = Bridge::new(config, clock.clone(), vec![Box::new(far)], Box::new(tunnel));
    bridge.set_admission(Box::new(admit));
    bridge.handle_frame(Bytes::from(frames[0].clone()), Side::Local);
    let saved = bridge.export_mailbox();

    for _ in 0..iterations() {
        let original = &frames[rng.below(frames.len())];
        let damaged = rng.mutate(original);
        let changed = damaged != *original;
        if let Ok(frame) = decode(Bytes::from(damaged.clone())) {
            // hop_limit is the one field a bridge may change, so it is unsigned.
            let same_but_hops = damaged.len() == original.len()
                && damaged.iter().zip(original).filter(|(a, b)| a != b).count() <= 1
                && decode(Bytes::from(original.clone())).is_ok_and(|o| {
                    o.payload == frame.payload
                        && o.header.packet_id == frame.header.packet_id
                        && o.header.expires_at == frame.header.expires_at
                        && o.header.flags == frame.header.flags
                });
            if changed && !same_but_hops {
                assert!(!admit(&frame.header, &frame.payload), "a forgery passed");
                assert!(bob_mail
                    .open(bob.node_id(), &frame.header, &frame.payload, NOW)
                    .is_err());
                assert!(bob_e2e.open(&frame.header, &frame.payload).is_err());
                let _ = bob_e2e.handle_hello(
                    &frame.header,
                    &frame.payload,
                    &header(PayloadType::Control, 3),
                    &mut rng,
                );
            }
        }
        let side = if rng.below(2) == 0 {
            Side::Local
        } else {
            Side::Tunnel
        };
        bridge.handle_frame(Bytes::from(damaged), side);

        let _ = MailState::from_bytes(&rng.mutate(&state), NOW);
        let _ = bridge.import_mailbox(&rng.mutate(&saved));
        let _ = lan::answer(&alice, 7001, &rng.mutate(&query));
        let bad = rng.mutate(&answer);
        if bad != answer {
            assert_eq!(lan::read_answer(&nonce, &bad), None);
        }
        let _ = alice_mail.remember(bob.node_id(), &rng.mutate(&bundle), NOW);
    }
    // The genuine message still opens after all of that.
    let opened = bob_mail.open(bob.node_id(), &mail_header_of(&frames[0]), &mail, NOW);
    assert_eq!(opened.unwrap().plaintext, b"hello");
}

fn mail_header_of(frame: &[u8]) -> Header {
    decode(Bytes::copy_from_slice(frame)).unwrap().header
}

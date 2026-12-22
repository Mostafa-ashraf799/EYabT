// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Attacks against the end-to-end layer, written from the attacker's side.

use bytes::Bytes;
use eyabt_core::{Clock, Identity, ManualClock, Rng};
use eyabt_e2e::{
    admit, verify_envelope, E2e, E2eError, KeyAnnouncement, HELLO_REPLY, HELLO_REQUEST, OVERHEAD,
};
use eyabt_proto::{encode, Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct CounterRng(u8);
impl Rng for CounterRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            self.0 = self.0.wrapping_add(7).max(1);
            *b = self.0;
        }
    }
}

struct Party {
    id: Arc<Identity>,
    e2e: E2e,
    clock: Arc<ManualClock>,
}

fn party(n: u8, clock: &Arc<ManualClock>) -> Party {
    let id = Arc::new(Identity::from_seed(&[n; 32]));
    let e2e = E2e::new(id.clone(), clock.clone());
    Party {
        id,
        e2e,
        clock: clock.clone(),
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn fresh_packet() -> PacketId {
    let mut id = [0xEE; 16];
    id[8..].copy_from_slice(&NEXT_ID.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    PacketId(id)
}

fn header(source: NodeId, dest: Destination, packet: u8) -> Header {
    Header {
        payload_type: PayloadType::Message,
        flags: Flags::NONE,
        hop_limit: 8,
        destination: dest,
        packet_id: PacketId([packet; 16]),
        source,
        created_at: 10_000,
        expires_at: 10_600,
    }
}

fn control(from: &Party, to: NodeId) -> Header {
    let now = from.clock.now_secs();
    Header {
        payload_type: PayloadType::Control,
        packet_id: fresh_packet(),
        created_at: now,
        expires_at: now + 600,
        ..header(from.id.node_id(), Destination::Node(to), 0)
    }
}

/// A different, non-zero RNG seed every call, so each handshake gets fresh keys.
fn rng() -> CounterRng {
    CounterRng((NEXT_ID.fetch_add(1, Ordering::SeqCst) as u8).wrapping_mul(37) | 1)
}

/// A full Hello exchange between `a` (initiator) and `b`.
fn try_handshake(a: &Party, b: &Party) -> Result<(), E2eError> {
    let (mut ra, mut rb) = (rng(), rng());
    let req_h = control(a, b.id.node_id());
    let req = a.e2e.request_hello(&req_h, &mut ra)?;
    let reply_h = control(b, a.id.node_id());
    let out = b.e2e.handle_hello(&req_h, &req, &reply_h, &mut rb)?;
    let reply = out.reply.ok_or(E2eError::Malformed)?;
    a.e2e
        .handle_hello(&reply_h, &reply, &control(b, a.id.node_id()), &mut ra)
        .map(|_| ())
}

fn handshake(a: &Party, b: &Party) {
    try_handshake(a, b).unwrap();
}

/// Alice (1), Bob (2), Mallory the attacker (3). Alice and Bob share a session.
struct World {
    clock: Arc<ManualClock>,
    alice: Party,
    bob: Party,
    mallory: Party,
}

fn world() -> World {
    let clock = Arc::new(ManualClock::new(10_000));
    let (alice, bob, mallory) = (party(1, &clock), party(2, &clock), party(3, &clock));
    handshake(&alice, &bob);
    World {
        clock,
        alice,
        bob,
        mallory,
    }
}

fn unicast(w: &World, packet: u8) -> Header {
    header(
        w.alice.id.node_id(),
        Destination::Node(w.bob.id.node_id()),
        packet,
    )
}

fn seal(w: &World, h: &Header, text: &[u8]) -> Bytes {
    w.alice.e2e.seal(h, text).unwrap()
}

// ---- confidentiality, authenticity ---------------------------------------

#[test]
fn unicast_is_encrypted_and_the_sender_is_proven() {
    let w = world();
    let h = unicast(&w, 1);
    let secret = b"meet at the old bridge at noon";
    let payload = seal(&w, &h, secret);
    assert!(
        !payload.windows(secret.len()).any(|x| x == secret),
        "plaintext must not appear in the payload"
    );
    assert_eq!(payload.len(), secret.len() + OVERHEAD);

    let opened = w.bob.e2e.open(&h, &payload).unwrap();
    assert_eq!(opened.plaintext, secret);
    assert_eq!(opened.sender, w.alice.id.node_id());
    assert!(opened.encrypted);
}

#[test]
fn both_directions_work_and_use_different_keys() {
    let w = world();
    let to_bob = unicast(&w, 1);
    let to_alice = header(
        w.bob.id.node_id(),
        Destination::Node(w.alice.id.node_id()),
        2,
    );
    let a = w.alice.e2e.seal(&to_bob, b"same text").unwrap();
    let b = w.bob.e2e.seal(&to_alice, b"same text").unwrap();
    assert_eq!(
        w.alice.e2e.open(&to_alice, &b).unwrap().plaintext,
        b"same text"
    );
    assert_eq!(w.bob.e2e.open(&to_bob, &a).unwrap().plaintext, b"same text");
    // The ciphertext parts differ even for identical plaintext.
    assert_ne!(ciphertext(&a), ciphertext(&b));
}

/// The encrypted part of a payload, without the signature envelope and AEAD tag.
fn ciphertext(payload: &[u8]) -> &[u8] {
    &payload[130..payload.len() - 16]
}

#[test]
fn the_same_message_sealed_twice_never_repeats_ciphertext() {
    let w = world();
    let a = w.alice.e2e.seal(&unicast(&w, 1), b"same").unwrap();
    let b = w.alice.e2e.seal(&unicast(&w, 2), b"same").unwrap();
    assert_ne!(
        ciphertext(&a),
        ciphertext(&b),
        "every message has its own key"
    );
}

/// The classic stream-cipher failure: with a reused key and nonce,
/// `c1 ^ c2 == p1 ^ p2`. That must never hold, for any pair of messages.
#[test]
fn the_keystream_is_never_reused() {
    let w = world();
    let (p1, p2) = (vec![0x41u8; 64], vec![0x5Au8; 64]);
    let c: Vec<Bytes> = (1..=6u8)
        .map(|i| {
            let plain = if i % 2 == 0 { &p2 } else { &p1 };
            w.alice.e2e.seal(&unicast(&w, i), plain).unwrap()
        })
        .collect();
    for i in 0..c.len() {
        for j in (i + 1)..c.len() {
            let (pi, pj) = (
                if i % 2 == 1 { &p2 } else { &p1 },
                if j % 2 == 1 { &p2 } else { &p1 },
            );
            let xor_c: Vec<u8> = ciphertext(&c[i])
                .iter()
                .zip(ciphertext(&c[j]))
                .map(|(a, b)| a ^ b)
                .collect();
            let xor_p: Vec<u8> = pi.iter().zip(pj.iter()).map(|(a, b)| a ^ b).collect();
            assert_ne!(xor_c, xor_p, "messages {i} and {j} share a keystream");
        }
    }
}

#[test]
fn a_relay_may_change_hop_limit_and_nothing_else() {
    let w = world();
    let h = unicast(&w, 1);
    let payload = seal(&w, &h, b"hi");
    let mut relayed = h.clone();
    relayed.hop_limit = 3;
    assert!(w.bob.e2e.open(&relayed, &payload).is_ok());

    type Tamper = Box<dyn Fn(&mut Header)>;
    let tamperings: Vec<(&str, Tamper)> = vec![
        ("flags", Box::new(|h| h.flags = Flags::NO_BRIDGE)),
        ("packet_id", Box::new(|h| h.packet_id = PacketId([9; 16]))),
        ("created_at", Box::new(|h| h.created_at += 1)),
        ("expires_at", Box::new(|h| h.expires_at += 100)),
        (
            "payload_type",
            Box::new(|h| h.payload_type = PayloadType::File),
        ),
    ];
    for (name, tamper) in tamperings {
        let w = world();
        let h = unicast(&w, 1);
        let payload = seal(&w, &h, b"hi");
        let mut evil = h.clone();
        tamper(&mut evil);
        assert!(
            w.bob.e2e.open(&evil, &payload).is_err(),
            "changing {name} must be detected"
        );
    }
}

#[test]
fn flipping_any_byte_of_the_payload_is_detected() {
    let w = world();
    let h = unicast(&w, 1);
    let payload = seal(&w, &h, b"a message long enough to flip bytes in");
    for i in 0..payload.len() {
        let mut bad = payload.to_vec();
        bad[i] ^= 0x01;
        // Failed opens change nothing, so one receiver serves every flip.
        assert!(w.bob.e2e.open(&h, &bad).is_err(), "byte {i} flip accepted");
    }
    // ...and the genuine message is still accepted afterwards.
    assert!(w.bob.e2e.open(&h, &payload).is_ok());
}

#[test]
fn mallory_cannot_send_as_alice_by_setting_source_id() {
    let w = world();
    handshake(&w.mallory, &w.bob); // anyone may open a session with Bob
    let mut h = header(
        w.mallory.id.node_id(),
        Destination::Node(w.bob.id.node_id()),
        1,
    );
    let payload = w.mallory.e2e.seal(&h, b"pay me").unwrap();
    h.source = w.alice.id.node_id(); // the lie
    assert_eq!(
        w.bob.e2e.open(&h, &payload).unwrap_err(),
        E2eError::SourceMismatch
    );
}

#[test]
fn mallory_cannot_use_alices_session_even_knowing_its_public_id() {
    let w = world();
    handshake(&w.mallory, &w.bob);
    // Alice's session id travels in clear in her envelopes.
    let genuine = seal(&w, &unicast(&w, 1), b"x");
    let session_id = &genuine[34..50];

    // Mallory signs an envelope *as herself* but names Alice's session.
    let h = header(
        w.mallory.id.node_id(),
        Destination::Node(w.bob.id.node_id()),
        2,
    );
    let own = w.mallory.e2e.seal(&h, b"hello").unwrap();
    let mut forged = own.to_vec();
    forged[34..50].copy_from_slice(session_id);
    // The signature covers the session id, so this fails before anything else...
    assert!(w.bob.e2e.open(&h, &forged).is_err());
    // ...and Alice's session is untouched.
    assert!(w.bob.e2e.open(&unicast(&w, 1), &genuine).is_ok());
}

#[test]
fn mallory_cannot_claim_alices_key_with_her_own_signature() {
    let w = world();
    let h = unicast(&w, 1);
    let mut payload = seal(&w, &h, b"genuine").to_vec();
    payload[66..130].copy_from_slice(&w.mallory.id.sign(b"anything"));
    assert_eq!(
        w.bob.e2e.open(&h, &payload).unwrap_err(),
        E2eError::BadSignature
    );
}

#[test]
fn redirecting_a_frame_to_another_destination_fails() {
    let w = world();
    handshake(&w.alice, &w.mallory);
    let h = unicast(&w, 1);
    let payload = seal(&w, &h, b"for bob only");
    let mut evil = h.clone();
    evil.destination = Destination::Node(w.mallory.id.node_id());
    assert!(w.mallory.e2e.open(&evil, &payload).is_err());
    assert!(w.mallory.e2e.open(&h, &payload).is_err());
}

#[test]
fn replays_are_rejected_even_after_a_relay_changed_the_hop_limit() {
    let w = world();
    let h = unicast(&w, 1);
    let payload = seal(&w, &h, b"once");
    w.bob.e2e.open(&h, &payload).unwrap();
    let mut again = h.clone();
    again.hop_limit = 2;
    assert_eq!(
        w.bob.e2e.open(&again, &payload).unwrap_err(),
        E2eError::Replay
    );
}

#[test]
fn garbage_cannot_poison_the_replay_cache_or_the_ratchet() {
    let w = world();
    let h = unicast(&w, 1);
    let payload = seal(&w, &h, b"real");
    let mut junk = payload.to_vec();
    let last = junk.len() - 1;
    junk[last] ^= 0xFF;
    assert!(w.bob.e2e.open(&h, &junk).is_err());
    assert_eq!(w.bob.e2e.open(&h, &payload).unwrap().plaintext, b"real");
}

#[test]
fn expired_and_future_dated_frames_are_rejected() {
    let w = world();
    let h = unicast(&w, 1);
    let payload = seal(&w, &h, b"late");
    w.clock.advance(601);
    assert_eq!(w.bob.e2e.open(&h, &payload).unwrap_err(), E2eError::Expired);

    let w = world();
    let mut future = unicast(&w, 2);
    future.created_at = 10_000 + 10_000;
    future.expires_at = future.created_at + 600;
    let payload = seal(&w, &future, b"from the future");
    assert_eq!(
        w.bob.e2e.open(&future, &payload).unwrap_err(),
        E2eError::Expired
    );
}

#[test]
fn broadcasts_are_signed_but_not_encrypted() {
    let w = world();
    let h = header(w.alice.id.node_id(), Destination::Broadcast, 5);
    let payload = seal(&w, &h, b"hello everyone");
    assert!(payload.windows(14).any(|x| x == b"hello everyone"));
    let opened = w.bob.e2e.open(&h, &payload).unwrap();
    assert!(!opened.encrypted);
    assert_eq!(opened.sender, w.alice.id.node_id());

    let mut bad = payload.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(w.bob.e2e.open(&h, &bad).is_err());
}

#[test]
fn a_session_payload_cannot_be_passed_off_as_a_broadcast_or_vice_versa() {
    let w = world();
    let sealed = seal(&w, &unicast(&w, 1), b"x");
    let as_broadcast = header(w.alice.id.node_id(), Destination::Broadcast, 1);
    assert!(w.bob.e2e.open(&as_broadcast, &sealed).is_err());

    let bh = header(w.alice.id.node_id(), Destination::Broadcast, 2);
    let signed = seal(&w, &bh, b"x");
    assert!(w.bob.e2e.open(&unicast(&w, 2), &signed).is_err());
}

#[test]
fn cannot_send_without_a_session_or_as_someone_else() {
    let w = world();
    let h = header(
        w.alice.id.node_id(),
        Destination::Node(w.mallory.id.node_id()),
        1,
    );
    assert_eq!(
        w.alice.e2e.seal(&h, b"x").unwrap_err(),
        E2eError::NoSession(w.mallory.id.node_id())
    );
    assert_eq!(
        w.mallory.e2e.seal(&unicast(&w, 1), b"x").unwrap_err(),
        E2eError::NotOurFrame
    );
}

#[test]
fn short_and_empty_payloads_are_malformed_not_panics() {
    let w = world();
    let h = unicast(&w, 1);
    for len in [0usize, 1, 2, 65, 129] {
        assert_eq!(
            w.bob.e2e.open(&h, &vec![1u8; len]).unwrap_err(),
            E2eError::Malformed
        );
    }
}

#[test]
fn oversized_plaintext_is_refused() {
    let w = world();
    let h = unicast(&w, 1);
    let big = vec![0u8; (1 << 20) - OVERHEAD + 1];
    assert_eq!(w.alice.e2e.seal(&h, &big).unwrap_err(), E2eError::TooLarge);
    let max = vec![7u8; (1 << 20) - OVERHEAD];
    let payload = w.alice.e2e.seal(&h, &max).unwrap();
    assert_eq!(payload.len(), 1 << 20);
    assert_eq!(w.bob.e2e.open(&h, &payload).unwrap().plaintext, max);
}

// ---- forward secrecy ---------------------------------------------------------

#[test]
fn leaking_both_long_term_keys_later_does_not_reveal_recorded_traffic() {
    let w = world();
    // The attacker records everything on the wire: the Hello frames and the messages.
    let mut recorded = Vec::new();
    for i in 1..=3u8 {
        let h = unicast(&w, i);
        recorded.push((
            h.clone(),
            seal(&w, &h, format!("secret number {i}").as_bytes()),
        ));
    }
    // Later the attacker steals both identity seeds (all long-term secrets).
    let clock = Arc::new(ManualClock::new(10_000));
    let stolen_bob = E2e::new(Arc::new(Identity::from_seed(&[2; 32])), clock.clone());
    let stolen_alice = E2e::new(Arc::new(Identity::from_seed(&[1; 32])), clock);
    assert_eq!(stolen_bob.node_id(), w.bob.id.node_id());
    for (h, payload) in &recorded {
        assert!(
            stolen_bob.open(h, payload).is_err(),
            "decrypted with stolen key"
        );
        assert!(stolen_alice.open(h, payload).is_err());
    }
    // Replaying the recorded handshake to the twin only makes a *new* session.
    let (req_h, req) = {
        let a = party(1, &w.clock);
        let b = party(2, &w.clock);
        let req_h = control(&a, b.id.node_id());
        let req = a.e2e.request_hello(&req_h, &mut CounterRng(3)).unwrap();
        (req_h, req)
    };
    let reply_h = Header {
        source: w.bob.id.node_id(),
        destination: Destination::Node(w.alice.id.node_id()),
        ..req_h.clone()
    };
    let reply_h = Header {
        packet_id: fresh_packet(),
        ..reply_h
    };
    stolen_bob
        .handle_hello(&req_h, &req, &reply_h, &mut CounterRng(77))
        .unwrap();
    for (h, payload) in &recorded {
        assert!(stolen_bob.open(h, payload).is_err());
    }
}

#[test]
fn messages_may_arrive_out_of_order_but_never_twice() {
    let w = world();
    let sealed: Vec<(Header, Bytes)> = (1..=5u8)
        .map(|i| {
            let h = unicast(&w, i);
            let p = seal(&w, &h, &[i; 20]);
            (h, p)
        })
        .collect();
    for &i in &[3usize, 1, 4, 0, 2] {
        let (h, p) = &sealed[i];
        assert_eq!(
            w.bob.e2e.open(h, p).unwrap().plaintext,
            vec![i as u8 + 1; 20]
        );
    }
    for (h, p) in &sealed {
        assert_eq!(w.bob.e2e.open(h, p).unwrap_err(), E2eError::Replay);
    }
}

#[test]
fn a_counter_far_ahead_is_refused_and_does_not_burn_keys() {
    let w = world();
    let first = {
        let h = unicast(&w, 1);
        (h.clone(), seal(&w, &h, b"first"))
    };
    let mut last = None;
    for i in 0..300u16 {
        let mut h = unicast(&w, 2);
        h.packet_id = PacketId([(i % 250) as u8 + 3; 16]);
        h.packet_id.0[0] = (i >> 8) as u8;
        last = Some((h.clone(), w.alice.e2e.seal(&h, b"filler").unwrap()));
    }
    let (lh, lp) = last.unwrap();
    assert_eq!(w.bob.e2e.open(&lh, &lp).unwrap_err(), E2eError::TooFarAhead);
    // The refusal changed nothing: the first message still opens.
    assert_eq!(
        w.bob.e2e.open(&first.0, &first.1).unwrap().plaintext,
        b"first"
    );
}

#[test]
fn sessions_are_renewed_and_old_ones_expire() {
    let w = world();
    let bob = w.bob.id.node_id();
    assert!(!w.alice.e2e.needs_rekey(&bob));

    // A message sent on the first session that is still in flight during renewal.
    let mut in_flight_h = unicast(&w, 1);
    in_flight_h.expires_at = 20_000;
    let in_flight = seal(&w, &in_flight_h, b"sent on the old session");

    w.clock.advance(601);
    assert!(w.alice.e2e.needs_rekey(&bob));
    handshake(&w.alice, &w.bob);
    assert!(!w.alice.e2e.needs_rekey(&bob));

    // New traffic uses the new session...
    let mut h2 = unicast(&w, 2);
    h2.created_at = 10_601;
    h2.expires_at = 11_200;
    let p2 = w.alice.e2e.seal(&h2, b"new session").unwrap();
    assert_ne!(in_flight[34..50], p2[34..50], "a different session id");
    assert!(w.bob.e2e.open(&h2, &p2).is_ok());
    // ...and the old one still delivers what was already in flight.
    assert_eq!(
        w.bob.e2e.open(&in_flight_h, &in_flight).unwrap().plaintext,
        b"sent on the old session"
    );

    // An hour on, no session survives: keys cannot leak forever.
    w.clock.advance(3_600);
    assert!(!w.alice.e2e.has_session(&bob));
    assert_eq!(
        w.alice.e2e.seal(&h2, b"x").unwrap_err(),
        E2eError::NoSession(bob)
    );
}

#[test]
fn heavy_use_triggers_renewal() {
    let w = world();
    for i in 0..1_000u32 {
        let mut h = unicast(&w, 9);
        h.packet_id = PacketId([(i & 0xFF) as u8; 16]);
        let _ = w.alice.e2e.seal(&h, b"x").unwrap();
    }
    assert!(w.alice.e2e.needs_rekey(&w.bob.id.node_id()));
}

#[test]
fn only_the_newest_sessions_are_kept_per_peer() {
    let w = world();
    let old_h = unicast(&w, 1);
    let old = seal(&w, &old_h, b"from the very first session");
    for _ in 0..5 {
        handshake(&w.alice, &w.bob);
    }
    // 6 sessions were created; Bob keeps 4, so the first is gone.
    assert!(matches!(
        w.bob.e2e.open(&old_h, &old).unwrap_err(),
        E2eError::NoSession(_)
    ));
    let h = unicast(&w, 2);
    let fresh = seal(&w, &h, b"new");
    assert!(w.bob.e2e.open(&h, &fresh).is_ok());
}

#[test]
fn both_sides_asking_at_once_still_works() {
    let w = world();
    let (c, d) = (party(5, &w.clock), party(6, &w.clock));
    let (ch, dh) = (control(&c, d.id.node_id()), control(&d, c.id.node_id()));
    let c_req = c.e2e.request_hello(&ch, &mut CounterRng(11)).unwrap();
    let d_req = d.e2e.request_hello(&dh, &mut CounterRng(12)).unwrap();
    let (c_reply_h, d_reply_h) = (control(&c, d.id.node_id()), control(&d, c.id.node_id()));
    let c_out = c
        .e2e
        .handle_hello(&dh, &d_req, &c_reply_h, &mut CounterRng(13))
        .unwrap();
    let d_out = d
        .e2e
        .handle_hello(&ch, &c_req, &d_reply_h, &mut CounterRng(14))
        .unwrap();
    c.e2e
        .handle_hello(
            &d_reply_h,
            &d_out.reply.unwrap(),
            &d_reply_h,
            &mut CounterRng(15),
        )
        .unwrap();
    d.e2e
        .handle_hello(
            &c_reply_h,
            &c_out.reply.unwrap(),
            &c_reply_h,
            &mut CounterRng(16),
        )
        .unwrap();

    let to_d = header(c.id.node_id(), Destination::Node(d.id.node_id()), 1);
    let to_c = header(d.id.node_id(), Destination::Node(c.id.node_id()), 2);
    let m1 = c.e2e.seal(&to_d, b"c to d").unwrap();
    let m2 = d.e2e.seal(&to_c, b"d to c").unwrap();
    assert_eq!(d.e2e.open(&to_d, &m1).unwrap().plaintext, b"c to d");
    assert_eq!(c.e2e.open(&to_c, &m2).unwrap().plaintext, b"d to c");
}

// ---- attacks on the Hello itself ---------------------------------------------

fn hello_pair(w: &World) -> (Header, Vec<u8>, Header) {
    let h = control(&w.mallory, w.bob.id.node_id());
    let req = w
        .mallory
        .e2e
        .request_hello(&h, &mut CounterRng(40))
        .unwrap();
    (h, req, control(&w.bob, w.mallory.id.node_id()))
}

#[test]
fn hello_cannot_be_sent_in_someone_elses_name() {
    let w = world();
    let (mut h, req, reply_h) = hello_pair(&w);
    h.source = w.alice.id.node_id(); // Mallory claims to be Alice
    assert!(w
        .bob
        .e2e
        .handle_hello(&h, &req, &reply_h, &mut CounterRng(1))
        .is_err());
    assert!(!admit(&h, &req), "bridges refuse it too");
}

#[test]
fn hello_fields_cannot_be_swapped_after_signing() {
    let w = world();
    let (h, req, reply_h) = hello_pair(&w);
    let len = req.len();
    // Every single byte is covered by a signature or a binding check.
    for i in 0..len {
        let mut bad = req.clone();
        bad[i] ^= 0x01;
        assert!(
            w.bob
                .e2e
                .handle_hello(&h, &bad, &reply_h, &mut CounterRng(1))
                .is_err(),
            "byte {i} of a Hello can be changed"
        );
        assert!(!admit(&h, &bad), "byte {i} passes the bridge filter");
    }
}

#[test]
fn hello_replays_and_retries_are_handled() {
    let w = world();
    let (h, req, reply_h) = hello_pair(&w);
    let first = w
        .bob
        .e2e
        .handle_hello(&h, &req, &reply_h, &mut CounterRng(1))
        .unwrap();
    assert!(first.reply.is_some());
    // The very same frame again is a replay.
    assert_eq!(
        w.bob
            .e2e
            .handle_hello(&h, &req, &reply_h, &mut CounterRng(1))
            .unwrap_err(),
        E2eError::Replay
    );
    // A retry (new packet id, same offer) gets an answer but no extra session:
    // the reply carries the same responder key as before.
    let retry_h = control(&w.mallory, w.bob.id.node_id());
    let retry = w
        .mallory
        .e2e
        .request_hello(&retry_h, &mut CounterRng(41))
        .unwrap();
    let second = w
        .bob
        .e2e
        .handle_hello(
            &retry_h,
            &retry,
            &control(&w.bob, w.mallory.id.node_id()),
            &mut CounterRng(2),
        )
        .unwrap();
    let a = first.reply.unwrap();
    let b = second.reply.unwrap();
    let eph = 1 + 129;
    assert_eq!(a[eph..eph + 32], b[eph..eph + 32], "same responder key");
}

#[test]
fn unsolicited_and_mismatched_replies_are_refused() {
    let w = world();
    let (c, d) = (party(5, &w.clock), party(6, &w.clock));
    let ch = control(&c, d.id.node_id());
    let req = c.e2e.request_hello(&ch, &mut CounterRng(11)).unwrap();
    let reply_h = control(&d, c.id.node_id());
    let reply = d
        .e2e
        .handle_hello(&ch, &req, &reply_h, &mut CounterRng(12))
        .unwrap()
        .reply
        .unwrap();

    // A third party that never asked cannot use a reply meant for c.
    let e = party(7, &w.clock);
    assert_eq!(
        e.e2e
            .handle_hello(&reply_h, &reply, &reply_h, &mut CounterRng(1))
            .unwrap_err(),
        E2eError::NotForUs
    );

    // A reply that answers a *different* offer (same identity as c, other key)
    // does not match c's pending offer.
    let c_twin = party(5, &w.clock);
    let twin_h = control(&c_twin, d.id.node_id());
    let twin_req = c_twin
        .e2e
        .request_hello(&twin_h, &mut CounterRng(200))
        .unwrap();
    let twin_reply_h = control(&d, c.id.node_id());
    let twin_reply = d
        .e2e
        .handle_hello(&twin_h, &twin_req, &twin_reply_h, &mut CounterRng(13))
        .unwrap()
        .reply
        .unwrap();
    assert_eq!(
        c.e2e
            .handle_hello(
                &twin_reply_h,
                &twin_reply,
                &twin_reply_h,
                &mut CounterRng(1)
            )
            .unwrap_err(),
        E2eError::NoPendingOffer
    );

    // The genuine reply is accepted once, then it is a replay.
    assert!(c
        .e2e
        .handle_hello(&reply_h, &reply, &reply_h, &mut CounterRng(1))
        .is_ok());
    assert!(c
        .e2e
        .handle_hello(&reply_h, &reply, &reply_h, &mut CounterRng(1))
        .is_err());
    assert!(c.e2e.has_session(&d.id.node_id()));
}

#[test]
fn a_low_order_ephemeral_key_is_refused() {
    // Mallory signs a perfectly valid Hello whose ephemeral key is a point of
    // small order (u = 1). Any Diffie-Hellman with it is predictable.
    let w = world();
    let h = control(&w.mallory, w.bob.id.node_id());
    let mut canon_header = h.clone();
    canon_header.hop_limit = 0;
    let canon = encode(&Frame {
        header: canon_header,
        payload: Bytes::new(),
    })
    .unwrap();
    let mut eph = [0u8; 32];
    eph[0] = 1;
    let echo = [0u8; 32];
    // A well-formed ML-KEM key, taken from one of Mallory's own real hellos.
    let real = w.mallory.e2e.request_hello(&h, &mut CounterRng(7)).unwrap();
    let pq = real[real.len() - 1184..].to_vec();
    let mut msg = b"eyabt-e2e-hello-v1".to_vec();
    msg.extend_from_slice(&canon);
    msg.push(HELLO_REQUEST);
    msg.extend_from_slice(&eph);
    msg.extend_from_slice(&echo);
    msg.extend_from_slice(&pq);
    let sig = w.mallory.id.sign(&msg);

    let mut payload = vec![HELLO_REQUEST];
    payload.extend_from_slice(&w.mallory.e2e.announcement());
    payload.extend_from_slice(&eph);
    payload.extend_from_slice(&echo);
    payload.extend_from_slice(&sig);
    payload.extend_from_slice(&pq);

    let reply_h = control(&w.bob, w.mallory.id.node_id());
    assert_eq!(
        w.bob
            .e2e
            .handle_hello(&h, &payload, &reply_h, &mut CounterRng(1))
            .unwrap_err(),
        E2eError::WeakKey
    );
}

#[test]
fn announcements_cannot_be_forged() {
    let w = world();
    let good = w.bob.e2e.announcement();
    let mut swapped = good.clone();
    swapped[33..65].copy_from_slice(&[0x42; 32]);
    assert_eq!(
        KeyAnnouncement::parse(&swapped).unwrap_err(),
        E2eError::BadSignature
    );
    assert!(KeyAnnouncement::parse(&good[..good.len() - 1]).is_err());
    let mut longer = good.clone();
    longer.push(0);
    assert!(KeyAnnouncement::parse(&longer).is_err());
    let mut v2 = good.clone();
    v2[0] = 2;
    assert!(KeyAnnouncement::parse(&v2).is_err());
    assert_eq!(
        KeyAnnouncement::parse(&good).unwrap().node,
        w.bob.id.node_id()
    );
    let _ = HELLO_REPLY;
}

// ---- fuzzing -------------------------------------------------------------

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn random_input_never_panics_and_is_never_accepted() {
    let w = world();
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let h = unicast(&w, 1);
    let bh = header(w.alice.id.node_id(), Destination::Broadcast, 2);
    let ch = control(&w.alice, w.bob.id.node_id());
    let reply_h = control(&w.bob, w.alice.id.node_id());
    for i in 0..20_000 {
        let len = (rng.next() % 400) as usize;
        let mut payload = rng.bytes(len);
        if i % 2 == 0 && payload.len() >= 2 {
            payload[0] = 1;
            payload[1] = (rng.next() % 4) as u8;
        }
        for header in [&h, &bh] {
            assert!(w.bob.e2e.open(header, &payload).is_err());
            assert!(verify_envelope(header, &payload).is_err());
            assert!(!admit(header, &payload));
        }
        assert!(KeyAnnouncement::parse(&payload).is_err());
        // Hello-shaped garbage of exactly the right length.
        let mut hello = rng.bytes(1 + 129 + 32 + 32 + 64);
        hello[0] = 1 + (rng.next() % 2) as u8;
        assert!(w
            .bob
            .e2e
            .handle_hello(&ch, &hello, &reply_h, &mut CounterRng(1))
            .is_err());
        assert!(!admit(&ch, &hello));
    }
}

#[test]
fn random_mutations_of_a_valid_payload_are_never_accepted() {
    let mut rng = XorShift(0xDEAD_BEEF_CAFE_F00D);
    let w = world();
    let h = unicast(&w, 1);
    let good = seal(&w, &h, b"the one genuine message");
    for _ in 0..3_000 {
        let mut bad = good.to_vec();
        for _ in 0..(1 + rng.next() % 4) {
            let i = (rng.next() as usize) % bad.len();
            bad[i] ^= 1 << (rng.next() % 8);
        }
        if bad == good.as_ref() {
            continue;
        }
        assert!(w.bob.e2e.open(&h, &bad).is_err());
    }
    assert!(
        w.bob.e2e.open(&h, &good).is_ok(),
        "ratchet untouched by junk"
    );
}

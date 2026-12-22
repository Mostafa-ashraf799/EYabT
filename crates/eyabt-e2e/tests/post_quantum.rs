// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The hybrid (X25519 + ML-KEM-768) part of the session handshake.

use bytes::Bytes;
use eyabt_core::{Identity, ManualClock, Rng};
use eyabt_e2e::{E2e, E2eError, HELLO_REPLY, HELLO_REQUEST};
use eyabt_proto::{encode, Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType};
use std::sync::Arc;

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;

/// Fills the first `fixed_calls` requests with fixed bytes, then `later` bytes.
struct ScriptRng {
    calls: usize,
    fixed_calls: usize,
    fixed: u8,
    later: u8,
}
impl Rng for ScriptRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let v = if self.calls < self.fixed_calls {
            self.fixed
        } else {
            self.later
        };
        self.calls += 1;
        for (i, b) in dest.iter_mut().enumerate() {
            *b = v.wrapping_add(i as u8).max(1);
        }
    }
}

struct Party {
    id: Arc<Identity>,
    e2e: E2e,
}

fn party(n: u8, clock: &Arc<ManualClock>) -> Party {
    let id = Arc::new(Identity::from_seed(&[n; 32]));
    Party {
        e2e: E2e::new(id.clone(), clock.clone()),
        id,
    }
}

fn hdr(kind: PayloadType, from: NodeId, to: NodeId, packet: u8) -> Header {
    Header {
        payload_type: kind,
        flags: Flags::NONE,
        hop_limit: 8,
        destination: Destination::Node(to),
        packet_id: PacketId([packet; 16]),
        source: from,
        created_at: 10_000,
        expires_at: 10_600,
    }
}

struct Exchange {
    request: Vec<u8>,
    reply: Vec<u8>,
    req_h: Header,
    alice: Party,
    bob: Party,
}

/// Alice asks, Bob answers (his randomness after the first draw is `bob_later`),
/// Alice completes. Everything else is identical between calls.
fn exchange(bob_later: u8) -> Exchange {
    let clock = Arc::new(ManualClock::new(10_000));
    let (alice, bob) = (party(1, &clock), party(2, &clock));
    let (a, b) = (alice.id.node_id(), bob.id.node_id());
    let mut ra = ScriptRng {
        calls: 0,
        fixed_calls: 99,
        fixed: 5,
        later: 5,
    };
    let req_h = hdr(PayloadType::Control, a, b, 1);
    let request = alice.e2e.request_hello(&req_h, &mut ra).unwrap();
    let reply_h = hdr(PayloadType::Control, b, a, 2);
    // Bob's first draw (his X25519 ephemeral) is fixed; the ML-KEM draw varies.
    let mut rb = ScriptRng {
        calls: 0,
        fixed_calls: 1,
        fixed: 9,
        later: bob_later,
    };
    let out = bob
        .e2e
        .handle_hello(&req_h, &request, &reply_h, &mut rb)
        .unwrap();
    let reply = out.reply.unwrap();
    alice
        .e2e
        .handle_hello(
            &reply_h,
            &reply,
            &hdr(PayloadType::Control, a, b, 3),
            &mut ra,
        )
        .unwrap();
    Exchange {
        request,
        reply,
        req_h,
        alice,
        bob,
    }
}

fn bob_to_alice(x: &Exchange, text: &[u8]) -> (Header, Bytes) {
    let h = hdr(
        PayloadType::Message,
        x.bob.id.node_id(),
        x.alice.id.node_id(),
        7,
    );
    (h.clone(), x.bob.e2e.seal(&h, text).unwrap())
}

#[test]
fn hellos_carry_the_ml_kem_key_and_ciphertext() {
    let x = exchange(3);
    assert_eq!(x.request.len(), 258 + EK_LEN);
    assert_eq!(x.reply.len(), 258 + CT_LEN);
    assert_eq!(x.request[0], HELLO_REQUEST);
    assert_eq!(x.reply[0], HELLO_REPLY);
}

#[test]
fn the_ml_kem_secret_is_mixed_into_the_session_key() {
    // Same identities, same X25519 ephemerals on both sides, same headers. Only
    // Bob's ML-KEM encapsulation randomness differs. If the KEM secret did not
    // feed the key, the two sessions would be identical.
    let a = exchange(3);
    let b = exchange(3);
    let c = exchange(40);
    let (h, payload) = bob_to_alice(&a, b"hybrid");
    assert_eq!(
        b.alice.e2e.open(&h, &payload).unwrap().plaintext,
        b"hybrid",
        "identical inputs give the identical session"
    );
    // The session id itself comes from the root key, so it differs too.
    assert!(
        matches!(
            c.alice.e2e.open(&h, &payload),
            Err(E2eError::NoSession(_) | E2eError::Decrypt)
        ),
        "a different ML-KEM secret must give an unrelated session"
    );
}

fn signed_request(from: &Party, to: NodeId, eph: [u8; 32], pq: &[u8]) -> (Header, Vec<u8>) {
    let h = hdr(PayloadType::Control, from.id.node_id(), to, 9);
    let mut canon_h = h.clone();
    canon_h.hop_limit = 0;
    let canon = encode(&Frame {
        header: canon_h,
        payload: Bytes::new(),
    })
    .unwrap();
    let mut msg = b"eyabt-e2e-hello-v1".to_vec();
    msg.extend_from_slice(&canon);
    msg.push(HELLO_REQUEST);
    msg.extend_from_slice(&eph);
    msg.extend_from_slice(&[0u8; 32]);
    msg.extend_from_slice(pq);
    let sig = from.id.sign(&msg);
    let mut payload = vec![HELLO_REQUEST];
    payload.extend_from_slice(&from.e2e.announcement());
    payload.extend_from_slice(&eph);
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&sig);
    payload.extend_from_slice(pq);
    (h, payload)
}

#[test]
fn a_signed_hello_with_a_malformed_ml_kem_key_is_refused() {
    let clock = Arc::new(ManualClock::new(10_000));
    let (bob, mallory) = (party(2, &clock), party(3, &clock));
    // All 0xFF is not a valid encoded key (coefficients are out of range).
    let (h, payload) = signed_request(&mallory, bob.id.node_id(), [7u8; 32], &[0xFF; EK_LEN]);
    let reply_h = hdr(
        PayloadType::Control,
        bob.id.node_id(),
        mallory.id.node_id(),
        4,
    );
    let mut rng = ScriptRng {
        calls: 0,
        fixed_calls: 0,
        fixed: 1,
        later: 2,
    };
    assert_eq!(
        bob.e2e
            .handle_hello(&h, &payload, &reply_h, &mut rng)
            .unwrap_err(),
        E2eError::Malformed
    );
    assert!(!bob.e2e.has_session(&mallory.id.node_id()));
}

#[test]
fn wrong_sized_post_quantum_fields_are_malformed() {
    let x = exchange(3);
    let reply_h = hdr(
        PayloadType::Control,
        x.bob.id.node_id(),
        x.alice.id.node_id(),
        5,
    );
    let mut rng = ScriptRng {
        calls: 0,
        fixed_calls: 0,
        fixed: 1,
        later: 2,
    };
    for cut in [1usize, 32, EK_LEN] {
        let short = &x.request[..x.request.len() - cut];
        assert_eq!(
            x.bob
                .e2e
                .handle_hello(&x.req_h, short, &reply_h, &mut rng)
                .unwrap_err(),
            E2eError::Malformed
        );
    }
    let mut long = x.request.clone();
    long.push(0);
    assert_eq!(
        x.bob
            .e2e
            .handle_hello(&x.req_h, &long, &reply_h, &mut rng)
            .unwrap_err(),
        E2eError::Malformed
    );
}

#[test]
fn tampering_with_the_ciphertext_is_caught_by_the_signature() {
    let clock = Arc::new(ManualClock::new(10_000));
    let (alice, bob) = (party(1, &clock), party(2, &clock));
    let (a, b) = (alice.id.node_id(), bob.id.node_id());
    let mut ra = ScriptRng {
        calls: 0,
        fixed_calls: 99,
        fixed: 5,
        later: 5,
    };
    let req_h = hdr(PayloadType::Control, a, b, 1);
    let request = alice.e2e.request_hello(&req_h, &mut ra).unwrap();
    let reply_h = hdr(PayloadType::Control, b, a, 2);
    let mut rb = ScriptRng {
        calls: 0,
        fixed_calls: 0,
        fixed: 1,
        later: 8,
    };
    let reply = bob
        .e2e
        .handle_hello(&req_h, &request, &reply_h, &mut rb)
        .unwrap()
        .reply
        .unwrap();
    let mut bad = reply.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let out_h = hdr(PayloadType::Control, a, b, 3);
    assert_eq!(
        alice
            .e2e
            .handle_hello(&reply_h, &bad, &out_h, &mut ra)
            .unwrap_err(),
        E2eError::BadSignature
    );
    // The failed attempt changed nothing: the genuine reply still completes it.
    assert!(!alice.e2e.has_session(&b));
    alice
        .e2e
        .handle_hello(&reply_h, &reply, &out_h, &mut ra)
        .unwrap();
    assert!(alice.e2e.has_session(&b));
}

#[test]
fn a_retried_request_gets_the_same_ml_kem_ciphertext() {
    // The initiator retries (new packet id, same offer). The responder must not
    // encapsulate again, or the two sides would end up with different keys.
    let clock = Arc::new(ManualClock::new(10_000));
    let (alice, bob) = (party(1, &clock), party(2, &clock));
    let (a, b) = (alice.id.node_id(), bob.id.node_id());
    let mut ra = ScriptRng {
        calls: 0,
        fixed_calls: 99,
        fixed: 5,
        later: 5,
    };
    let h1 = hdr(PayloadType::Control, a, b, 1);
    let h2 = hdr(PayloadType::Control, a, b, 2);
    let r1 = alice.e2e.request_hello(&h1, &mut ra).unwrap();
    let r2 = alice.e2e.request_hello(&h2, &mut ra).unwrap();
    assert_eq!(r1[r1.len() - EK_LEN..], r2[r2.len() - EK_LEN..]);
    let reply_h = hdr(PayloadType::Control, b, a, 3);
    let mut rb = ScriptRng {
        calls: 0,
        fixed_calls: 0,
        fixed: 1,
        later: 6,
    };
    let p1 = bob.e2e.handle_hello(&h1, &r1, &reply_h, &mut rb).unwrap();
    let mut rb2 = ScriptRng {
        calls: 0,
        fixed_calls: 0,
        fixed: 1,
        later: 99,
    };
    let reply_h2 = hdr(PayloadType::Control, b, a, 4);
    let p2 = bob.e2e.handle_hello(&h2, &r2, &reply_h2, &mut rb2).unwrap();
    let (x1, x2) = (p1.reply.unwrap(), p2.reply.unwrap());
    assert_eq!(x1[x1.len() - CT_LEN..], x2[x2.len() - CT_LEN..]);
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use bytes::Bytes;
use eyabt_core::{Identity, ManualClock};
use eyabt_proto::NodeId;
use eyabt_secure::{Role, SecureConfig, SecureError, SecureLink, MAX_FRAME_LEN};
use eyabt_transport::{LinkCaps, MemoryLink, Transport, TransportError};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, MlKem768, Seed};
use snow::TransportState;
use std::sync::{Arc, Mutex};

const PARAMS: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";

/// A link wrapper that records everything sent (the "wire") and can corrupt one send.
struct Tap {
    inner: MemoryLink,
    wire: Arc<Mutex<Vec<Bytes>>>,
    tamper_at: Option<usize>,
}

impl Transport for Tap {
    fn caps(&self) -> LinkCaps {
        self.inner.caps()
    }

    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        let mut wire = self.wire.lock().unwrap();
        let out = if self.tamper_at == Some(wire.len()) {
            let mut v = frame.to_vec();
            let mid = v.len() / 2;
            v[mid] ^= 0x01;
            Bytes::from(v)
        } else {
            frame
        };
        wire.push(out.clone());
        self.inner.send(out)
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        self.inner.try_recv()
    }

    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
}

fn identity(n: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&[n; 32]))
}

struct Pair {
    a: SecureLink,
    b: SecureLink,
    a_id: NodeId,
    b_id: NodeId,
    clock: Arc<ManualClock>,
    /// Everything A put on the wire.
    wire_a: Arc<Mutex<Vec<Bytes>>>,
    got_a: Vec<Bytes>,
    got_b: Vec<Bytes>,
}

impl Pair {
    fn new(cfg_a: SecureConfig, cfg_b: SecureConfig, tamper_a: Option<usize>) -> Self {
        let clock = Arc::new(ManualClock::new(1_000));
        let (ia, ib) = MemoryLink::pair();
        let wire_a = Arc::new(Mutex::new(Vec::new()));
        let tap = Tap {
            inner: ia,
            wire: wire_a.clone(),
            tamper_at: tamper_a,
        };
        let (id_a, id_b) = (identity(1), identity(2));
        let a = SecureLink::new(
            Box::new(tap),
            Role::Initiator,
            id_a.clone(),
            clock.clone(),
            cfg_a,
        )
        .unwrap();
        let b = SecureLink::new(
            Box::new(ib),
            Role::Responder,
            id_b.clone(),
            clock.clone(),
            cfg_b,
        )
        .unwrap();
        Self {
            a,
            b,
            a_id: id_a.node_id(),
            b_id: id_b.node_id(),
            clock,
            wire_a,
            got_a: Vec::new(),
            got_b: Vec::new(),
        }
    }

    fn open() -> Self {
        Self::new(SecureConfig::any_peer(), SecureConfig::any_peer(), None)
    }

    /// Poll both ends a few times, collecting delivered frames.
    fn run(&mut self) {
        for _ in 0..8 {
            drain(&self.a, &mut self.got_a);
            drain(&self.b, &mut self.got_b);
        }
    }
}

fn drain(link: &SecureLink, out: &mut Vec<Bytes>) {
    while let Ok(Some(frame)) = link.try_recv() {
        out.push(frame);
    }
}

fn pattern(len: usize) -> Bytes {
    Bytes::from((0..len).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
}

#[test]
fn both_ends_authenticate_each_other() {
    let mut p = Pair::open();
    assert!(!p.a.is_ready() && !p.b.is_ready());
    p.run();
    assert!(p.a.is_established() && p.b.is_established());
    assert!(p.a.is_ready() && p.b.is_ready());
    assert_eq!(p.a.peer(), Some(p.b_id));
    assert_eq!(p.b.peer(), Some(p.a_id));
    assert_eq!(p.a.failure(), None);
}

#[test]
fn frames_flow_both_ways_in_order_including_large_ones() {
    let mut p = Pair::open();
    p.run();
    let big = pattern(1_500_000);
    p.a.send(Bytes::from_static(b"first")).unwrap();
    p.a.send(big.clone()).unwrap();
    p.a.send(Bytes::from_static(b"last")).unwrap();
    p.b.send(Bytes::from_static(b"reply")).unwrap();
    p.run();
    assert_eq!(p.got_b.len(), 3);
    assert_eq!(p.got_b[0].as_ref(), b"first");
    assert_eq!(p.got_b[1], big);
    assert_eq!(p.got_b[2].as_ref(), b"last");
    assert_eq!(p.got_a.len(), 1);
    assert_eq!(p.got_a[0].as_ref(), b"reply");
}

#[test]
fn a_frame_of_the_maximum_size_roundtrips() {
    let mut p = Pair::open();
    p.run();
    let max = pattern(MAX_FRAME_LEN);
    p.a.send(max.clone()).unwrap();
    p.run();
    assert_eq!(p.got_b, vec![max]);
}

#[test]
fn rejects_empty_and_oversized_frames() {
    let mut p = Pair::open();
    p.run();
    assert!(matches!(
        p.a.send(Bytes::new()),
        Err(TransportError::TooLarge { .. })
    ));
    assert!(matches!(
        p.a.send(pattern(MAX_FRAME_LEN + 1)),
        Err(TransportError::TooLarge { .. })
    ));
    assert!(p.a.is_ready(), "a refused frame does not break the link");
}

#[test]
fn nothing_readable_crosses_the_wire() {
    let mut p = Pair::open();
    p.run();
    let secret: &[u8] = b"TOP-SECRET-PAYLOAD-THAT-MUST-NOT-LEAK";
    p.a.send(Bytes::copy_from_slice(secret)).unwrap();
    p.run();
    assert_eq!(p.got_b.len(), 1);

    let a_public = identity(1).public_key();
    let wire = p.wire_a.lock().unwrap();
    assert!(wire.len() >= 4, "handshake + auth + data were sent");
    for record in wire.iter() {
        let hay = record.as_ref();
        assert!(!contains(hay, secret), "payload visible on the wire");
        assert!(
            !contains(hay, &a_public),
            "identity key visible on the wire"
        );
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_tampered_data_record_kills_the_link_and_delivers_nothing() {
    // A's sends: 0 = handshake msg1, 1 = msg3, 2 = identity proof, 3 = first data record.
    let mut p = Pair::new(SecureConfig::any_peer(), SecureConfig::any_peer(), Some(3));
    p.run();
    assert!(p.b.is_established());
    p.a.send(Bytes::from_static(b"important")).unwrap();
    p.run();
    assert!(p.got_b.is_empty());
    assert_eq!(p.b.failure(), Some(SecureError::Crypto));
    assert!(!p.b.is_open());
    assert_eq!(p.b.try_recv().unwrap_err(), TransportError::Closed);
}

#[test]
fn a_tampered_handshake_never_establishes() {
    let mut p = Pair::new(SecureConfig::any_peer(), SecureConfig::any_peer(), Some(0));
    p.run();
    assert!(!p.a.is_established() && !p.b.is_established());
    assert!(p.a.failure().is_some() || p.b.failure().is_some());
    assert_eq!(p.a.peer(), None);
    assert_eq!(p.b.peer(), None);
}

#[test]
fn pinning_the_wrong_peer_is_refused() {
    let wrong = NodeId([9; 32]);
    let mut p = Pair::new(SecureConfig::any_peer(), SecureConfig::pinned(wrong), None);
    p.run();
    assert_eq!(
        p.b.failure(),
        Some(SecureError::PeerNotAllowed(p.a_id)),
        "B must refuse A"
    );
    assert!(!p.b.is_ready());
    assert_eq!(p.b.peer(), None);
    assert!(p.b.send(Bytes::from_static(b"x")).is_err());
}

#[test]
fn pinning_the_right_peer_works() {
    let a_id = identity(1).node_id();
    let b_id = identity(2).node_id();
    let mut p = Pair::new(SecureConfig::pinned(b_id), SecureConfig::pinned(a_id), None);
    p.run();
    assert!(p.a.is_ready() && p.b.is_ready());
}

#[test]
fn send_before_the_handshake_is_not_ready() {
    let p = Pair::open();
    assert_eq!(
        p.a.send(Bytes::from_static(b"x")).unwrap_err(),
        TransportError::NotReady
    );
    assert_eq!(
        p.b.send(Bytes::from_static(b"x")).unwrap_err(),
        TransportError::NotReady
    );
}

#[test]
fn a_silent_peer_times_out() {
    let p = Pair::open();
    // Only A is ever polled; B never answers.
    p.clock.advance(11);
    assert!(!p.a.is_open());
    assert_eq!(p.a.try_recv().unwrap_err(), TransportError::Closed);
    assert_eq!(p.a.failure(), Some(SecureError::HandshakeTimeout));
    assert!(p.a.send(Bytes::from_static(b"x")).is_err());
}

#[test]
fn an_established_link_does_not_time_out() {
    let mut p = Pair::open();
    p.run();
    p.clock.advance(100_000);
    assert!(p.a.is_open() && p.b.is_open());
    p.a.send(Bytes::from_static(b"still here")).unwrap();
    p.run();
    assert_eq!(p.got_b.len(), 1);
}

#[test]
fn rekeying_keeps_a_long_conversation_working() {
    let cfg = SecureConfig {
        rekey_interval: 4,
        ..SecureConfig::any_peer()
    };
    let mut p = Pair::new(cfg.clone(), cfg, None);
    p.run();
    for i in 0..60u8 {
        p.a.send(Bytes::from(vec![i; 100])).unwrap();
        p.b.send(Bytes::from(vec![i; 50])).unwrap();
    }
    p.run();
    assert_eq!(p.got_b.len(), 60);
    assert_eq!(p.got_a.len(), 60);
    for (i, f) in p.got_b.iter().enumerate() {
        assert_eq!(f.as_ref(), vec![i as u8; 100].as_slice());
    }
    assert_eq!(p.a.failure(), None);
    assert_eq!(p.b.failure(), None);
}

#[test]
fn mismatched_rekey_settings_break_the_link() {
    let a = SecureConfig {
        rekey_interval: 4,
        ..SecureConfig::any_peer()
    };
    let b = SecureConfig {
        rekey_interval: 5,
        ..SecureConfig::any_peer()
    };
    let mut p = Pair::new(a, b, None);
    p.run();
    for i in 0..10u8 {
        p.a.send(Bytes::from(vec![i; 10])).unwrap();
    }
    p.run();
    assert!(p.got_b.len() < 10);
    assert_eq!(p.b.failure(), Some(SecureError::Crypto));
}

#[test]
fn losing_the_underlying_link_closes_the_secure_link() {
    let clock = Arc::new(ManualClock::new(0));
    let (ia, ib) = MemoryLink::pair();
    let handle = ia.clone();
    let a = SecureLink::new(
        Box::new(ia),
        Role::Initiator,
        identity(1),
        clock.clone(),
        SecureConfig::any_peer(),
    )
    .unwrap();
    let b = SecureLink::new(
        Box::new(ib),
        Role::Responder,
        identity(2),
        clock,
        SecureConfig::any_peer(),
    )
    .unwrap();
    for _ in 0..6 {
        let _ = a.try_recv();
        let _ = b.try_recv();
    }
    assert!(a.is_ready() && b.is_ready());

    handle.set_connected(false);
    assert!(!a.is_open());
    assert_eq!(b.try_recv().unwrap_err(), TransportError::Closed);
    assert_eq!(b.failure(), Some(SecureError::LinkClosed));
    assert!(b.send(Bytes::from_static(b"x")).is_err());
}

// ---- a hostile peer, speaking raw Noise -------------------------------------

fn auth_message(hash: &[u8], role: u8) -> Vec<u8> {
    let mut m = b"eyabt-link-auth-v1".to_vec();
    m.extend_from_slice(hash);
    m.push(role);
    m
}

fn proof(id: &Identity, hash: &[u8], role: u8) -> Vec<u8> {
    let mut rec = vec![1u8];
    rec.extend_from_slice(&id.public_key());
    rec.extend_from_slice(&id.sign(&auth_message(hash, role)));
    rec
}

/// Complete the Noise_XX handshake against `victim` by hand. Returns the raw
/// transport state and the handshake hash.
fn raw_handshake(link: &MemoryLink, victim: &SecureLink) -> (TransportState, Vec<u8>) {
    let builder = snow::Builder::new(PARAMS.parse().unwrap());
    let keypair = builder.generate_keypair().unwrap();
    let mut hs = builder
        .local_private_key(&keypair.private)
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 65_535];

    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from([9u8; 64]));
    let ek = dk.encapsulation_key().to_bytes();
    let n = hs.write_message(&ek, &mut buf).unwrap();
    link.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
    let _ = victim.try_recv(); // victim reads msg1, answers with msg2
    let msg2 = link.try_recv().unwrap().expect("victim sent msg2");
    let len = hs.read_message(&msg2, &mut buf).unwrap();
    let ct: [u8; 1088] = buf[..len].try_into().unwrap();
    let ss: [u8; 32] = dk.decapsulate(&ct.into()).into();
    hs.set_psk(3, &ss).unwrap();
    let n = hs.write_message(&[], &mut buf).unwrap();
    link.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
    let hash = hs.get_handshake_hash().to_vec();
    let transport = hs.into_transport_mode().unwrap();
    let _ = victim.try_recv(); // victim reads msg3, sends its identity proof
    (transport, hash)
}

fn raw_send(link: &MemoryLink, transport: &mut TransportState, plain: &[u8]) {
    let mut buf = vec![0u8; plain.len() + 16];
    let n = transport.write_message(plain, &mut buf).unwrap();
    link.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
}

fn victim() -> (MemoryLink, SecureLink) {
    let (raw, theirs) = MemoryLink::pair();
    let link = SecureLink::new(
        Box::new(theirs),
        Role::Responder,
        identity(2),
        Arc::new(ManualClock::new(0)),
        SecureConfig::any_peer(),
    )
    .unwrap();
    (raw, link)
}

#[test]
fn a_correct_hand_made_proof_is_accepted_and_data_flows() {
    let (raw, link) = victim();
    let (mut ts, hash) = raw_handshake(&raw, &link);
    let attacker_free_identity = Identity::from_seed(&[5; 32]);

    raw_send(&raw, &mut ts, &proof(&attacker_free_identity, &hash, 0));
    let _ = link.try_recv();
    assert_eq!(link.peer(), Some(attacker_free_identity.node_id()));
    assert!(link.is_ready());

    // Wire format of a data record: [2, last_flag, bytes...]
    raw_send(&raw, &mut ts, &[2, 0, b'h', b'e']);
    raw_send(&raw, &mut ts, &[2, 1, b'y']);
    assert_eq!(link.try_recv().unwrap().unwrap().as_ref(), b"hey");
}

#[test]
fn data_before_identity_proof_is_a_violation() {
    let (raw, link) = victim();
    let (mut ts, _hash) = raw_handshake(&raw, &link);
    raw_send(&raw, &mut ts, &[2, 1, b'x']);
    let _ = link.try_recv();
    assert!(matches!(link.failure(), Some(SecureError::Protocol(_))));
    assert_eq!(link.peer(), None);
}

#[test]
fn a_proof_with_a_bad_signature_is_refused() {
    let (raw, link) = victim();
    let (mut ts, _hash) = raw_handshake(&raw, &link);
    let mut rec = vec![1u8];
    rec.extend_from_slice(&Identity::from_seed(&[5; 32]).public_key());
    rec.extend_from_slice(&[0u8; 64]);
    raw_send(&raw, &mut ts, &rec);
    let _ = link.try_recv();
    assert_eq!(link.failure(), Some(SecureError::BadIdentityProof));
}

#[test]
fn a_proof_for_another_session_cannot_be_replayed() {
    let (raw, link) = victim();
    let (mut ts, _hash) = raw_handshake(&raw, &link);
    let id = Identity::from_seed(&[5; 32]);
    // Signed over a different session's handshake hash.
    raw_send(&raw, &mut ts, &proof(&id, &[0xAB; 32], 0));
    let _ = link.try_recv();
    assert_eq!(link.failure(), Some(SecureError::BadIdentityProof));
}

#[test]
fn a_proof_made_for_the_other_role_cannot_be_reflected() {
    let (raw, link) = victim();
    let (mut ts, hash) = raw_handshake(&raw, &link);
    let id = Identity::from_seed(&[5; 32]);
    // Signed with the responder's role tag, the way the victim itself signs.
    raw_send(&raw, &mut ts, &proof(&id, &hash, 1));
    let _ = link.try_recv();
    assert_eq!(link.failure(), Some(SecureError::BadIdentityProof));
}

#[test]
fn bad_chunk_flag_extra_proof_and_oversize_are_violations() {
    // Bad flag.
    let (raw, link) = victim();
    let (mut ts, hash) = raw_handshake(&raw, &link);
    let id = Identity::from_seed(&[5; 32]);
    raw_send(&raw, &mut ts, &proof(&id, &hash, 0));
    raw_send(&raw, &mut ts, &[2, 7, b'x']);
    let _ = link.try_recv();
    assert!(matches!(link.failure(), Some(SecureError::Protocol(_))));

    // A second identity proof after establishment.
    let (raw, link) = victim();
    let (mut ts, hash) = raw_handshake(&raw, &link);
    raw_send(&raw, &mut ts, &proof(&id, &hash, 0));
    raw_send(&raw, &mut ts, &proof(&id, &hash, 0));
    let _ = link.try_recv();
    assert!(matches!(link.failure(), Some(SecureError::Protocol(_))));

    // Chunks that never end: reassembly must be capped.
    let (raw, link) = victim();
    let (mut ts, hash) = raw_handshake(&raw, &link);
    raw_send(&raw, &mut ts, &proof(&id, &hash, 0));
    let mut chunk = vec![2u8, 0u8];
    chunk.extend_from_slice(&[7u8; 65_000]);
    for _ in 0..40 {
        raw_send(&raw, &mut ts, &chunk);
    }
    let _ = link.try_recv();
    assert_eq!(link.failure(), Some(SecureError::TooLarge));
}

#[test]
fn garbage_instead_of_a_handshake_fails_cleanly() {
    let (raw, link) = victim();
    raw.send(Bytes::from_static(b"definitely not noise"))
        .unwrap();
    let _ = link.try_recv();
    assert_eq!(link.failure(), Some(SecureError::Handshake));
    assert!(!link.is_open());
}

#[test]
fn an_initiator_pinned_to_someone_else_never_reveals_its_identity() {
    // A expects identity 9 but meets identity 2. A must refuse *before* sending
    // its own identity proof: on the wire it only ever sent the two handshake
    // messages.
    let mut p = Pair::new(
        SecureConfig::pinned(NodeId([9; 32])),
        SecureConfig::any_peer(),
        None,
    );
    p.run();
    assert_eq!(
        p.a.failure(),
        Some(SecureError::PeerNotAllowed(p.b_id)),
        "A must refuse B"
    );
    let wire = p.wire_a.lock().unwrap();
    assert_eq!(
        wire.len(),
        2,
        "no identity proof may be sent to a wrong peer"
    );
    let a_public = identity(1).public_key();
    assert!(wire.iter().all(|r| !contains(r, &a_public)));
}

#[test]
fn a_slow_reader_gets_every_frame_in_order_without_loss() {
    let mut p = Pair::open();
    p.run();
    // 24 MiB queued while B reads nothing: B's buffer is capped, the rest waits
    // in the link, and nothing is lost or reordered.
    for i in 0..24u8 {
        p.a.send(Bytes::from(vec![i; 1 << 20])).unwrap();
    }
    p.run();
    assert_eq!(p.got_b.len(), 24);
    for (i, f) in p.got_b.iter().enumerate() {
        assert_eq!(f.len(), 1 << 20);
        assert!(f.iter().all(|b| *b == i as u8));
    }
}

// ---- post-quantum part of the handshake -------------------------------------

fn responder() -> (MemoryLink, SecureLink) {
    victim()
}

#[test]
fn a_classical_only_hello_is_rejected() {
    // A peer speaking Noise without the ML-KEM key in message 1 gets nowhere.
    let (raw, link) = responder();
    let builder = snow::Builder::new(PARAMS.parse().unwrap());
    let keypair = builder.generate_keypair().unwrap();
    let mut hs = builder
        .local_private_key(&keypair.private)
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 65_535];
    let n = hs.write_message(&[], &mut buf).unwrap();
    raw.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
    assert!(link.try_recv().is_err());
    assert!(matches!(link.failure(), Some(SecureError::Protocol(_))));
}

#[test]
fn a_wrong_ml_kem_secret_breaks_the_handshake() {
    // Everything about X25519 is right, but the peer does not know the KEM
    // secret (what a quantum attacker who only broke X25519 would face).
    let (raw, link) = responder();
    let builder = snow::Builder::new(PARAMS.parse().unwrap());
    let keypair = builder.generate_keypair().unwrap();
    let mut hs = builder
        .local_private_key(&keypair.private)
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 65_535];
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from([9u8; 64]));
    let ek = dk.encapsulation_key().to_bytes();
    let n = hs.write_message(&ek, &mut buf).unwrap();
    raw.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
    let _ = link.try_recv();
    let msg2 = raw.try_recv().unwrap().expect("msg2");
    hs.read_message(&msg2, &mut buf).unwrap();
    hs.set_psk(3, &[0x42; 32]).unwrap();
    let n = hs.write_message(&[], &mut buf).unwrap();
    raw.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
    assert!(link.try_recv().is_err());
    assert_eq!(link.failure(), Some(SecureError::Handshake));
}

#[test]
fn an_invalid_ml_kem_key_is_rejected() {
    let (raw, link) = responder();
    let builder = snow::Builder::new(PARAMS.parse().unwrap());
    let keypair = builder.generate_keypair().unwrap();
    let mut hs = builder
        .local_private_key(&keypair.private)
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 65_535];
    let n = hs.write_message(&[0xFF; 1184], &mut buf).unwrap();
    raw.send(Bytes::copy_from_slice(&buf[..n])).unwrap();
    assert!(link.try_recv().is_err());
    assert_eq!(link.failure(), Some(SecureError::Handshake));
}

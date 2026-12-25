// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Offline mail: what must work, and what an attacker must not be able to do.

use bytes::Bytes;
use eyabt_core::{Identity, Rng};
use eyabt_e2e::{E2eError, MailState, BUNDLE_LEN, PREKEY_LIFETIME_SECS};
use eyabt_proto::{Destination, Flags, Header, PacketId, PayloadType};

const NOW: u64 = 1_000_000;

struct TestRng(u64);

impl Rng for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn ident(n: u8) -> Identity {
    Identity::from_seed(&[n; 32])
}

fn header(from: &Identity, to: &Identity, pid: u8) -> Header {
    Header {
        payload_type: PayloadType::Message,
        flags: Flags::STORE_AND_FORWARD,
        hop_limit: 8,
        destination: Destination::Node(to.node_id()),
        packet_id: PacketId([pid; 16]),
        source: from.node_id(),
        created_at: NOW,
        expires_at: NOW + 3600,
    }
}

struct Pair {
    alice: Identity,
    bob: Identity,
    alice_mail: MailState,
    bob_mail: MailState,
    rng: TestRng,
}

fn pair() -> Pair {
    let (alice, bob) = (ident(1), ident(2));
    let mut rng = TestRng(7);
    let mut bob_mail = MailState::new();
    assert!(bob_mail.maintain(NOW, &mut rng));
    let mut alice_mail = MailState::new();
    let bundle = bob_mail.bundle(&bob).unwrap();
    assert_eq!(bundle.len(), BUNDLE_LEN);
    alice_mail.remember(bob.node_id(), &bundle, NOW).unwrap();
    Pair {
        alice,
        bob,
        alice_mail,
        bob_mail,
        rng,
    }
}

impl Pair {
    fn seal(&mut self, pid: u8, text: &[u8]) -> (Header, Bytes) {
        let h = header(&self.alice, &self.bob, pid);
        let payload = self
            .alice_mail
            .seal(&self.alice, &h, text, &mut self.rng)
            .unwrap();
        (h, payload)
    }

    fn open(&mut self, h: &Header, payload: &[u8], now: u64) -> Result<Vec<u8>, E2eError> {
        self.bob_mail
            .open(self.bob.node_id(), h, payload, now)
            .map(|o| {
                assert!(o.encrypted);
                assert_eq!(o.sender, self.alice.node_id());
                o.plaintext
            })
    }
}

#[test]
fn round_trip_and_the_text_is_not_visible() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"meet me at the harbour");
    assert!(MailState::is_mail(&payload));
    assert!(!payload.windows(7).any(|w| w == b"harbour"));
    assert_eq!(
        p.open(&h, &payload, NOW + 60).unwrap(),
        b"meet me at the harbour"
    );
}

#[test]
fn accepted_only_once_even_after_a_restart() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"once");
    p.open(&h, &payload, NOW).unwrap();
    assert_eq!(p.open(&h, &payload, NOW), Err(E2eError::Replay));
    p.bob_mail = MailState::from_bytes(&p.bob_mail.to_bytes(), NOW).unwrap();
    assert_eq!(p.open(&h, &payload, NOW), Err(E2eError::Replay));
}

#[test]
fn prekeys_and_contacts_survive_a_restart() {
    let mut p = pair();
    p.alice_mail = MailState::from_bytes(&p.alice_mail.to_bytes(), NOW).unwrap();
    p.bob_mail = MailState::from_bytes(&p.bob_mail.to_bytes(), NOW).unwrap();
    let (h, payload) = p.seal(1, b"still here");
    assert_eq!(p.open(&h, &payload, NOW).unwrap(), b"still here");
}

#[test]
fn every_flipped_byte_is_rejected() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"do not touch");
    for i in 0..payload.len() {
        let mut bad = payload.to_vec();
        bad[i] ^= 1;
        assert!(p.open(&h, &bad, NOW).is_err(), "byte {i}");
    }
    // Failed attempts must not use up the real message.
    assert!(p.open(&h, &payload, NOW).is_ok());
}

#[test]
fn changed_headers_and_wrong_recipients_are_rejected() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"for bob");
    let mut other = h.clone();
    other.expires_at += 1;
    assert!(p.open(&other, &payload, NOW).is_err());
    let mut other = h.clone();
    other.packet_id = PacketId([9; 16]);
    assert!(p.open(&other, &payload, NOW).is_err());
    let mut other = h.clone();
    other.source = ident(3).node_id();
    assert!(p.open(&other, &payload, NOW).is_err());
    let eve = ident(3).node_id();
    assert_eq!(
        p.bob_mail.open(eve, &h, &payload, NOW).err(),
        Some(E2eError::NotForUs)
    );
}

#[test]
fn someone_without_the_prekey_secret_cannot_read_it() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"secret");
    // Same identity, but the prekey secrets are gone (or belong to a thief).
    let mut fresh = MailState::new();
    fresh.maintain(NOW, &mut TestRng(99));
    assert_eq!(
        fresh.open(p.bob.node_id(), &h, &payload, NOW).err(),
        Some(E2eError::NoPendingOffer)
    );
    assert!(p.open(&h, &payload, NOW).is_ok());
}

#[test]
fn expired_and_overlong_mail_is_refused() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"late");
    assert!(p.open(&h, &payload, NOW + 4000).is_err());
    let mut long = header(&p.alice, &p.bob, 2);
    long.expires_at = NOW + PREKEY_LIFETIME_SECS + 1;
    assert!(p
        .alice_mail
        .seal(&p.alice, &long, b"x", &mut p.rng)
        .is_err());
}

#[test]
fn old_prekeys_are_deleted_and_new_ones_made() {
    let mut p = pair();
    let first = p.bob_mail.bundle(&p.bob).unwrap();
    assert!(!p.bob_mail.maintain(NOW + 60, &mut p.rng));
    assert!(p.bob_mail.maintain(NOW + 2 * 24 * 3600, &mut p.rng));
    assert_ne!(p.bob_mail.bundle(&p.bob).unwrap(), first);
    // Mail to the older prekey still opens while that prekey lives.
    let (h, payload) = p.seal(1, b"old key");
    assert!(p.open(&h, &payload, NOW).is_ok());
    let (h, payload) = p.seal(2, b"too late");
    p.bob_mail
        .maintain(NOW + PREKEY_LIFETIME_SECS + 301, &mut p.rng);
    assert_eq!(p.open(&h, &payload, NOW), Err(E2eError::NoPendingOffer));
}

#[test]
fn bundles_must_be_genuine_current_and_from_their_owner() {
    let p = pair();
    let bundle = p.bob_mail.bundle(&p.bob).unwrap();
    let mut state = MailState::new();
    let eve = ident(3);
    assert_eq!(
        state.remember(eve.node_id(), &bundle, NOW),
        Err(E2eError::SourceMismatch)
    );
    for i in [0, 8, 40, BUNDLE_LEN - 100, BUNDLE_LEN - 1] {
        let mut bad = bundle.clone();
        bad[i] ^= 1;
        assert!(state.remember(p.bob.node_id(), &bad, NOW).is_err(), "{i}");
    }
    assert_eq!(
        state.remember(p.bob.node_id(), &bundle, NOW + PREKEY_LIFETIME_SECS),
        Err(E2eError::Expired)
    );
    assert!(state.mail_deadline(&p.bob.node_id(), NOW).is_none());
}

#[test]
fn a_replayed_older_bundle_does_not_replace_a_newer_one() {
    let mut p = pair();
    let old = p.bob_mail.bundle(&p.bob).unwrap();
    let later = NOW + 2 * 24 * 3600;
    p.bob_mail.maintain(later, &mut p.rng);
    let new = p.bob_mail.bundle(&p.bob).unwrap();
    p.alice_mail.remember(p.bob.node_id(), &new, later).unwrap();
    p.alice_mail.remember(p.bob.node_id(), &old, later).unwrap();
    assert_eq!(
        p.alice_mail.mail_deadline(&p.bob.node_id(), later),
        Some(later + PREKEY_LIFETIME_SECS)
    );
}

#[test]
fn damaged_state_is_an_error_not_a_panic() {
    let mut p = pair();
    let (h, payload) = p.seal(1, b"x");
    p.open(&h, &payload, NOW).unwrap();
    let good = p.bob_mail.to_bytes();
    for len in 0..good.len() {
        assert!(MailState::from_bytes(&good[..len], NOW).is_err(), "{len}");
    }
    let mut extra = good.to_vec();
    extra.push(0);
    assert!(MailState::from_bytes(&extra, NOW).is_err());
    assert!(MailState::from_bytes(&[1, 0xff, 0xff, 0xff, 0xff], NOW).is_err());
}

#[test]
fn only_the_recipient_can_confirm_a_message() {
    let mut p = pair();
    let (bob, eve) = (p.bob.node_id(), ident(3).node_id());
    p.alice_mail.await_receipt([9; 16], bob, NOW + 100);
    p.alice_mail = MailState::from_bytes(&p.alice_mail.to_bytes(), NOW).unwrap();
    assert!(!p.alice_mail.take_receipt(&[9; 16], eve));
    assert!(!p.alice_mail.take_receipt(&[8; 16], bob));
    assert!(p.alice_mail.take_receipt(&[9; 16], bob));
    assert!(!p.alice_mail.take_receipt(&[9; 16], bob));
}

#[test]
fn a_resent_message_is_shown_once() {
    let mut p = pair();
    let (bob, eve) = (p.bob.node_id(), ident(3).node_id());
    assert!(p.alice_mail.first_time(bob, [1; 16], NOW));
    p.alice_mail = MailState::from_bytes(&p.alice_mail.to_bytes(), NOW).unwrap();
    assert!(!p.alice_mail.first_time(bob, [1; 16], NOW));
    // IDs are per sender, so one peer cannot hide another's message.
    assert!(p.alice_mail.first_time(eve, [1; 16], NOW));
}

#[test]
fn version_1_state_still_loads() {
    let mut p = pair();
    let mut old = p.bob_mail.to_bytes().to_vec();
    old.truncate(old.len() - 12); // the empty receipt and friend tables
    old[0] = 1;
    p.bob_mail = MailState::from_bytes(&old, NOW).unwrap();
    let (h, payload) = p.seal(1, b"upgrade");
    assert!(p.open(&h, &payload, NOW).is_ok());
}

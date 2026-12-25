// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Offline mail: sealing to someone who is not connected right now.
//!
//! A session (see `seal.rs`) needs both sides online. For an offline recipient
//! the sender encrypts to a **prekey**: a short-lived X25519 + ML-KEM-768 key
//! pair the recipient published earlier, signed with its identity. The frame is
//! signed by the sender like every other frame, so bridges can check it and hold
//! it without being able to read it.
//!
//! [`MailState`] holds everything that must survive a restart: our prekey
//! secrets, the bundles of contacts, and the IDs of mail already accepted.
//! **It contains secrets**: store it like the identity file.
//!
//! Weaker than sessions: all mail sealed to one prekey is exposed if that prekey
//! secret leaks before it is deleted (up to [`PREKEY_LIFETIME_SECS`]).

use crate::seal::{
    aad, canonical_header, check_fresh, sig_message, verify_envelope, E2eError, KemRng, Opened,
    ENVELOPE_LEN, KEM_CT_LEN, KEM_EK_LEN, MODE_MAIL, TAG_LEN, VERSION,
};
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, Nonce};
use eyabt_core::{node_id_from_public_key, verify, Identity, Rng};
use eyabt_proto::{Destination, Header, NodeId, PacketId, PayloadType, MAX_PAYLOAD_LEN};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// A prekey accepts mail for this long after it is made.
pub const PREKEY_LIFETIME_SECS: u64 = 7 * 24 * 3600;
/// A fresh prekey is made when the newest is older than this.
const PREKEY_ROTATE_SECS: u64 = 24 * 3600;
/// Longest time mail may wait (`expires_at - created_at`).
pub const MAX_MAIL_LIFETIME_SECS: u64 = PREKEY_LIFETIME_SECS;
/// id(8) x25519(32) ml-kem key(1184) valid_until(8) signer(32) signature(64)
pub const BUNDLE_LEN: usize = 8 + 32 + KEM_EK_LEN + 8 + 32 + 64;
const BUNDLE_DOMAIN: &[u8] = b"eyabt-prekey-v1";
const MAIL_DOMAIN: &[u8] = b"eyabt-e2e-mail-v1";
const MAIL_BODY_MIN: usize = 32 + KEM_CT_LEN + TAG_LEN;
const STATE_VERSION: u8 = 3;
/// Peers we chose to write to. Strangers cannot push them out or crowd them out.
const MAX_FRIENDS: usize = 256;
/// What all strangers together, and one stranger, may hold of the replay memory.
const MAX_SEEN_STRANGERS: usize = MAX_SEEN / 2;
const MAX_SEEN_PER_STRANGER: usize = 64;
const MAX_AWAITED: usize = 1_024;
const MAX_HANDLED: usize = 8_192;
const MAX_HANDLED_PER_SENDER: usize = 512;

/// Identifies one text across resends, so it is shown once and can be confirmed.
pub type MessageId = [u8; 16];
const MAX_PREKEYS: usize = 16;
const MAX_CONTACTS: usize = 256;
const MAX_SEEN: usize = 8_192;
const MAX_SEEN_PER_SENDER: usize = 512;

struct Prekey {
    secret: Zeroizing<[u8; 32]>,
    kem_seed: Zeroizing<[u8; 64]>,
    valid_until: u64,
}

impl Prekey {
    fn kem(&self) -> DecapsulationKey<MlKem768> {
        DecapsulationKey::<MlKem768>::from_seed(Seed::from(*self.kem_seed))
    }

    /// (id, x25519 public key, ML-KEM encapsulation key)
    fn public(&self) -> ([u8; 8], [u8; 32], Vec<u8>) {
        let x = PublicKey::from(&StaticSecret::from(*self.secret)).to_bytes();
        let ek = self.kem().encapsulation_key().to_bytes().to_vec();
        (prekey_id(&x, &ek), x, ek)
    }
}

fn prekey_id(x: &[u8; 32], ek: &[u8]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(x);
    h.update(ek);
    let mut id = [0u8; 8];
    id.copy_from_slice(&h.finalize()[..8]);
    id
}

struct Contact {
    bundle: Vec<u8>,
    valid_until: u64,
}

#[derive(Default)]
pub struct MailState {
    prekeys: Vec<Prekey>,
    contacts: HashMap<NodeId, Contact>,
    /// packet id -> (expires_at, sender)
    seen: HashMap<PacketId, (u64, NodeId)>,
    /// Messages we sent and want a receipt for: id -> (recipient, expires_at)
    awaited: HashMap<MessageId, (NodeId, u64)>,
    /// Messages already shown: (sender, id) -> expires_at
    handled: HashMap<(NodeId, MessageId), u64>,
    friends: HashSet<NodeId>,
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8], E2eError> {
    if data.len() < n {
        return Err(E2eError::Malformed);
    }
    let (head, tail) = data.split_at(n);
    *data = tail;
    Ok(head)
}

fn array<const N: usize>(data: &mut &[u8]) -> Result<[u8; N], E2eError> {
    take(data, N)?.try_into().map_err(|_| E2eError::Malformed)
}

/// Check a bundle's signature and freshness; returns its owner and expiry.
fn check_bundle(bundle: &[u8], now: u64) -> Result<(NodeId, u64), E2eError> {
    if bundle.len() != BUNDLE_LEN {
        return Err(E2eError::Malformed);
    }
    let (signed, signature) = bundle.split_at(BUNDLE_LEN - 64);
    let mut rest = &signed[8 + 32 + KEM_EK_LEN..];
    let valid_until = u64::from_be_bytes(array(&mut rest)?);
    let signer: [u8; 32] = array(&mut rest)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| E2eError::Malformed)?;
    let mut message = BUNDLE_DOMAIN.to_vec();
    message.extend_from_slice(signed);
    verify(&signer, &message, &signature).map_err(|_| E2eError::BadSignature)?;
    if valid_until <= now || valid_until > now.saturating_add(PREKEY_LIFETIME_SECS + 300) {
        return Err(E2eError::Expired);
    }
    Ok((node_id_from_public_key(&signer), valid_until))
}

fn mail_key(
    sender: NodeId,
    recipient: NodeId,
    dh: &[u8; 32],
    ss: &[u8; 32],
    eph: &[u8; 32],
    id: &[u8; 8],
    ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>, E2eError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh);
    ikm[32..].copy_from_slice(ss);
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&sender.0);
    salt[32..].copy_from_slice(&recipient.0);
    let mut info = MAIL_DOMAIN.to_vec();
    info.extend_from_slice(eph);
    info.extend_from_slice(id);
    info.extend_from_slice(&Sha256::digest(ct));
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), &ikm[..])
        .expand(&info, &mut key[..])
        .map_err(|_| E2eError::Crypto)?;
    Ok(key)
}

impl MailState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark `peer` as someone we chose to talk to. Returns `true` if that is
    /// new (save the state). Never call this just because a peer wrote to us.
    pub fn befriend(&mut self, peer: NodeId) -> bool {
        (self.friends.contains(&peer) || self.friends.len() < MAX_FRIENDS)
            && self.friends.insert(peer)
    }

    /// Is there room to remember one more piece of mail from `sender`?
    fn has_room_for(&self, sender: NodeId) -> bool {
        let theirs = self.seen.values().filter(|(_, s)| *s == sender).count();
        if self.friends.contains(&sender) {
            return theirs < MAX_SEEN_PER_SENDER && self.seen.len() < MAX_SEEN;
        }
        let strangers = self
            .seen
            .values()
            .filter(|(_, s)| !self.friends.contains(s))
            .count();
        theirs < MAX_SEEN_PER_STRANGER
            && strangers < MAX_SEEN_STRANGERS
            && self.seen.len() < MAX_SEEN
    }

    /// Expect a receipt for `id` from `peer` until `expires_at`. When full,
    /// the entry closest to expiry is forgotten (only its receipt is lost).
    pub fn await_receipt(&mut self, id: MessageId, peer: NodeId, expires_at: u64) {
        if self.awaited.len() >= MAX_AWAITED && !self.awaited.contains_key(&id) {
            let soonest = self
                .awaited
                .iter()
                .min_by_key(|(_, v)| v.1)
                .map(|(k, _)| *k);
            if let Some(k) = soonest {
                self.awaited.remove(&k);
            }
        }
        self.awaited.insert(id, (peer, expires_at));
    }

    /// A receipt for `id` arrived from `from`. `true` if we were waiting for
    /// exactly that; anyone else's receipt changes nothing.
    pub fn take_receipt(&mut self, id: &MessageId, from: NodeId) -> bool {
        if self.awaited.get(id).is_some_and(|(peer, _)| *peer == from) {
            self.awaited.remove(id);
            return true;
        }
        false
    }

    /// Record a message from `from`. `false` if it was already recorded (the
    /// sender sent it again because our receipt did not reach it in time).
    pub fn first_time(&mut self, from: NodeId, id: MessageId, now: u64) -> bool {
        let key = (from, id);
        if self.handled.contains_key(&key) {
            return false;
        }
        // Each sender only pushes out its own old entries, unless all are full.
        let theirs = self.handled.keys().filter(|(s, _)| *s == from).count();
        if theirs >= MAX_HANDLED_PER_SENDER || self.handled.len() >= MAX_HANDLED {
            let oldest = self
                .handled
                .iter()
                .filter(|((s, _), _)| theirs < MAX_HANDLED_PER_SENDER || *s == from)
                .min_by_key(|(_, expires)| **expires)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.handled.remove(&k);
            }
        }
        self.handled.insert(key, now + MAX_MAIL_LIFETIME_SECS);
        true
    }

    /// Delete expired secrets and records, and make a new prekey if the newest
    /// one is getting old. Returns `true` if the state changed (save it).
    pub fn maintain(&mut self, now: u64, rng: &mut dyn Rng) -> bool {
        let before = self.sizes();
        // Keep a little past expiry to allow for clock differences.
        self.prekeys.retain(|p| p.valid_until + 300 > now);
        self.contacts.retain(|_, c| c.valid_until > now);
        self.seen.retain(|_, (expires, _)| *expires >= now);
        self.awaited.retain(|_, (_, expires)| *expires >= now);
        self.handled.retain(|_, expires| *expires >= now);
        let mut changed = before != self.sizes();
        let newest = self.prekeys.iter().map(|p| p.valid_until).max();
        if newest.is_none_or(|v| v < now + PREKEY_LIFETIME_SECS - PREKEY_ROTATE_SECS) {
            let mut secret = Zeroizing::new([0u8; 32]);
            let mut kem_seed = Zeroizing::new([0u8; 64]);
            rng.fill_bytes(&mut secret[..]);
            rng.fill_bytes(&mut kem_seed[..]);
            if self.prekeys.len() >= MAX_PREKEYS {
                self.prekeys.remove(0);
            }
            self.prekeys.push(Prekey {
                secret,
                kem_seed,
                valid_until: now + PREKEY_LIFETIME_SECS,
            });
            changed = true;
        }
        changed
    }

    fn sizes(&self) -> [usize; 5] {
        [
            self.prekeys.len(),
            self.contacts.len(),
            self.seen.len(),
            self.awaited.len(),
            self.handled.len(),
        ]
    }

    /// Our newest prekey, signed, to give to people who may write to us.
    pub fn bundle(&self, identity: &Identity) -> Option<Vec<u8>> {
        let prekey = self.prekeys.iter().max_by_key(|p| p.valid_until)?;
        let (id, x, ek) = prekey.public();
        let mut out = Vec::with_capacity(BUNDLE_LEN);
        out.extend_from_slice(&id);
        out.extend_from_slice(&x);
        out.extend_from_slice(&ek);
        out.extend_from_slice(&prekey.valid_until.to_be_bytes());
        out.extend_from_slice(&identity.public_key());
        let mut message = BUNDLE_DOMAIN.to_vec();
        message.extend_from_slice(&out);
        out.extend_from_slice(&identity.sign(&message));
        Some(out)
    }

    /// Remember a contact's bundle. It must be signed by `from`.
    pub fn remember(&mut self, from: NodeId, bundle: &[u8], now: u64) -> Result<(), E2eError> {
        let (owner, valid_until) = check_bundle(bundle, now)?;
        if owner != from {
            return Err(E2eError::SourceMismatch);
        }
        if let Some(old) = self.contacts.get(&owner) {
            if old.valid_until > valid_until {
                return Ok(()); // an older bundle replayed: keep the newer one
            }
        } else if self.contacts.len() >= MAX_CONTACTS {
            // Friends are never pushed out; a stranger may not fit at all.
            let soonest = self
                .contacts
                .iter()
                .filter(|(k, _)| !self.friends.contains(k))
                .min_by_key(|(_, c)| c.valid_until)
                .map(|(k, _)| *k);
            match soonest {
                Some(k) => {
                    self.contacts.remove(&k);
                }
                None => return Err(E2eError::TooLarge),
            }
        }
        self.contacts.insert(
            owner,
            Contact {
                bundle: bundle.to_vec(),
                valid_until,
            },
        );
        Ok(())
    }

    /// Peers whose prekey we hold and that is still valid.
    pub fn contacts(&self, now: u64) -> impl Iterator<Item = NodeId> + '_ {
        self.contacts
            .iter()
            .filter(move |(_, c)| c.valid_until > now)
            .map(|(id, _)| *id)
    }

    /// The latest time mail to `peer` may be set to expire, if we can write to them.
    pub fn mail_deadline(&self, peer: &NodeId, now: u64) -> Option<u64> {
        let c = self.contacts.get(peer).filter(|c| c.valid_until > now)?;
        Some(c.valid_until.min(now + MAX_MAIL_LIFETIME_SECS))
    }

    /// Seal `plaintext` for the offline peer named by `header.destination`.
    pub fn seal(
        &self,
        identity: &Identity,
        header: &Header,
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Bytes, E2eError> {
        let Destination::Node(to) = header.destination else {
            return Err(E2eError::Malformed);
        };
        if header.source != identity.node_id() || header.payload_type != PayloadType::Message {
            return Err(E2eError::NotOurFrame);
        }
        if header.expires_at.saturating_sub(header.created_at) > MAX_MAIL_LIFETIME_SECS {
            return Err(E2eError::Expired);
        }
        if ENVELOPE_LEN + MAIL_BODY_MIN + plaintext.len() > MAX_PAYLOAD_LEN {
            return Err(E2eError::TooLarge);
        }
        let contact = self.contacts.get(&to).ok_or(E2eError::NoSession(to))?;
        let mut rest = &contact.bundle[..];
        let id: [u8; 8] = array(&mut rest)?;
        let prekey_x: [u8; 32] = array(&mut rest)?;
        let ek: [u8; KEM_EK_LEN] = array(&mut rest)?;

        let mut eph_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut eph_bytes[..]);
        let eph = StaticSecret::from(*eph_bytes);
        let eph_public = PublicKey::from(&eph).to_bytes();
        let dh = eph.diffie_hellman(&PublicKey::from(prekey_x));
        if !dh.was_contributory() {
            return Err(E2eError::WeakKey);
        }
        let ek = EncapsulationKey::<MlKem768>::new(&ek.into()).map_err(|_| E2eError::Malformed)?;
        let (ct, ss) = ek.encapsulate_with_rng(&mut KemRng(rng));
        let ss: Zeroizing<[u8; 32]> = Zeroizing::new(ss.into());
        let key = mail_key(header.source, to, dh.as_bytes(), &ss, &eph_public, &id, &ct)?;

        let canon = canonical_header(header)?;
        let sender_key = identity.public_key();
        let mut aux = [0u8; 32];
        aux[..8].copy_from_slice(&id);
        let sealed = ChaCha20Poly1305::new(AeadKey::from_slice(&key[..]))
            .encrypt(
                // Each key is used once.
                &Nonce::default(),
                Payload {
                    msg: plaintext,
                    aad: &aad(&canon, &sender_key, &aux),
                },
            )
            .map_err(|_| E2eError::Crypto)?;
        let mut body = Vec::with_capacity(32 + ct.len() + sealed.len());
        body.extend_from_slice(&eph_public);
        body.extend_from_slice(&ct);
        body.extend_from_slice(&sealed);

        let signature = identity.sign(&sig_message(&canon, MODE_MAIL, &aux, &body));
        let mut out = Vec::with_capacity(ENVELOPE_LEN + body.len());
        out.push(VERSION);
        out.push(MODE_MAIL);
        out.extend_from_slice(&sender_key);
        out.extend_from_slice(&aux);
        out.extend_from_slice(&signature);
        out.extend_from_slice(&body);
        Ok(Bytes::from(out))
    }

    /// Is this payload offline mail (as opposed to a session message)?
    pub fn is_mail(payload: &[u8]) -> bool {
        payload.get(1) == Some(&MODE_MAIL)
    }

    /// Verify and decrypt mail addressed to `me`. Save the state before acting
    /// on the result, or a restart would accept the same mail again.
    pub fn open(
        &mut self,
        me: NodeId,
        header: &Header,
        payload: &[u8],
        now: u64,
    ) -> Result<Opened, E2eError> {
        if header.destination != Destination::Node(me) {
            return Err(E2eError::NotForUs);
        }
        check_fresh(header, now)?;
        if header.expires_at.saturating_sub(header.created_at) > MAX_MAIL_LIFETIME_SECS {
            return Err(E2eError::Expired);
        }
        let sender = verify_envelope(header, payload)?;
        if !Self::is_mail(payload) {
            return Err(E2eError::Malformed);
        }
        if self.seen.contains_key(&header.packet_id) {
            return Err(E2eError::Replay);
        }
        // Full replay memory fails closed: forgetting would allow replays.
        if !self.has_room_for(sender) {
            return Err(E2eError::TooLarge);
        }

        let sender_key: [u8; 32] = payload[2..34].try_into().map_err(|_| E2eError::Malformed)?;
        let aux: [u8; 32] = payload[34..66]
            .try_into()
            .map_err(|_| E2eError::Malformed)?;
        let mut body = &payload[ENVELOPE_LEN..];
        let eph: [u8; 32] = array(&mut body)?;
        let ct: [u8; KEM_CT_LEN] = array(&mut body)?;
        let prekey = self
            .prekeys
            .iter()
            .find(|p| p.public().0 == aux[..8])
            .ok_or(E2eError::NoPendingOffer)?;
        let dh = StaticSecret::from(*prekey.secret).diffie_hellman(&PublicKey::from(eph));
        if !dh.was_contributory() {
            return Err(E2eError::WeakKey);
        }
        let ss: Zeroizing<[u8; 32]> = Zeroizing::new(prekey.kem().decapsulate(&ct.into()).into());
        let mut id = [0u8; 8];
        id.copy_from_slice(&aux[..8]);
        let key = mail_key(sender, me, dh.as_bytes(), &ss, &eph, &id, &ct)?;
        let canon = canonical_header(header)?;
        let plaintext = ChaCha20Poly1305::new(AeadKey::from_slice(&key[..]))
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: body,
                    aad: &aad(&canon, &sender_key, &aux),
                },
            )
            .map_err(|_| E2eError::Decrypt)?;
        self.seen
            .insert(header.packet_id, (header.expires_at, sender));
        Ok(Opened {
            sender,
            plaintext,
            encrypted: true,
        })
    }

    /// Serialize. **Contains prekey secrets.**
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![STATE_VERSION]);
        out.extend_from_slice(&(self.prekeys.len() as u32).to_be_bytes());
        for p in &self.prekeys {
            out.extend_from_slice(&p.secret[..]);
            out.extend_from_slice(&p.kem_seed[..]);
            out.extend_from_slice(&p.valid_until.to_be_bytes());
        }
        out.extend_from_slice(&(self.contacts.len() as u32).to_be_bytes());
        for c in self.contacts.values() {
            out.extend_from_slice(&c.bundle);
        }
        out.extend_from_slice(&(self.seen.len() as u32).to_be_bytes());
        for (id, (expires, sender)) in &self.seen {
            out.extend_from_slice(&id.0);
            out.extend_from_slice(&expires.to_be_bytes());
            out.extend_from_slice(&sender.0);
        }
        out.extend_from_slice(&(self.awaited.len() as u32).to_be_bytes());
        for (id, (peer, expires)) in &self.awaited {
            out.extend_from_slice(id);
            out.extend_from_slice(&peer.0);
            out.extend_from_slice(&expires.to_be_bytes());
        }
        out.extend_from_slice(&(self.handled.len() as u32).to_be_bytes());
        for ((sender, id), expires) in &self.handled {
            out.extend_from_slice(&sender.0);
            out.extend_from_slice(id);
            out.extend_from_slice(&expires.to_be_bytes());
        }
        out.extend_from_slice(&(self.friends.len() as u32).to_be_bytes());
        for peer in &self.friends {
            out.extend_from_slice(&peer.0);
        }
        out
    }

    /// Load what [`MailState::to_bytes`] wrote. Anything odd is an error.
    pub fn from_bytes(mut data: &[u8], now: u64) -> Result<Self, E2eError> {
        let data = &mut data;
        // Version 1 (v0.11) is the same without the two receipt tables.
        let [version] = array::<1>(data)?;
        if !(1..=STATE_VERSION).contains(&version) {
            return Err(E2eError::Malformed);
        }
        let count = |data: &mut &[u8], max: usize| -> Result<usize, E2eError> {
            let n = u32::from_be_bytes(array(data)?) as usize;
            if n > max {
                return Err(E2eError::Malformed);
            }
            Ok(n)
        };
        let mut state = Self::new();
        for _ in 0..count(data, MAX_PREKEYS)? {
            state.prekeys.push(Prekey {
                secret: Zeroizing::new(array(data)?),
                kem_seed: Zeroizing::new(array(data)?),
                valid_until: u64::from_be_bytes(array(data)?),
            });
        }
        for _ in 0..count(data, MAX_CONTACTS)? {
            let bundle = take(data, BUNDLE_LEN)?;
            // Expired contacts are simply not loaded.
            if let Ok((owner, _)) = check_bundle(bundle, now) {
                state.remember(owner, bundle, now)?;
            }
        }
        for _ in 0..count(data, MAX_SEEN)? {
            let id = PacketId(array(data)?);
            let expires = u64::from_be_bytes(array(data)?);
            let sender = NodeId(array(data)?);
            state.seen.insert(id, (expires, sender));
        }
        if version >= 2 {
            for _ in 0..count(data, MAX_AWAITED)? {
                let id: MessageId = array(data)?;
                let peer = NodeId(array(data)?);
                let expires = u64::from_be_bytes(array(data)?);
                state.awaited.insert(id, (peer, expires));
            }
            for _ in 0..count(data, MAX_HANDLED)? {
                let sender = NodeId(array(data)?);
                let id: MessageId = array(data)?;
                let expires = u64::from_be_bytes(array(data)?);
                state.handled.insert((sender, id), expires);
            }
        }
        if version >= 3 {
            for _ in 0..count(data, MAX_FRIENDS)? {
                state.friends.insert(NodeId(array(data)?));
            }
        }
        if !data.is_empty() {
            return Err(E2eError::Malformed);
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round trips cannot notice a secret that both sides left out of the key.
    #[test]
    fn the_key_depends_on_both_secrets_and_the_context() {
        let key = |sender: u8, dh: u8, ss: u8, ct: u8| {
            *mail_key(
                NodeId([sender; 32]),
                NodeId([2; 32]),
                &[dh; 32],
                &[ss; 32],
                &[5; 32],
                &[6; 8],
                &[ct],
            )
            .unwrap()
        };
        let base = key(1, 3, 4, 7);
        assert_ne!(base, key(9, 3, 4, 7));
        assert_ne!(base, key(1, 9, 4, 7));
        assert_ne!(base, key(1, 3, 9, 7));
        assert_ne!(base, key(1, 3, 4, 9));
    }

    fn ident(n: u16) -> Identity {
        let mut seed = [3u8; 32];
        seed[..2].copy_from_slice(&n.to_be_bytes());
        Identity::from_seed(&seed)
    }

    #[test]
    fn strangers_cannot_fill_the_replay_memory_against_a_friend() {
        let mut state = MailState::new();
        let friend = NodeId([9; 32]);
        state.befriend(friend);
        // Many made-up senders, each as greedy as it is allowed to be.
        let mut n = 0u32;
        for sender in 0..200u16 {
            let sender = ident(sender).node_id();
            while state.has_room_for(sender) {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&n.to_be_bytes());
                state.seen.insert(PacketId(id), (u64::MAX, sender));
                n += 1;
            }
        }
        assert_eq!(state.seen.len(), MAX_SEEN_STRANGERS);
        assert!(state.has_room_for(friend));
    }

    #[test]
    fn strangers_cannot_push_a_friends_prekey_out() {
        let mut own = MailState::new();
        let mut fill = |out: &mut [u8]| out.fill(5);
        struct Fixed<'a>(&'a mut dyn FnMut(&mut [u8]));
        impl Rng for Fixed<'_> {
            fn fill_bytes(&mut self, out: &mut [u8]) {
                (self.0)(out)
            }
        }
        own.maintain(1_000, &mut Fixed(&mut fill));
        let friend = ident(0);
        let mut state = MailState::new();
        state.befriend(friend.node_id());
        // Expires before everyone after it, so it would be the first to go.
        let bundle = own.bundle(&friend).unwrap();
        state.remember(friend.node_id(), &bundle, 1_000).unwrap();
        let mut later = MailState::new();
        later.maintain(1_100, &mut Fixed(&mut fill));
        for n in 1..=(MAX_CONTACTS as u16 + 20) {
            let other = ident(n);
            let bundle = later.bundle(&other).unwrap();
            state.remember(other.node_id(), &bundle, 1_000).unwrap();
        }
        assert_eq!(state.contacts.len(), MAX_CONTACTS);
        assert!(state.contacts.contains_key(&friend.node_id()));
        let restored = MailState::from_bytes(&state.to_bytes(), 1_000).unwrap();
        assert!(restored.friends.contains(&friend.node_id()));
    }
}

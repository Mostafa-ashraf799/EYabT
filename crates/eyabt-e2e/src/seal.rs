// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::directory::{binding_message, encode_announce, KeyAnnouncement, ANNOUNCE_LEN};
use crate::session::{Key, Session};
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, Nonce};
use eyabt_core::{node_id_from_public_key, verify, Clock, DedupCache, Identity, Rng};
use eyabt_proto::{encode, Destination, Frame, Header, NodeId, PayloadType, MAX_PAYLOAD_LEN};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// First byte of a `Control` frame carrying a key announcement and session offer.
pub const HELLO_REQUEST: u8 = 1;
pub const HELLO_REPLY: u8 = 2;
pub(crate) const VERSION: u8 = 1;
pub(crate) const MODE_SIGNED: u8 = 0;
const MODE_SESSION: u8 = 2;
/// Offline mail, sealed to a prekey (`mail.rs`).
pub(crate) const MODE_MAIL: u8 = 3;
const MAIL_MIN_BODY: usize = 32 + KEM_CT_LEN + TAG_LEN;
const SIG_DOMAIN: &[u8] = b"eyabt-e2e-sig-v1";
const HELLO_DOMAIN: &[u8] = b"eyabt-e2e-hello-v1";
const ROOT_DOMAIN: &[u8] = b"eyabt-e2e-root-v1";
const X25519_CONTEXT: &[u8] = b"e2e-x25519-v1";

/// version(1) mode(1) sender key(32) aux(32) signature(64)
pub(crate) const ENVELOPE_LEN: usize = 1 + 1 + 32 + 32 + 64;
pub(crate) const TAG_LEN: usize = 16;
/// Bytes added to a plaintext by sealing (unicast adds the AEAD tag too).
pub const OVERHEAD: usize = ENVELOPE_LEN + TAG_LEN;
/// kind(1) announcement ephemeral(32) echo(32) signature(64)
const HELLO_BASE_LEN: usize = 1 + ANNOUNCE_LEN + 32 + 32 + 64;
/// ML-KEM-768 sizes (FIPS 203): encapsulation key and ciphertext.
pub(crate) const KEM_EK_LEN: usize = 1184;
pub(crate) const KEM_CT_LEN: usize = 1088;
/// A request ends with our ML-KEM encapsulation key, a reply with the ciphertext.
const HELLO_REQUEST_LEN: usize = HELLO_BASE_LEN + KEM_EK_LEN;
const HELLO_REPLY_LEN: usize = HELLO_BASE_LEN + KEM_CT_LEN;
const KEM_BINDING_DOMAIN: &[u8] = b"eyabt-e2e-kem-binding-v1";

/// Lets the injected `Rng` drive the ML-KEM library.
pub(crate) struct KemRng<'a>(pub(crate) &'a mut dyn Rng);

impl rand_core::TryRng for KemRng<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.0.fill_bytes(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.0.fill_bytes(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for KemRng<'_> {}
/// How far a frame's `created_at` may be ahead of our clock.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
const REPLAY_CAPACITY: usize = 65_536;
const REPLAY_TTL_SECS: u64 = 3_600;
/// An offer we sent stays answerable this long.
const PENDING_TTL_SECS: u64 = 60;
const MAX_PENDING: usize = 64;
const MAX_SESSIONS_PER_PEER: usize = 4;
const MAX_SESSIONS: usize = 1_024;
/// Sessions are dropped after this long, which bounds how long a key can leak.
const SESSION_MAX_AGE_SECS: u64 = 3_600;
/// Start a new session after this long or this many messages.
const REKEY_AFTER_SECS: u64 = 600;
const REKEY_AFTER_MESSAGES: u64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum E2eError {
    #[error("payload is malformed")]
    Malformed,
    #[error("signature is invalid")]
    BadSignature,
    #[error("sender key does not match the frame's source id")]
    SourceMismatch,
    #[error("this frame is not addressed to us")]
    NotForUs,
    #[error("frame has expired or is from the future")]
    Expired,
    #[error("frame was already accepted")]
    Replay,
    #[error("decryption failed")]
    Decrypt,
    #[error("no secure session with this peer yet")]
    NoSession(NodeId),
    #[error("no matching session offer is pending")]
    NoPendingOffer,
    #[error("message counter is too far ahead")]
    TooFarAhead,
    #[error("the header's source is not us")]
    NotOurFrame,
    #[error("payload too large")]
    TooLarge,
    #[error("key agreement produced a weak shared secret")]
    WeakKey,
    #[error("cryptographic failure")]
    Crypto,
}

/// A successfully verified (and, for unicast, decrypted) payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// Proven sender: the key that signed this hashes to this node ID.
    pub sender: NodeId,
    pub plaintext: Vec<u8>,
    /// `true` if the body travelled encrypted end to end.
    pub encrypted: bool,
}

/// What came of a received Hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloOutcome {
    pub peer: NodeId,
    /// A reply to send back (payload of a `Control` frame with the reply header).
    pub reply: Option<Vec<u8>>,
}

struct Pending {
    secret: StaticSecret,
    public: [u8; 32],
    kem: DecapsulationKey<MlKem768>,
    kem_ek: Vec<u8>,
    at: u64,
}

struct State {
    seen: DedupCache,
    sessions: HashMap<[u8; 16], Session>,
    pending: HashMap<NodeId, Pending>,
    next_seq: u64,
}

/// One node's end-to-end layer.
pub struct E2e {
    identity: Arc<Identity>,
    clock: Arc<dyn Clock>,
    agreement: StaticSecret,
    agreement_public: [u8; 32],
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl E2e {
    pub fn new(identity: Arc<Identity>, clock: Arc<dyn Clock>) -> Self {
        let secret_bytes = identity.derive_key(X25519_CONTEXT);
        let agreement = StaticSecret::from(*secret_bytes);
        let agreement_public = PublicKey::from(&agreement).to_bytes();
        Self {
            identity,
            clock,
            agreement,
            agreement_public,
            state: Mutex::new(State {
                seen: DedupCache::new(REPLAY_CAPACITY, REPLAY_TTL_SECS),
                sessions: HashMap::new(),
                pending: HashMap::new(),
                next_seq: 0,
            }),
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    /// Our signed long-term key announcement (also embedded in every Hello).
    pub fn announcement(&self) -> Vec<u8> {
        let signing = self.identity.public_key();
        let signature = self
            .identity
            .sign(&binding_message(&signing, &self.agreement_public));
        encode_announce(&signing, &self.agreement_public, &signature)
    }

    /// Is there a live session we can send on?
    pub fn has_session(&self, peer: &NodeId) -> bool {
        let now = self.clock.now_secs();
        let st = lock(&self.state);
        newest(&st, peer, now).is_some()
    }

    /// Should we open a fresh session with `peer` (none yet, or the current
    /// one is old or heavily used)? Opening one early keeps old keys short-lived.
    pub fn needs_rekey(&self, peer: &NodeId) -> bool {
        let now = self.clock.now_secs();
        let st = lock(&self.state);
        match newest(&st, peer, now).and_then(|id| st.sessions.get(&id)) {
            None => true,
            Some(s) => {
                now.saturating_sub(s.created) >= REKEY_AFTER_SECS || s.sent >= REKEY_AFTER_MESSAGES
            }
        }
    }

    // ---- Hello: announcement + session offer -------------------------------

    /// Payload for a Hello **request** to `header.destination`: our keys and a
    /// fresh ephemeral key (reused for retries until answered or stale).
    pub fn request_hello(&self, header: &Header, rng: &mut dyn Rng) -> Result<Vec<u8>, E2eError> {
        if header.source != self.node_id() {
            return Err(E2eError::NotOurFrame);
        }
        let Destination::Node(peer) = header.destination else {
            return Err(E2eError::Malformed);
        };
        let now = self.clock.now_secs();
        let mut st = lock(&self.state);
        st.pending
            .retain(|_, p| now.saturating_sub(p.at) < PENDING_TTL_SECS);
        let (public, kem_ek) = match st.pending.get(&peer) {
            Some(p) => (p.public, p.kem_ek.clone()),
            None => {
                if st.pending.len() >= MAX_PENDING {
                    let oldest = st.pending.iter().min_by_key(|(_, p)| p.at).map(|(k, _)| *k);
                    if let Some(k) = oldest {
                        st.pending.remove(&k);
                    }
                }
                let secret = fresh_secret(rng)?;
                let public = PublicKey::from(&secret).to_bytes();
                let kem = fresh_kem(rng)?;
                let kem_ek = kem.encapsulation_key().to_bytes().to_vec();
                st.pending.insert(
                    peer,
                    Pending {
                        secret,
                        public,
                        kem,
                        kem_ek: kem_ek.clone(),
                        at: now,
                    },
                );
                (public, kem_ek)
            }
        };
        drop(st);
        self.build_hello(header, HELLO_REQUEST, &public, &[0u8; 32], &kem_ek)
    }

    /// Process a received Hello (request or reply).
    ///
    /// A request creates a session and returns the reply to send, built for
    /// `reply_header` (whose destination must be the requester). A reply
    /// completes the session we offered. Anything invalid is an error and
    /// changes nothing.
    pub fn handle_hello(
        &self,
        header: &Header,
        payload: &[u8],
        reply_header: &Header,
        rng: &mut dyn Rng,
    ) -> Result<HelloOutcome, E2eError> {
        let hello = parse_hello(header, payload)?;
        let me = self.node_id();
        if header.destination != Destination::Node(me) || header.source == me {
            return Err(E2eError::NotForUs);
        }
        let peer = header.source;
        let now = self.clock.now_secs();
        check_fresh(header, now)?;

        let mut st = lock(&self.state);
        prune(&mut st, now);
        if st.seen.contains(&header.packet_id, now) {
            return Err(E2eError::Replay);
        }

        let reply = match hello.kind {
            HELLO_REQUEST => {
                if reply_header.source != me || reply_header.destination != Destination::Node(peer)
                {
                    return Err(E2eError::Malformed);
                }
                let repeat = st
                    .sessions
                    .values()
                    .find(|s| s.peer == peer && !s.initiated_by_us && s.offer_in == hello.eph)
                    .map(|s| (s.offer_out, s.kem_ct.clone()));
                let (ours, ct) = match repeat {
                    Some(same) => same,
                    None => {
                        let secret = fresh_secret(rng)?;
                        let public = PublicKey::from(&secret).to_bytes();
                        // The hello is signed, so only a real peer reaches this point.
                        let ek_bytes: [u8; KEM_EK_LEN] =
                            hello.pq[..].try_into().map_err(|_| E2eError::Malformed)?;
                        let ek = EncapsulationKey::<MlKem768>::new(&ek_bytes.into())
                            .map_err(|_| E2eError::Malformed)?;
                        let (ct, ss) = ek.encapsulate_with_rng(&mut KemRng(rng));
                        let ss: Zeroizing<[u8; 32]> = Zeroizing::new(ss.into());
                        let ct = ct.to_vec();
                        let mut session = self.derive_session(
                            &mut st,
                            false,
                            peer,
                            &secret,
                            &self.agreement,
                            &hello.eph,
                            &hello.keys_agreement,
                            hello.eph,
                            public,
                            (&ss, kem_binding(&hello.pq, &ct)),
                            now,
                        )?;
                        session.kem_ct = ct.clone();
                        insert_session(&mut st, session);
                        (public, ct)
                    }
                };
                Some(self.build_hello(reply_header, HELLO_REPLY, &ours, &hello.eph, &ct)?)
            }
            _ => {
                let pending = st.pending.get(&peer).ok_or(E2eError::NoPendingOffer)?;
                if pending.public != hello.echo {
                    return Err(E2eError::NoPendingOffer);
                }
                let secret = pending.secret.clone();
                let ours = pending.public;
                let ct: [u8; KEM_CT_LEN] =
                    hello.pq[..].try_into().map_err(|_| E2eError::Malformed)?;
                let ss: Zeroizing<[u8; 32]> =
                    Zeroizing::new(pending.kem.decapsulate(&ct.into()).into());
                let binding = kem_binding(&pending.kem_ek, &ct);
                let session = self.derive_session(
                    &mut st,
                    true,
                    peer,
                    &secret,
                    &self.agreement,
                    &hello.eph,
                    &hello.keys_agreement,
                    ours,
                    hello.eph,
                    (&ss, binding),
                    now,
                )?;
                st.pending.remove(&peer);
                insert_session(&mut st, session);
                None
            }
        };
        st.seen.insert(header.packet_id, now);
        Ok(HelloOutcome { peer, reply })
    }

    /// Triple Diffie-Hellman (ephemeral-ephemeral, ephemeral-static, static-
    /// ephemeral) into a root secret, then one hash chain per direction.
    #[allow(clippy::too_many_arguments)]
    fn derive_session(
        &self,
        st: &mut State,
        we_initiated: bool,
        peer: NodeId,
        my_eph: &StaticSecret,
        my_static: &StaticSecret,
        their_eph: &[u8; 32],
        their_static: &[u8; 32],
        eph_initiator: [u8; 32],
        eph_responder: [u8; 32],
        kem: (&[u8; 32], [u8; 32]),
        now: u64,
    ) -> Result<Session, E2eError> {
        let their_eph_pk = PublicKey::from(*their_eph);
        let their_static_pk = PublicKey::from(*their_static);
        let dh1 = my_eph.diffie_hellman(&their_eph_pk);
        // initiator: e_i·s_r then s_i·e_r; responder computes the same two values.
        let (dh2, dh3) = if we_initiated {
            (
                my_eph.diffie_hellman(&their_static_pk),
                my_static.diffie_hellman(&their_eph_pk),
            )
        } else {
            (
                my_static.diffie_hellman(&their_eph_pk),
                my_eph.diffie_hellman(&their_static_pk),
            )
        };
        if !(dh1.was_contributory() && dh2.was_contributory() && dh3.was_contributory()) {
            return Err(E2eError::WeakKey);
        }
        // Hybrid: the root needs all three DH results AND the ML-KEM secret, so an
        // attacker must break both X25519 and ML-KEM to learn it.
        let mut ikm = Zeroizing::new([0u8; 128]);
        ikm[..32].copy_from_slice(dh1.as_bytes());
        ikm[32..64].copy_from_slice(dh2.as_bytes());
        ikm[64..96].copy_from_slice(dh3.as_bytes());
        ikm[96..].copy_from_slice(kem.0);

        let (initiator, responder) = if we_initiated {
            (self.node_id(), peer)
        } else {
            (peer, self.node_id())
        };
        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(&initiator.0);
        salt[32..].copy_from_slice(&responder.0);
        let mut info = Vec::with_capacity(ROOT_DOMAIN.len() + 64);
        info.extend_from_slice(ROOT_DOMAIN);
        info.extend_from_slice(&eph_initiator);
        info.extend_from_slice(&eph_responder);
        info.extend_from_slice(&kem.1);

        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm[..]);
        let mut okm = Zeroizing::new([0u8; 80]);
        hk.expand(&info, &mut okm[..])
            .map_err(|_| E2eError::Crypto)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&okm[..16]);
        let mut i2r: Key = Zeroizing::new([0u8; 32]);
        let mut r2i: Key = Zeroizing::new([0u8; 32]);
        i2r.copy_from_slice(&okm[16..48]);
        r2i.copy_from_slice(&okm[48..80]);
        let (send, recv) = if we_initiated { (i2r, r2i) } else { (r2i, i2r) };

        let seq = st.next_seq;
        st.next_seq += 1;
        let (offer_in, offer_out) = if we_initiated {
            (eph_responder, eph_initiator)
        } else {
            (eph_initiator, eph_responder)
        };
        Ok(Session::new(
            id,
            peer,
            seq,
            now,
            we_initiated,
            offer_in,
            offer_out,
            send,
            recv,
        ))
    }

    fn build_hello(
        &self,
        header: &Header,
        kind: u8,
        eph: &[u8; 32],
        echo: &[u8; 32],
        pq: &[u8],
    ) -> Result<Vec<u8>, E2eError> {
        let canon = canonical_header(header)?;
        let signature = self
            .identity
            .sign(&hello_sig_message(&canon, kind, eph, echo, pq));
        let mut out = Vec::with_capacity(HELLO_REQUEST_LEN);
        out.push(kind);
        out.extend_from_slice(&self.announcement());
        out.extend_from_slice(eph);
        out.extend_from_slice(echo);
        out.extend_from_slice(&signature);
        out.extend_from_slice(pq);
        Ok(out)
    }

    // ---- messages ----------------------------------------------------------

    /// Protect `plaintext` for the frame described by `header`.
    ///
    /// Unicast frames are encrypted on the newest session with the destination
    /// (a Hello exchange must have created one); broadcast frames are signed only.
    /// `header.source` must be us.
    pub fn seal(&self, header: &Header, plaintext: &[u8]) -> Result<Bytes, E2eError> {
        if header.source != self.node_id() {
            return Err(E2eError::NotOurFrame);
        }
        if plaintext.len() + OVERHEAD > MAX_PAYLOAD_LEN {
            return Err(E2eError::TooLarge);
        }
        let canon = canonical_header(header)?;
        let signing_public = self.identity.public_key();

        let (mode, aux, body) = match header.destination {
            Destination::Broadcast => (MODE_SIGNED, [0u8; 32], plaintext.to_vec()),
            Destination::Node(dest) => {
                let now = self.clock.now_secs();
                let mut st = lock(&self.state);
                prune(&mut st, now);
                let id = newest(&st, &dest, now).ok_or(E2eError::NoSession(dest))?;
                let session = st.sessions.get_mut(&id).ok_or(E2eError::NoSession(dest))?;
                let (counter, key) = session.next_send_key()?;
                let aux = session_aux(&id, counter);
                let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(&key[..]));
                let aad = aad(&canon, &signing_public, &aux);
                let ct = cipher
                    .encrypt(
                        &Nonce::default(),
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| E2eError::Crypto)?;
                (MODE_SESSION, aux, ct)
            }
        };

        let signature = self.identity.sign(&sig_message(&canon, mode, &aux, &body));
        let mut out = Vec::with_capacity(ENVELOPE_LEN + body.len());
        out.push(VERSION);
        out.push(mode);
        out.extend_from_slice(&signing_public);
        out.extend_from_slice(&aux);
        out.extend_from_slice(&signature);
        out.extend_from_slice(&body);
        Ok(Bytes::from(out))
    }

    /// Verify (and decrypt) the payload of a frame received with `header`.
    /// Any failure means: discard the frame.
    pub fn open(&self, header: &Header, payload: &[u8]) -> Result<Opened, E2eError> {
        let sender = verify_envelope(header, payload)?;
        let mode = payload[1];
        if mode == MODE_MAIL {
            return Err(E2eError::Malformed); // needs `MailState::open`
        }
        // Replay memory lasts `REPLAY_TTL_SECS`, so a signed broadcast may not
        // stay valid longer than that.
        if mode == MODE_SIGNED
            && header.expires_at.saturating_sub(header.created_at) > REPLAY_TTL_SECS
        {
            return Err(E2eError::Expired);
        }
        let sender_key: [u8; 32] = payload[2..34].try_into().map_err(|_| E2eError::Malformed)?;
        let aux: [u8; 32] = payload[34..66]
            .try_into()
            .map_err(|_| E2eError::Malformed)?;
        let body = &payload[ENVELOPE_LEN..];

        let now = self.clock.now_secs();
        check_fresh(header, now)?;
        let canon = canonical_header(header)?;

        let mut st = lock(&self.state);
        prune(&mut st, now);
        if st.seen.contains(&header.packet_id, now) {
            return Err(E2eError::Replay);
        }

        let (plaintext, encrypted) = if mode == MODE_SIGNED {
            (body.to_vec(), false)
        } else {
            match header.destination {
                Destination::Node(dest) if dest == self.node_id() => {}
                _ => return Err(E2eError::NotForUs),
            }
            let mut id = [0u8; 16];
            id.copy_from_slice(&aux[..16]);
            let mut counter_bytes = [0u8; 8];
            counter_bytes.copy_from_slice(&aux[16..24]);
            let counter = u64::from_be_bytes(counter_bytes);
            let session = st
                .sessions
                .get_mut(&id)
                .ok_or(E2eError::NoSession(sender))?;
            if session.peer != sender {
                return Err(E2eError::SourceMismatch);
            }
            let prepared = session.prepare_recv(counter)?;
            let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(&prepared.message_key[..]));
            let aad = aad(&canon, &sender_key, &aux);
            let pt = cipher
                .decrypt(
                    &Nonce::default(),
                    Payload {
                        msg: body,
                        aad: &aad,
                    },
                )
                .map_err(|_| E2eError::Decrypt)?;
            // Only an authentic message moves the ratchet.
            session.commit(prepared.commit);
            (pt, true)
        };

        // Only a fully valid packet is remembered, so junk cannot poison the cache.
        st.seen.insert(header.packet_id, now);
        Ok(Opened {
            sender,
            plaintext,
            encrypted,
        })
    }
}

fn fresh_secret(rng: &mut dyn Rng) -> Result<StaticSecret, E2eError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut bytes[..]);
    if bytes.iter().all(|b| *b == 0) {
        return Err(E2eError::Crypto);
    }
    Ok(StaticSecret::from(*bytes))
}

pub(crate) fn check_fresh(header: &Header, now: u64) -> Result<(), E2eError> {
    if now > header.expires_at || header.created_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(E2eError::Expired);
    }
    Ok(())
}

/// Newest live session with `peer`.
fn newest(st: &State, peer: &NodeId, now: u64) -> Option<[u8; 16]> {
    st.sessions
        .values()
        .filter(|s| s.peer == *peer && now.saturating_sub(s.created) < SESSION_MAX_AGE_SECS)
        .max_by_key(|s| s.seq)
        .map(|s| s.id)
}

fn prune(st: &mut State, now: u64) {
    st.sessions
        .retain(|_, s| now.saturating_sub(s.created) < SESSION_MAX_AGE_SECS);
    st.pending
        .retain(|_, p| now.saturating_sub(p.at) < PENDING_TTL_SECS);
}

fn insert_session(st: &mut State, session: Session) {
    let peer = session.peer;
    st.sessions.insert(session.id, session);
    // Per-peer cap, then global cap: the oldest sessions go first.
    while st.sessions.values().filter(|s| s.peer == peer).count() > MAX_SESSIONS_PER_PEER {
        let oldest = st
            .sessions
            .values()
            .filter(|s| s.peer == peer)
            .min_by_key(|s| s.seq)
            .map(|s| s.id);
        match oldest {
            Some(id) => st.sessions.remove(&id),
            None => break,
        };
    }
    while st.sessions.len() > MAX_SESSIONS {
        let oldest = st.sessions.values().min_by_key(|s| s.seq).map(|s| s.id);
        match oldest {
            Some(id) => st.sessions.remove(&id),
            None => break,
        };
    }
}

/// session id (16) || counter (8, big endian) || reserved zeros (8)
fn session_aux(id: &[u8; 16], counter: u64) -> [u8; 32] {
    let mut aux = [0u8; 32];
    aux[..16].copy_from_slice(id);
    aux[16..24].copy_from_slice(&counter.to_be_bytes());
    aux
}

/// The header as signed and authenticated: everything except `hop_limit`,
/// which relays must be able to change. The payload length field is zeroed
/// (the payload is covered separately).
pub(crate) fn canonical_header(header: &Header) -> Result<Vec<u8>, E2eError> {
    let mut h = header.clone();
    h.hop_limit = 0;
    let frame = Frame {
        header: h,
        payload: Bytes::new(),
    };
    encode(&frame)
        .map(|b| b.to_vec())
        .map_err(|_| E2eError::Malformed)
}

pub(crate) fn sig_message(canon: &[u8], mode: u8, aux: &[u8; 32], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_DOMAIN.len() + canon.len() + 1 + 32 + body.len());
    m.extend_from_slice(SIG_DOMAIN);
    m.extend_from_slice(canon);
    m.push(mode);
    m.extend_from_slice(aux);
    m.extend_from_slice(body);
    m
}

fn hello_sig_message(
    canon: &[u8],
    kind: u8,
    eph: &[u8; 32],
    echo: &[u8; 32],
    pq: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(HELLO_DOMAIN.len() + canon.len() + 65 + pq.len());
    m.extend_from_slice(HELLO_DOMAIN);
    m.extend_from_slice(canon);
    m.push(kind);
    m.extend_from_slice(eph);
    m.extend_from_slice(echo);
    m.extend_from_slice(pq);
    m
}

/// Ties the root secret to the exact ML-KEM key and ciphertext exchanged.
fn kem_binding(ek: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEM_BINDING_DOMAIN);
    h.update(ek);
    h.update(ct);
    h.finalize().into()
}

fn fresh_kem(rng: &mut dyn Rng) -> Result<DecapsulationKey<MlKem768>, E2eError> {
    let mut seed_bytes = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut seed_bytes[..]);
    if seed_bytes.iter().all(|b| *b == 0) {
        return Err(E2eError::Crypto);
    }
    let seed = Seed::from(*seed_bytes);
    Ok(DecapsulationKey::<MlKem768>::from_seed(seed))
}

pub(crate) fn aad(canon: &[u8], sender_key: &[u8; 32], aux: &[u8; 32]) -> Vec<u8> {
    let mut a = Vec::with_capacity(canon.len() + 64);
    a.extend_from_slice(canon);
    a.extend_from_slice(sender_key);
    a.extend_from_slice(aux);
    a
}

struct Hello {
    kind: u8,
    eph: [u8; 32],
    echo: [u8; 32],
    keys_agreement: [u8; 32],
    /// Request: ML-KEM encapsulation key. Reply: ML-KEM ciphertext.
    pq: Vec<u8>,
}

/// Stateless check of a Hello: well-formed, the announcement belongs to the
/// frame's source, and the offer is signed by that source for this exact header.
fn parse_hello(header: &Header, payload: &[u8]) -> Result<Hello, E2eError> {
    if header.payload_type != PayloadType::Control
        || !matches!(header.destination, Destination::Node(_))
        || payload.is_empty()
    {
        return Err(E2eError::Malformed);
    }
    let kind = payload[0];
    let want = match kind {
        HELLO_REQUEST => HELLO_REQUEST_LEN,
        HELLO_REPLY => HELLO_REPLY_LEN,
        _ => return Err(E2eError::Malformed),
    };
    if payload.len() != want {
        return Err(E2eError::Malformed);
    }
    let announcement = KeyAnnouncement::parse(&payload[1..1 + ANNOUNCE_LEN])?;
    if announcement.node != header.source {
        return Err(E2eError::SourceMismatch);
    }
    let rest = &payload[1 + ANNOUNCE_LEN..];
    let eph: [u8; 32] = rest[..32].try_into().map_err(|_| E2eError::Malformed)?;
    let echo: [u8; 32] = rest[32..64].try_into().map_err(|_| E2eError::Malformed)?;
    let signature: [u8; 64] = rest[64..128].try_into().map_err(|_| E2eError::Malformed)?;
    let pq = rest[128..].to_vec();
    let echo_is_zero = echo.iter().all(|b| *b == 0);
    if eph.iter().all(|b| *b == 0) || (kind == HELLO_REQUEST) != echo_is_zero {
        return Err(E2eError::Malformed);
    }
    let canon = canonical_header(header)?;
    verify(
        &announcement.keys.signing,
        &hello_sig_message(&canon, kind, &eph, &echo, &pq),
        &signature,
    )
    .map_err(|_| E2eError::BadSignature)?;
    Ok(Hello {
        kind,
        eph,
        echo,
        keys_agreement: announcement.keys.agreement,
        pq,
    })
}

/// Check, without any secret, that a sealed payload really comes from the key
/// it names: the key hashes to the header's `source`, the mode matches the
/// destination, and the signature covers this exact header and body.
///
/// This is what a bridge can do for every frame; it does not decrypt, check
/// freshness, or remember anything.
pub fn verify_envelope(header: &Header, payload: &[u8]) -> Result<NodeId, E2eError> {
    if payload.len() < ENVELOPE_LEN || payload[0] != VERSION {
        return Err(E2eError::Malformed);
    }
    let mode = payload[1];
    let aux: [u8; 32] = payload[34..66]
        .try_into()
        .map_err(|_| E2eError::Malformed)?;
    match (mode, header.destination) {
        (MODE_SIGNED, Destination::Broadcast) => {
            if aux.iter().any(|b| *b != 0) {
                return Err(E2eError::Malformed);
            }
        }
        (MODE_SESSION, Destination::Node(_)) => {
            if aux[24..].iter().any(|b| *b != 0) || payload.len() < ENVELOPE_LEN + TAG_LEN {
                return Err(E2eError::Malformed);
            }
        }
        (MODE_MAIL, Destination::Node(_)) => {
            if aux[8..].iter().any(|b| *b != 0) || payload.len() < ENVELOPE_LEN + MAIL_MIN_BODY {
                return Err(E2eError::Malformed);
            }
        }
        _ => return Err(E2eError::Malformed),
    }
    let sender_key: [u8; 32] = payload[2..34].try_into().map_err(|_| E2eError::Malformed)?;
    let signature: [u8; 64] = payload[66..130]
        .try_into()
        .map_err(|_| E2eError::Malformed)?;
    let sender = node_id_from_public_key(&sender_key);
    if sender != header.source {
        return Err(E2eError::SourceMismatch);
    }
    let canon = canonical_header(header)?;
    verify(
        &sender_key,
        &sig_message(&canon, mode, &aux, &payload[ENVELOPE_LEN..]),
        &signature,
    )
    .map_err(|_| E2eError::BadSignature)?;
    Ok(sender)
}

/// A ready-made admission rule for relays: only authentic `Message` frames
/// and signed Hello offers pass. Every other payload type is refused (fail
/// closed) until it has an authenticated format.
pub fn admit(header: &Header, payload: &[u8]) -> bool {
    match header.payload_type {
        PayloadType::Message => verify_envelope(header, payload).is_ok(),
        PayloadType::Control => parse_hello(header, payload).is_ok(),
        _ => false,
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use eyabt_core::ManualClock;

    /// Same DH inputs, same transcript; only the ML-KEM secret differs. The root
    /// (and so the session id) must differ: the KEM secret really feeds the key.
    #[test]
    fn the_ml_kem_secret_changes_the_session_root() {
        let me = Arc::new(Identity::from_seed(&[1; 32]));
        let peer_id = Identity::from_seed(&[2; 32]);
        let e2e = E2e::new(me, Arc::new(ManualClock::new(1_000)));
        let peer_static = StaticSecret::from([9u8; 32]);
        let peer_static_pub = PublicKey::from(&peer_static).to_bytes();
        let my_eph = StaticSecret::from([4u8; 32]);
        let their_eph = PublicKey::from(&StaticSecret::from([5u8; 32])).to_bytes();
        let mut st = lock(&e2e.state);
        let mut derive = |ss: [u8; 32]| {
            e2e.derive_session(
                &mut st,
                true,
                peer_id.node_id(),
                &my_eph,
                &e2e.agreement,
                &their_eph,
                &peer_static_pub,
                PublicKey::from(&my_eph).to_bytes(),
                their_eph,
                (&ss, [7u8; 32]),
                1_000,
            )
            .map(|s| s.id)
        };
        let a = derive([1u8; 32]).unwrap();
        let a_again = derive([1u8; 32]).unwrap();
        let b = derive([2u8; 32]).unwrap();
        assert_eq!(a, a_again);
        assert_ne!(a, b);
    }
}

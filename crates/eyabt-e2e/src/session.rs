// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Symmetric ratchet sessions.
//!
//! A session has one hash chain per direction. Every message uses the next key
//! of its direction's chain and the chain then moves forward, so a key that has
//! been used (or skipped past and expired) no longer exists anywhere: stealing
//! the node's memory or its long-term keys later does not reveal old messages.

use crate::seal::E2eError;
use eyabt_proto::NodeId;
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) type Key = Zeroizing<[u8; 32]>;

/// How far ahead of the next expected message a counter may be (and so how
/// many keys we hold for messages that arrive late or out of order).
pub(crate) const MAX_SKIP: u64 = 256;
const CHAIN_INFO: &[u8] = b"eyabt-e2e-chain-v1";

/// One step of the chain: (next chain key, message key).
fn kdf(chain_key: &[u8; 32]) -> Result<(Key, Key), E2eError> {
    let hk = Hkdf::<Sha256>::new(None, chain_key);
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(CHAIN_INFO, &mut out[..])
        .map_err(|_| E2eError::Crypto)?;
    let mut next = Zeroizing::new([0u8; 32]);
    let mut message = Zeroizing::new([0u8; 32]);
    next.copy_from_slice(&out[..32]);
    message.copy_from_slice(&out[32..]);
    Ok((next, message))
}

#[derive(Clone)]
pub(crate) struct Chain {
    key: Key,
    index: u64,
}

impl Chain {
    pub(crate) fn new(key: Key) -> Self {
        Self { key, index: 0 }
    }

    /// The key for the current index; the chain then moves on and forgets it.
    pub(crate) fn step(&mut self) -> Result<(u64, Key), E2eError> {
        let (next, message) = kdf(&self.key)?;
        let index = self.index;
        self.index = self.index.checked_add(1).ok_or(E2eError::Crypto)?;
        self.key = next;
        Ok((index, message))
    }
}

pub(crate) enum Commit {
    /// A late message: its saved key is used up.
    Skipped(u64),
    /// A message at or beyond the expected index: move the chain, and save
    /// the keys of the messages we jumped over.
    Advance {
        chain: Chain,
        skipped: Vec<(u64, Key)>,
    },
}

/// A receive key worked out but not yet committed: state only changes after the
/// message authenticates, so forged counters cannot burn or skip real keys.
pub(crate) struct Prepared {
    pub(crate) message_key: Key,
    pub(crate) commit: Commit,
}

pub(crate) struct Session {
    pub(crate) id: [u8; 16],
    pub(crate) peer: NodeId,
    pub(crate) seq: u64,
    pub(crate) created: u64,
    pub(crate) sent: u64,
    /// The initiator's and responder's ephemeral public keys, kept so a
    /// repeated request can be answered the same way without any secret.
    pub(crate) offer_in: [u8; 32],
    pub(crate) offer_out: [u8; 32],
    pub(crate) initiated_by_us: bool,
    /// The ML-KEM ciphertext we answered with (responder side), so a repeated
    /// request gets a byte-identical reply.
    pub(crate) kem_ct: Vec<u8>,
    send: Chain,
    recv: Chain,
    skipped: BTreeMap<u64, Key>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: [u8; 16],
        peer: NodeId,
        seq: u64,
        created: u64,
        initiated_by_us: bool,
        offer_in: [u8; 32],
        offer_out: [u8; 32],
        send: Key,
        recv: Key,
    ) -> Self {
        Self {
            id,
            peer,
            seq,
            created,
            sent: 0,
            offer_in,
            offer_out,
            initiated_by_us,
            kem_ct: Vec::new(),
            send: Chain::new(send),
            recv: Chain::new(recv),
            skipped: BTreeMap::new(),
        }
    }

    pub(crate) fn next_send_key(&mut self) -> Result<(u64, Key), E2eError> {
        let r = self.send.step()?;
        self.sent += 1;
        Ok(r)
    }

    pub(crate) fn prepare_recv(&self, counter: u64) -> Result<Prepared, E2eError> {
        if counter < self.recv.index {
            return match self.skipped.get(&counter) {
                Some(key) => Ok(Prepared {
                    message_key: key.clone(),
                    commit: Commit::Skipped(counter),
                }),
                None => Err(E2eError::Replay),
            };
        }
        if counter - self.recv.index > MAX_SKIP {
            return Err(E2eError::TooFarAhead);
        }
        let mut chain = self.recv.clone();
        let mut skipped = Vec::new();
        while chain.index < counter {
            skipped.push(chain.step()?);
        }
        let (_, message_key) = chain.step()?;
        Ok(Prepared {
            message_key,
            commit: Commit::Advance { chain, skipped },
        })
    }

    pub(crate) fn commit(&mut self, commit: Commit) {
        match commit {
            Commit::Skipped(counter) => {
                self.skipped.remove(&counter);
            }
            Commit::Advance { chain, skipped } => {
                self.recv = chain;
                self.skipped.extend(skipped);
                while self.skipped.len() as u64 > MAX_SKIP {
                    self.skipped.pop_first();
                }
            }
        }
    }
}
